#Requires -Version 5.1
<#
    CheckingMethods.ps1 - whole-machine DLL audit (cheat / DLL sideloading / proxy DLL hunter)

    What it does:
      * scans every fixed drive (or the folders you pass) for DLL files
      * verifies the Authenticode signature of every DLL - both the embedded signature
        and the catalog signature, so Microsoft system files are NOT falsely reported
        as "unsigned"
      * by default reports ONLY high-signal findings (cheats, proxy DLLs, tampered or
        planted system files). Generic unsigned DLLs in Program Files / AppData / Temp
        are counted but hidden unless you pass -ShowAll
      * detects:
          - DLLs whose name matches a System32/SysWOW64 DLL but which sit outside the
            system folders -> DLL search-order hijack / proxy DLL
            (e.g. dwmapi.dll, version.dll, msimg32.dll, dwrite.dll, dxgi.dll in an app folder)
          - PE analysis (exports, imports, strings) -> Verdict: PROXY DLL / CHEAT /
            Suspicious / Clean, with a risk Score and indicator list
          - DLLs with a broken signature (BadDigest = file modified after signing)
          - unsigned DLLs in System32/SysWOW64 that are not part of the Windows image (WinSxS)
          - DLLs loaded into running processes that fail the same checks
          - DELETED DLLs: modules still mapped into a live process but gone from disk,
            ServiceDll registry entries pointing to a removed file, and EXEs in
            user-writable folders that import a DLL which no longer exists anywhere
          - modules injected into a FiveM process from outside the FiveM folder
          - unsigned DLLs dropped into FiveM.app\plugins
          - unsigned DLLs in user-writable folders (reported only with -ShowAll)

    Run as Administrator:
        Set-ExecutionPolicy -Scope Process Bypass -Force
        .\CheckingMethods.ps1

    Examples:
        .\CheckingMethods.ps1
        .\CheckingMethods.ps1 -ShowAll                       # include generic unsigned DLL noise
        .\CheckingMethods.ps1 -Path "C:\Program Files\Spotify"
        .\CheckingMethods.ps1 -IncludeWinSxS -Throttle 16
        .\CheckingMethods.ps1 -Path "D:\" -SkipLoadedModules
#>

[CmdletBinding()]
param(
    # Roots to scan. Default: every fixed local drive.
    [string[]]$Path,

    # Extra exclusions (path prefixes).
    [string[]]$ExcludePath,

    # Folder for the reports.
    [string]$OutputFolder,

    # Worker thread count.
    [Alias('Threads')]
    [int]$Throttle = [Math]::Max(2, [Environment]::ProcessorCount),

    # File extensions to check.
    [string[]]$Extensions = @('.dll'),

    # By default WinSxS / servicing are skipped (Windows component store, hundreds of thousands of MS files).
    [switch]$IncludeWinSxS,

    # Skip the analysis of DLLs loaded by running processes.
    [switch]$SkipLoadedModules,

    # Minimum severity of reported findings (Critical/High/Medium/Low/Info).
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
    [string]$MinSeverity = 'Low',

    # Report EVERYTHING, including generic unsigned DLL noise (Program Files, AppData, Temp, .node, etc.).
    [Alias('All')]
    [switch]$ShowAll,

    # Scan only the FiveM folders (FiveM.app, plugins, mods, CitizenFX cache).
    [switch]$FiveMOnly,

    # Skip checking whether unsigned System32 files exist in the Windows image (WinSxS).
    [switch]$SkipWinSxSCheck,

    # File limit (for testing).
    [int]$MaxFiles = 0
)

$ErrorActionPreference = 'Stop'
$script:Started = Get-Date

# when launched with -File a comma list "a,b" arrives as one string
if ($Path) { $Path = @($Path | ForEach-Object { $_ -split ',' } | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() }) }

if (-not $OutputFolder) {
    $OutputFolder = Join-Path ([Environment]::GetFolderPath('Desktop')) ('CheckingMethods_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
if (-not (Test-Path -LiteralPath $OutputFolder)) { New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# --- FiveM folders (main focus: cheats injected into FiveM) --------------------------
$script:FiveMPrefixes = @(
    "$env:LOCALAPPDATA\FiveM",
    "$env:APPDATA\CitizenFX",
    "$env:LOCALAPPDATA\CitizenFX"
) | ForEach-Object { $_.TrimEnd('\') + '\' }

$script:FiveMRoots = @()
foreach ($p in @("$env:LOCALAPPDATA\FiveM", "$env:APPDATA\CitizenFX", "$env:LOCALAPPDATA\CitizenFX")) {
    if (Test-Path -LiteralPath $p) { $script:FiveMRoots += $p }
}
$script:FiveMPluginsPrefix = "$env:LOCALAPPDATA\FiveM\FiveM.app\plugins\"
$script:FiveMBinPrefix = "$env:LOCALAPPDATA\FiveM\FiveM.app\bin\"

# known legitimate frameworks - string heuristics are meaningless for them (huge keyword corpus)
$script:TrustedRx = [regex]'(?i)^(libcef|chrome_elf|gameassembly|mono-2\.0|icu|libglesv2|libegl|vulkan-1|dxcompiler|dxil|onnxruntime|directml|sqlite3|node\.dll|ffmpeg|swiftshader|d3dcompiler|nvngx|nvapi|amd_ags|openvr|steam_api|steamclient|tier0|vstdlib|physx|cefsharp|libvlc|avcodec|avformat|avutil|swscale|sentry)'

# =====================================================================================
#  Signature engine (C#). WinVerifyTrust: embedded + catalog signature.
# =====================================================================================
$csSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public class DllSigInfo
{
    public string Status;   // Valid | ValidCatalog | Unsigned | BadDigest | Invalid | UntrustedRoot | Expired | Error
    public string Signer;   // signer certificate subject
    public int HResult;
    public string Detail;
}

public static class DllAudit
{
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private const uint WTD_DISABLE_MD2_MD4 = 0x2000;

    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    private const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
    private const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
    private const int CERT_E_CHAINING = unchecked((int)0x800B010A);
    private const int CERT_E_EXPIRED = unchecked((int)0x800B0101);

    private static readonly Guid ActionGenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    private static readonly int OffStateAction = (int)Marshal.OffsetOf(typeof(WINTRUST_DATA), "dwStateAction");
    private static readonly int OffStateData = (int)Marshal.OffsetOf(typeof(WINTRUST_DATA), "hWVTStateData");

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner, bool fCounterSigner, uint idxCounterSigner);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr pSgnr, uint idxCert);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(ref IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext(ref IntPtr phCatAdmin, IntPtr pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    // ---------------------------------------------------------------- helpers
    private static string LongPath(string p)
    {
        if (p == null) return null;
        if (p.Length >= 248 && !p.StartsWith(@"\\?\")) return @"\\?\" + p;
        return p;
    }

    private static string GetSignerFromState(IntPtr hState)
    {
        try
        {
            IntPtr provData = WTHelperProvDataFromStateData(hState);
            if (provData == IntPtr.Zero) return null;
            IntPtr sgnr = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
            if (sgnr == IntPtr.Zero) return null;
            IntPtr provCert = WTHelperGetProvCertFromChain(sgnr, 0);
            if (provCert == IntPtr.Zero) return null;
            IntPtr certCtx = Marshal.ReadIntPtr(provCert, IntPtr.Size == 8 ? 8 : 4);
            if (certCtx == IntPtr.Zero) return null;
            using (X509Certificate2 cert = new X509Certificate2(certCtx)) { return cert.Subject; }
        }
        catch { return null; }
    }

    private static string MapStatus(int hr)
    {
        if (hr == 0) return "Valid";
        if (hr == TRUST_E_BAD_DIGEST) return "BadDigest";
        if (hr == CERT_E_UNTRUSTEDROOT || hr == CERT_E_CHAINING) return "UntrustedRoot";
        if (hr == CERT_E_EXPIRED) return "Expired";
        if (hr == TRUST_E_NOSIGNATURE || hr == TRUST_E_SUBJECT_FORM_UNKNOWN || hr == TRUST_E_PROVIDER_UNKNOWN) return "Unsigned";
        return "Invalid";
    }

    private static bool IsNoSignature(int hr)
    {
        return hr == TRUST_E_NOSIGNATURE || hr == TRUST_E_SUBJECT_FORM_UNKNOWN || hr == TRUST_E_PROVIDER_UNKNOWN;
    }

    // ---------------------------------------------------------------- embedded signature
    private static int VerifyEmbedded(string path, out string signer)
    {
        signer = null;
        IntPtr pFile = IntPtr.Zero;
        IntPtr pData = IntPtr.Zero;
        int hr = -1;
        try
        {
            WINTRUST_FILE_INFO fi = new WINTRUST_FILE_INFO();
            fi.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            fi.pcwszFilePath = path;
            fi.hFile = IntPtr.Zero;
            fi.pgKnownSubject = IntPtr.Zero;

            pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            Marshal.StructureToPtr(fi, pFile, false);

            WINTRUST_DATA wd = new WINTRUST_DATA();
            wd.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            wd.dwUIChoice = WTD_UI_NONE;
            wd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wd.dwUnionChoice = WTD_CHOICE_FILE;
            wd.pFile = pFile;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4;

            pData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
            Marshal.StructureToPtr(wd, pData, false);

            Guid action = ActionGenericVerifyV2;
            hr = WinVerifyTrust(IntPtr.Zero, ref action, pData);

            IntPtr state = Marshal.ReadIntPtr(pData, OffStateData);
            if (state != IntPtr.Zero) signer = GetSignerFromState(state);

            Marshal.WriteInt32(pData, OffStateAction, (int)WTD_STATEACTION_CLOSE);
            WinVerifyTrust(IntPtr.Zero, ref action, pData);
        }
        catch { hr = unchecked((int)0x80004005); }
        finally
        {
            if (pData != IntPtr.Zero) Marshal.FreeHGlobal(pData);
            if (pFile != IntPtr.Zero)
            {
                try { Marshal.DestroyStructure(pFile, typeof(WINTRUST_FILE_INFO)); } catch { }
                Marshal.FreeHGlobal(pFile);
            }
        }
        return hr;
    }

    // ---------------------------------------------------------------- catalog signature
    private static int VerifyCatalog(string path, out string signer)
    {
        signer = null;
        IntPtr hCatAdmin = IntPtr.Zero;
        IntPtr hCatInfo = IntPtr.Zero;
        IntPtr pCat = IntPtr.Zero;
        IntPtr pData = IntPtr.Zero;
        IntPtr pHash = IntPtr.Zero;
        int hr = TRUST_E_NOSIGNATURE;
        bool api2 = true;

        try
        {
            if (!CryptCATAdminAcquireContext2(ref hCatAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
            {
                api2 = false;
                if (!CryptCATAdminAcquireContext(ref hCatAdmin, IntPtr.Zero, 0)) return TRUST_E_NOSIGNATURE;
            }

            byte[] hash;
            using (FileStream fs = new FileStream(LongPath(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();
                uint cbHash = 0;
                bool ok = api2
                    ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref cbHash, null, 0)
                    : CryptCATAdminCalcHashFromFileHandle(hFile, ref cbHash, null, 0);
                if (!ok || cbHash == 0) return TRUST_E_NOSIGNATURE;

                hash = new byte[cbHash];
                ok = api2
                    ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref cbHash, hash, 0)
                    : CryptCATAdminCalcHashFromFileHandle(hFile, ref cbHash, hash, 0);
                if (!ok) return TRUST_E_NOSIGNATURE;
            }

            hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, (uint)hash.Length, 0, ref hCatInfo);
            if (hCatInfo == IntPtr.Zero) return TRUST_E_NOSIGNATURE;

            CATALOG_INFO ci = new CATALOG_INFO();
            ci.cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO));
            if (!CryptCATCatalogInfoFromContext(hCatInfo, ref ci, 0)) return TRUST_E_NOSIGNATURE;

            StringBuilder tag = new StringBuilder(hash.Length * 2);
            for (int i = 0; i < hash.Length; i++) tag.Append(hash[i].ToString("X2"));

            pHash = Marshal.AllocHGlobal(hash.Length);
            Marshal.Copy(hash, 0, pHash, hash.Length);

            WINTRUST_CATALOG_INFO cat = new WINTRUST_CATALOG_INFO();
            cat.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO));
            cat.dwCatalogVersion = 0;
            cat.pcwszCatalogFilePath = ci.wszCatalogFile;
            cat.pcwszMemberTag = tag.ToString();
            cat.pcwszMemberFilePath = path;
            cat.hMemberFile = IntPtr.Zero;
            cat.pbCalculatedFileHash = pHash;
            cat.cbCalculatedFileHash = (uint)hash.Length;
            cat.pcCatalogContext = hCatInfo;
            cat.hCatAdmin = hCatAdmin;

            pCat = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
            Marshal.StructureToPtr(cat, pCat, false);

            WINTRUST_DATA wd = new WINTRUST_DATA();
            wd.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            wd.dwUIChoice = WTD_UI_NONE;
            wd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wd.dwUnionChoice = WTD_CHOICE_CATALOG;
            wd.pFile = pCat;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4;

            pData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
            Marshal.StructureToPtr(wd, pData, false);

            Guid action = ActionGenericVerifyV2;
            hr = WinVerifyTrust(IntPtr.Zero, ref action, pData);

            IntPtr state = Marshal.ReadIntPtr(pData, OffStateData);
            if (state != IntPtr.Zero) signer = GetSignerFromState(state);

            Marshal.WriteInt32(pData, OffStateAction, (int)WTD_STATEACTION_CLOSE);
            WinVerifyTrust(IntPtr.Zero, ref action, pData);
        }
        catch { hr = unchecked((int)0x80004005); }
        finally
        {
            if (pData != IntPtr.Zero) Marshal.FreeHGlobal(pData);
            if (pCat != IntPtr.Zero)
            {
                try { Marshal.DestroyStructure(pCat, typeof(WINTRUST_CATALOG_INFO)); } catch { }
                Marshal.FreeHGlobal(pCat);
            }
            if (pHash != IntPtr.Zero) Marshal.FreeHGlobal(pHash);
            if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            if (hCatAdmin != IntPtr.Zero) CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
        return hr;
    }

    // ---------------------------------------------------------------- public API
    public static DllSigInfo CheckSignature(string path)
    {
        DllSigInfo info = new DllSigInfo();
        info.Status = "Error";
        info.Detail = "";
        try
        {
            string signer;
            int hr = VerifyEmbedded(path, out signer);
            info.HResult = hr;

            if (hr == 0)
            {
                info.Status = "Valid";
                info.Signer = signer;
                return info;
            }

            if (IsNoSignature(hr) || hr == CERT_E_UNTRUSTEDROOT || hr == CERT_E_CHAINING || hr == CERT_E_EXPIRED)
            {
                string catSigner;
                int hrCat = VerifyCatalog(path, out catSigner);
                if (hrCat == 0)
                {
                    info.Status = "ValidCatalog";
                    info.Signer = catSigner;
                    info.HResult = 0;
                    return info;
                }
                if (IsNoSignature(hr) && hrCat != 0) hr = hrCat;
            }

            info.Status = MapStatus(hr);
            if (info.Signer == null) info.Signer = signer;
            info.Detail = "0x" + hr.ToString("X8");
        }
        catch (Exception ex)
        {
            info.Status = "Error";
            info.Detail = ex.Message;
        }
        return info;
    }

    public static string Sha256(string path)
    {
        try
        {
            using (FileStream fs = new FileStream(LongPath(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(h.Length * 2);
                for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("X2"));
                return sb.ToString();
            }
        }
        catch { return null; }
    }

    // Zwraca te nazwy, ktorych NIE ma nigdzie w drzewie katalogow (np. WinSxS).
    public static string[] MissingInTree(string root, string[] names)
    {
        HashSet<string> want = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        HashSet<string> found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Stack<string> stack = new Stack<string>();

        if (!string.IsNullOrEmpty(root) && Directory.Exists(LongPath(root))) stack.Push(root);
        while (stack.Count > 0 && found.Count < want.Count)
        {
            string dir = stack.Pop();
            try
            {
                string[] subs = Directory.GetDirectories(LongPath(dir));
                for (int i = 0; i < subs.Length; i++)
                {
                    string s = subs[i];
                    if (s.StartsWith(@"\\?\")) s = s.Substring(4);
                    stack.Push(s);
                }
            }
            catch { }

            try
            {
                string[] files = Directory.GetFiles(LongPath(dir));
                for (int i = 0; i < files.Length; i++)
                {
                    string n = Path.GetFileName(files[i]);
                    if (want.Contains(n)) found.Add(n);
                }
            }
            catch { }
        }

        List<string> missing = new List<string>();
        foreach (string n in want) { if (!found.Contains(n)) missing.Add(n); }
        return missing.ToArray();
    }

    private static byte[] ReadAt(FileStream fs, long offset, int len)
    {
        if (offset < 0 || offset > fs.Length) return new byte[0];
        int avail = (int)Math.Min((long)len, fs.Length - offset);
        byte[] buf = new byte[avail];
        fs.Position = offset;
        int read = 0;
        while (read < avail) { int r = fs.Read(buf, read, avail - read); if (r <= 0) break; read += r; }
        if (read < avail) Array.Resize(ref buf, read);
        return buf;
    }

    // light-weight import table reader (headers + import directory only, no full file read)
    public static string[] GetImportDlls(string path)
    {
        List<string> result = new List<string>();
        try
        {
            using (FileStream fs = new FileStream(LongPath(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                byte[] h = ReadAt(fs, 0, 64 * 1024);
                if (h.Length < 0x100 || h[0] != 0x4D || h[1] != 0x5A) return result.ToArray();
                int peOff = BitConverter.ToInt32(h, 0x3C);
                if (peOff <= 0 || peOff + 0x18 >= h.Length) return result.ToArray();
                if (h[peOff] != 0x50 || h[peOff + 1] != 0x45) return result.ToArray();

                int coff = peOff + 4;
                int numSections = BitConverter.ToUInt16(h, coff + 2);
                int sizeOpt = BitConverter.ToUInt16(h, coff + 16);
                int opt = coff + 20;
                ushort magic = BitConverter.ToUInt16(h, opt);
                bool is64 = magic == 0x20B;
                int ddOff = opt + (is64 ? 112 : 96);
                if (ddOff + 16 > h.Length) return result.ToArray();
                int impRva = BitConverter.ToInt32(h, ddOff + 8);
                if (impRva == 0) return result.ToArray();

                int secOff = opt + sizeOpt;
                int ns = Math.Min(numSections, 96);
                int[] va = new int[ns];
                int[] vs = new int[ns];
                int[] raw = new int[ns];
                int[] rsz = new int[ns];
                for (int i = 0; i < ns; i++)
                {
                    int so = secOff + i * 40;
                    if (so + 40 > h.Length) { ns = i; break; }
                    vs[i] = BitConverter.ToInt32(h, so + 8);
                    va[i] = BitConverter.ToInt32(h, so + 12);
                    rsz[i] = BitConverter.ToInt32(h, so + 16);
                    raw[i] = BitConverter.ToInt32(h, so + 20);
                }

                int off = -1;
                for (int i = 0; i < ns; i++)
                {
                    int size = Math.Max(vs[i], rsz[i]);
                    if (impRva >= va[i] && impRva < va[i] + size) { off = raw[i] + (impRva - va[i]); break; }
                }
                if (off <= 0) return result.ToArray();

                int guard = 0;
                while (guard++ < 1024)
                {
                    byte[] d = ReadAt(fs, off, 20);
                    if (d.Length < 20) break;
                    int nameRva = BitConverter.ToInt32(d, 12);
                    if (nameRva == 0) break;

                    int no = -1;
                    for (int i = 0; i < ns; i++)
                    {
                        int size = Math.Max(vs[i], rsz[i]);
                        if (nameRva >= va[i] && nameRva < va[i] + size) { no = raw[i] + (nameRva - va[i]); break; }
                    }
                    if (no > 0)
                    {
                        byte[] nb = ReadAt(fs, no, 260);
                        int end = 0;
                        while (end < nb.Length && nb[end] != 0) end++;
                        if (end > 0) result.Add(Encoding.ASCII.GetString(nb, 0, end));
                    }
                    off += 20;
                }
            }
        }
        catch { }
        return result.ToArray();
    }

    public static System.Collections.Concurrent.BlockingCollection<string> CreateQueue(string[] items)
    {
        System.Collections.Concurrent.BlockingCollection<string> q =
            new System.Collections.Concurrent.BlockingCollection<string>(items.Length > 0 ? items.Length : 1);
        for (int i = 0; i < items.Length; i++) q.Add(items[i]);
        q.CompleteAdding();
        return q;
    }

    public static string[] EnumerateFiles(string[] roots, string[] excludes, string[] extensions, int maxFiles)
    {
        List<string> result = new List<string>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        List<string> ex = new List<string>();
        if (excludes != null)
        {
            for (int i = 0; i < excludes.Length; i++)
            {
                if (string.IsNullOrEmpty(excludes[i])) continue;
                ex.Add(excludes[i].TrimEnd('\\') + "\\");
            }
        }

        for (int r = 0; r < roots.Length; r++)
        {
            string root = roots[r];
            if (string.IsNullOrEmpty(root)) continue;
            if (!root.EndsWith("\\")) root += "\\";

            Stack<string> stack = new Stack<string>();
            stack.Push(root);

            while (stack.Count > 0)
            {
                string dir = stack.Pop();

                bool skip = false;
                for (int i = 0; i < ex.Count; i++)
                {
                    if (dir.StartsWith(ex[i], StringComparison.OrdinalIgnoreCase)) { skip = true; break; }
                }
                if (skip) continue;

                try
                {
                    string[] subs = Directory.GetDirectories(LongPath(dir));
                    for (int i = 0; i < subs.Length; i++)
                    {
                        string s = subs[i];
                        if (s.StartsWith(@"\\?\")) s = s.Substring(4);
                        try
                        {
                            FileAttributes at = File.GetAttributes(LongPath(s));
                            if ((at & FileAttributes.ReparsePoint) != 0) continue;
                        }
                        catch { continue; }
                        stack.Push(s);
                    }
                }
                catch { }

                try
                {
                    string[] files = Directory.GetFiles(LongPath(dir));
                    for (int i = 0; i < files.Length; i++)
                    {
                        string f = files[i];
                        if (f.StartsWith(@"\\?\")) f = f.Substring(4);
                        string ext = Path.GetExtension(f);
                        bool match = false;
                        for (int j = 0; j < extensions.Length; j++)
                        {
                            if (string.Equals(ext, extensions[j], StringComparison.OrdinalIgnoreCase)) { match = true; break; }
                        }
                        if (!match) continue;
                        if (seen.Add(f))
                        {
                            result.Add(f);
                            if (maxFiles > 0 && result.Count >= maxFiles) return result.ToArray();
                        }
                    }
                }
                catch { }
            }
        }
        return result.ToArray();
    }
}
'@

if (-not ('DllAudit' -as [type])) {
    Add-Type -TypeDefinition $csSource -Language CSharp -ErrorAction Stop
}
# =====================================================================================
#  PE analysis: exports, imports, strings -> cheat / proxy DLL indicators
# =====================================================================================
$csPe = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

public class PeResult
{
    public bool IsPe;
    public bool Is64;
    public int ExportCount;
    public int ForwarderCount;
    public int ImportDllCount;
    public double ProxyOverlap;
    public string[] Exports;
    public string[] ImportDlls;
    public int Score;
    public int StrongCount;
    public string[] Indicators;
    public string[] Samples;
    public string Verdict;
}

public static class PeScan
{
    private class PeFile
    {
        public byte[] B;
        public bool IsPe;
        public bool Is64;
        public List<string> Exports = new List<string>();
        public int Forwarders;
        public List<string> ImportDlls = new List<string>();
        public int[] Va = new int[0];
        public int[] Vs = new int[0];
        public int[] Raw = new int[0];
        public int[] Rsz = new int[0];

        public int RvaToOff(int rva)
        {
            for (int i = 0; i < Va.Length; i++)
            {
                int size = Math.Max(Vs[i], Rsz[i]);
                if (rva >= Va[i] && rva < Va[i] + size) return Raw[i] + (rva - Va[i]);
            }
            return -1;
        }
    }

    private class Ind
    {
        public string Name;
        public Regex Rx;
        public int Score;
        public bool Strong;
        public Ind(string n, string p, int s, bool strong) { Name = n; Rx = new Regex(p, RegexOptions.IgnoreCase | RegexOptions.Compiled); Score = s; Strong = strong; }
    }

    private static List<Ind> _inds;

    private static List<Ind> Inds()
    {
        if (_inds != null) return _inds;
        List<Ind> l = new List<Ind>();
        l.Add(new Ind("reads process memory (ReadProcessMemory)", @"\bReadProcessMemory\b|NtReadVirtualMemory|ZwReadVirtualMemory", 4, false));
        l.Add(new Ind("writes process memory (WriteProcessMemory)", @"\bWriteProcessMemory\b|NtWriteVirtualMemory|ZwWriteVirtualMemory", 4, false));
        l.Add(new Ind("allocates memory in a remote process (VirtualAllocEx)", @"\bVirtualAllocEx\b", 3, false));
        l.Add(new Ind("creates a remote thread", @"CreateRemoteThread|RtlCreateUserThread|NtCreateThreadEx", 4, false));
        l.Add(new Ind("hooking / injection", @"SetWindowsHookEx|ManualMap|QueueUserAPC|NtMapViewOfSection", 3, false));
        l.Add(new Ind("kernel R/W primitives", @"MmCopyVirtualMemory|KeStackAttachProcess|PsLookupProcessByProcessId|IoCreateDevice|KeBugCheck", 6, true));
        l.Add(new Ind("abuses a vulnerable kernel driver", @"RTCore64|iqvw64e|WinRing0|gdrv\.sys|DBUtil\.sys|physmem\.sys", 8, true));
        l.Add(new Ind("service DLL hijack (PcaSvc / winloc)", @"PcaSvc\b|\bwinloc\b", 6, true));
        l.Add(new Ind("writes ServiceDll registry values", @"ServiceDll", 3, false));
        l.Add(new Ind("csrss tampering", @"\bcsrss\b", 6, true));
        l.Add(new Ind("AMSI / ETW / debugger evasion", @"AmsiScanBuffer|AmsiInitialize|EtwEventWrite|ThreadHideFromDebugger|NtSetInformationThread", 4, false));
        l.Add(new Ind("anti-debug", @"IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess", 2, false));
        l.Add(new Ind("targets Minecraft", @"minecraft|net\.minecraft|lunarclient|badlion|fabricmc|optifine", 6, true));
        l.Add(new Ind("JVM / LWJGL", @"lwjgl|jvm\.dll|jvmti", 3, false));
        l.Add(new Ind("ImGui overlay", @"imgui|imgui_impl", 4, true));
        l.Add(new Ind("cheat features (aimbot/esp/killaura)", @"aimbot|triggerbot|killaura|autoclicker|hitbox|antiknockback|nuker|wallhack|playeresp|itemesp|godmode|god mode|noclip|no clip|magic.?bullet|silent.?aim|aim.?assist|ragebot|fakelag|hitchance|skeleton.?esp|ped.?esp|lock.?on", 5, true));
        l.Add(new Ind("known cheat menu name (Eulen / RedEngine / ...)", @"\beulen\b|redengine|\bskeet\b|gamesense|neverlose|onetap|\bfatality\b", 8, true));
        l.Add(new Ind("GTA/FiveM cheat natives", @"SET_PLAYER_INVINCIBLE|SET_ENTITY_INVINCIBLE|GIVE_WEAPON_TO_PED|SET_ENTITY_COORDS_NO_OFFSET|SET_PLAYER_WANTED_LEVEL", 6, true));
        l.Add(new Ind("cheat/hack/bypass keywords", @"\bcheat\b|\bhack\b|\bbypass\b|\binjector\b", 2, false));
        l.Add(new Ind("HWID / auth", @"hwid|auth\.gg|keyauth", 4, true));
        l.Add(new Ind("Discord webhook (exfiltration)", @"discord(app)?\.com/api/webhooks", 5, true));
        l.Add(new Ind("input simulation (autoclicker)", @"GetAsyncKeyState|SendInput|mouse_event|keybd_event", 2, false));
        l.Add(new Ind("undocumented NT APIs", @"NtQuerySystemInformation|NtUnmapViewOfSection|NtProtectVirtualMemory", 2, false));
        _inds = l;
        return _inds;
    }

    private static string LongPath(string p)
    {
        if (p == null) return null;
        if (p.Length >= 248 && !p.StartsWith(@"\\?\")) return @"\\?\" + p;
        return p;
    }

    private static byte[] ReadAll(string path, int max)
    {
        using (FileStream fs = new FileStream(LongPath(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            int len = (int)Math.Min(fs.Length, max);
            byte[] buf = new byte[len];
            int off = 0;
            while (off < len)
            {
                int r = fs.Read(buf, off, len - off);
                if (r <= 0) break;
                off += r;
            }
            if (off < buf.Length) Array.Resize(ref buf, off);
            return buf;
        }
    }

    private static string CStr(byte[] b, int off)
    {
        if (off < 0 || off >= b.Length) return "";
        int end = off;
        while (end < b.Length && b[end] != 0 && end - off < 300) end++;
        return Encoding.ASCII.GetString(b, off, end - off);
    }

    private static PeFile Load(string path)
    {
        PeFile p = new PeFile();
        try
        {
            byte[] b = ReadAll(path, 96 * 1024 * 1024);
            p.B = b;
            if (b.Length < 0x100 || b[0] != 0x4D || b[1] != 0x5A) return p;

            int peOff = BitConverter.ToInt32(b, 0x3C);
            if (peOff <= 0 || peOff + 0x18 >= b.Length) return p;
            if (b[peOff] != 0x50 || b[peOff + 1] != 0x45) return p;
            p.IsPe = true;

            int coff = peOff + 4;
            int numSections = BitConverter.ToUInt16(b, coff + 2);
            int sizeOpt = BitConverter.ToUInt16(b, coff + 16);
            int opt = coff + 20;
            ushort magic = BitConverter.ToUInt16(b, opt);
            p.Is64 = (magic == 0x20B);
            int ddOff = opt + (p.Is64 ? 112 : 96);

            int secOff = opt + sizeOpt;
            if (numSections < 0 || numSections > 96) numSections = 0;
            p.Va = new int[numSections];
            p.Vs = new int[numSections];
            p.Raw = new int[numSections];
            p.Rsz = new int[numSections];
            for (int i = 0; i < numSections; i++)
            {
                int so = secOff + i * 40;
                if (so + 40 > b.Length) break;
                p.Vs[i] = BitConverter.ToInt32(b, so + 8);
                p.Va[i] = BitConverter.ToInt32(b, so + 12);
                p.Rsz[i] = BitConverter.ToInt32(b, so + 16);
                p.Raw[i] = BitConverter.ToInt32(b, so + 20);
            }

            // importy
            if (ddOff + 24 <= b.Length)
            {
                int impRva = BitConverter.ToInt32(b, ddOff + 8);
                int off = p.RvaToOff(impRva);
                int guard = 0;
                while (off > 0 && off + 20 <= b.Length && guard++ < 512)
                {
                    int nameRva = BitConverter.ToInt32(b, off + 12);
                    if (nameRva == 0) break;
                    string dll = CStr(b, p.RvaToOff(nameRva));
                    if (dll.Length > 0) p.ImportDlls.Add(dll);
                    off += 20;
                }
            }

            // eksporty
            if (ddOff + 16 <= b.Length)
            {
                int expRva = BitConverter.ToInt32(b, ddOff);
                int expSize = BitConverter.ToInt32(b, ddOff + 4);
                int eoff = p.RvaToOff(expRva);
                if (eoff > 0 && eoff + 40 <= b.Length)
                {
                    int numNames = BitConverter.ToInt32(b, eoff + 24);
                    int addrFuncs = p.RvaToOff(BitConverter.ToInt32(b, eoff + 28));
                    int addrNames = p.RvaToOff(BitConverter.ToInt32(b, eoff + 32));
                    int addrOrds = p.RvaToOff(BitConverter.ToInt32(b, eoff + 36));
                    if (numNames < 0 || numNames > 65535) numNames = 0;
                    for (int i = 0; i < numNames; i++)
                    {
                        int nRva = BitConverter.ToInt32(b, addrNames + i * 4);
                        string nm = CStr(b, p.RvaToOff(nRva));
                        if (nm.Length == 0) continue;
                        p.Exports.Add(nm);
                        int ord = BitConverter.ToUInt16(b, addrOrds + i * 2);
                        int fRva = BitConverter.ToInt32(b, addrFuncs + ord * 4);
                        if (fRva >= expRva && fRva < expRva + expSize) p.Forwarders++;
                    }
                }
            }
        }
        catch { }
        return p;
    }

    private static void ExtractStrings(byte[] b, HashSet<string> set, int maxChars)
    {
        int total = 0;
        int i = 0;
        while (i < b.Length && total < maxChars)
        {
            if (b[i] >= 0x20 && b[i] < 0x7F)
            {
                int s = i;
                while (i < b.Length && b[i] >= 0x20 && b[i] < 0x7F) i++;
                int len = i - s;
                if (len >= 5 && len <= 200) { string v = Encoding.ASCII.GetString(b, s, len); if (set.Add(v)) total += len; }
            }
            else i++;
        }

        i = 0;
        while (i + 1 < b.Length && total < maxChars)
        {
            if (b[i] >= 0x20 && b[i] < 0x7F && b[i + 1] == 0)
            {
                int s = i;
                while (i + 1 < b.Length && b[i] >= 0x20 && b[i] < 0x7F && b[i + 1] == 0) i += 2;
                int len = (i - s) / 2;
                if (len >= 4 && len <= 200) { string v = Encoding.Unicode.GetString(b, s, len * 2); if (set.Add(v)) total += len; }
            }
            else i++;
        }
    }

    public static PeResult Analyze(string path, string comparePath)
    {
        PeResult r = new PeResult();
        r.Exports = new string[0];
        r.ImportDlls = new string[0];
        r.Indicators = new string[0];
        r.Samples = new string[0];
        r.Verdict = "";
        try
        {
            PeFile p = Load(path);
            if (!p.IsPe) return r;

            r.IsPe = true;
            r.Is64 = p.Is64;
            r.ExportCount = p.Exports.Count;
            r.ForwarderCount = p.Forwarders;
            r.ImportDllCount = p.ImportDlls.Count;
            r.Exports = p.Exports.ToArray();
            r.ImportDlls = p.ImportDlls.ToArray();

            if (!string.IsNullOrEmpty(comparePath))
            {
                PeFile c = Load(comparePath);
                if (c.IsPe && c.Exports.Count > 0 && p.Exports.Count > 0)
                {
                    HashSet<string> set = new HashSet<string>(c.Exports, StringComparer.OrdinalIgnoreCase);
                    int both = 0;
                    for (int i = 0; i < p.Exports.Count; i++) if (set.Contains(p.Exports[i])) both++;
                    r.ProxyOverlap = (double)both / p.Exports.Count;
                }
            }

            List<string> inds = new List<string>();
            List<string> samples = new List<string>();
            int score = 0;
            int strong = 0;

            if (r.ForwarderCount > 0)
            {
                inds.Add("forwarded exports (typical proxy DLL)");
                score += 4;
                strong++;
            }
            if (r.ProxyOverlap >= 0.6 && r.ExportCount >= 5)
            {
                inds.Add("proxy DLL: exports " + Math.Round(r.ProxyOverlap * 100) + "% of the system DLL exports");
                score += 10;
                strong++;
            }

            // huge legitimate binaries (CEF, Unity GameAssembly, Electron) contain every keyword known,
            // so string heuristics are only applied to reasonably sized modules
            bool skipStrings = p.B != null && p.B.Length > 30 * 1024 * 1024;
            if (!skipStrings)
            {
                HashSet<string> strings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                ExtractStrings(p.B, strings, 4000000);
                StringBuilder sb = new StringBuilder(4000000);
                foreach (string s in strings) { sb.Append(s).Append('\n'); if (sb.Length > 4000000) break; }
                string text = sb.ToString();

                List<Ind> list = Inds();
                for (int i = 0; i < list.Count; i++)
                {
                    Match m = list[i].Rx.Match(text);
                    if (m.Success)
                    {
                        inds.Add(list[i].Name);
                        score += list[i].Score;
                        if (list[i].Strong) strong++;
                        if (samples.Count < 12) samples.Add(m.Value);
                    }
                }
            }

            r.Score = score;
            r.StrongCount = strong;
            r.Indicators = inds.ToArray();
            r.Samples = samples.ToArray();
            if (score >= 12 && strong >= 2) r.Verdict = "CHEAT";
            else if (score >= 8 && strong >= 2) r.Verdict = "Suspicious";
            else r.Verdict = "Clean";
        }
        catch { }
        return r;
    }
}
'@

if (-not ('PeScan' -as [type])) {
    Add-Type -TypeDefinition $csPe -Language CSharp -ErrorAction Stop
}

# =====================================================================================
#  Reference data
# =====================================================================================
Write-Host ''
Write-Host '============================================================' -ForegroundColor DarkCyan
Write-Host ' CHECKINGMETHODS - whole-machine DLL audit' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor DarkCyan
Write-Host (" Computer : {0}" -f $env:COMPUTERNAME)
Write-Host (" User     : {0}" -f $env:USERNAME)
Write-Host (" Admin    : {0}" -f $isAdmin) -ForegroundColor (@{ $true = 'Green'; $false = 'Yellow' }[$isAdmin])
Write-Host (" Reports  : {0}" -f $OutputFolder)
if ($script:FiveMRoots.Count -gt 0) {
    Write-Host (" FiveM    : {0}" -f ($script:FiveMRoots -join '; ')) -ForegroundColor DarkGray
}
else {
    Write-Host ' FiveM    : not found (no FiveM folders detected)' -ForegroundColor DarkGray
}
Write-Host ''

if (-not $isAdmin) {
    Write-Host ' WARNING: not running as Administrator - some folders (Windows, Program Files,' -ForegroundColor Yellow
    Write-Host '          other users processes) will be skipped.' -ForegroundColor Yellow
    Write-Host ''
}

# --- nazwy DLL, ktore wystepuja w System32 / SysWOW64 --------------------------------
Write-Progress -Id 0 -Activity 'Preparing' -Status 'Indexing system DLL names...'
$script:SysNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($d in @("$env:windir\System32", "$env:windir\SysWOW64")) {
    if (Test-Path -LiteralPath $d) {
        foreach ($f in [System.IO.Directory]::EnumerateFiles($d, '*.dll')) { [void]$script:SysNames.Add([System.IO.Path]::GetFileName($f)) }
    }
}

# DLL redystrybuowalne - legalnie leza przy aplikacjach, nie traktujemy ich jako hijack
$script:RedistRx = [regex]'(?i)^(api-ms-win-|ext-ms-|msvcp\d|msvcr\d|vcruntime\d|vccorlib\d|concrt\d|ucrtbase[d]?\.dll$|mfc\d|atl\d|vcomp\d|d3dcompiler_\d|d3dx\d|xinput\d|vulkan-1|dxcompiler|dxil|onnxruntime|directml|icu|libcef|chrome_elf|mono-2\.0|sqlite3|swiftshader|libegl|libglesv2|vk_swiftshader|nvngx)'

# --- prefiksy sciezek ----------------------------------------------------------------
$script:SysPrefixes = @(
    "$env:windir\System32",
    "$env:windir\SysWOW64",
    "$env:windir\WinSxS",
    "$env:windir\servicing",
    "$env:windir\System32\DriverStore"
) | ForEach-Object { $_.TrimEnd('\') + '\' }

$script:UserPrefixes = @(
    "$env:SystemDrive\Users",
    "$env:ProgramData",
    "$env:windir\Temp",
    "$env:SystemDrive\Temp",
    "$env:SystemDrive\Windows\Tasks"
) | ForEach-Object { $_.TrimEnd('\') + '\' }

# --- exclusions ----------------------------------------------------------------------
$excludes = New-Object System.Collections.Generic.List[string]
$defaultExcludes = @(
    "$env:windir\Installer",
    "$env:windir\assembly",
    "$env:windir\Microsoft.NET\assembly",
    "$env:windir\SoftwareDistribution",
    "$env:SystemDrive\`$Recycle.Bin",
    "$env:SystemDrive\System Volume Information",
    "$env:SystemDrive\Recovery"
)
if (-not $IncludeWinSxS) {
    $defaultExcludes += "$env:windir\WinSxS"
    $defaultExcludes += "$env:windir\servicing"
}
foreach ($e in $defaultExcludes) { if ($e) { [void]$excludes.Add($e) } }
if ($ExcludePath) { foreach ($e in $ExcludePath) { if ($e) { [void]$excludes.Add($e) } } }
[void]$excludes.Add($OutputFolder)

# --- scan roots ----------------------------------------------------------------------
if ((-not $Path -or $Path.Count -eq 0) -and $FiveMOnly) { $Path = @($script:FiveMRoots) }
if (-not $Path -or $Path.Count -eq 0) {
    $Path = @()
    foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
        if ($drv.DriveType -eq [System.IO.DriveType]::Fixed -and $drv.IsReady) { $Path += $drv.RootDirectory.FullName }
    }
}

# =====================================================================================
#  Worker - classify one file
# =====================================================================================
$worker = {
    param($WorkerId, $Queue, $Counters, $SysNames, $SysPrefixes, $UserPrefixes, $RedistRx, $Findings, $Source, $FiveMPrefixes, $FiveMPlugins, $FiveMBin, $TrustedRx)

    $local = 0
    $item = $null

    while ($true) {
        if ($Queue.IsCompleted -and $Queue.Count -eq 0) { break }
        $got = $false
        try { $got = $Queue.TryTake([ref]$item, 200) } catch { break }
        if (-not $got) { continue }

        $local++
        try {
            $sig = [DllAudit]::CheckSignature($item)
        }
        catch {
            $sig = $null
        }
        if ($null -eq $sig) { $Counters[$WorkerId] = $local; continue }

        $status = [string]$sig.Status
        $signer = [string]$sig.Signer
        $name = [System.IO.Path]::GetFileName($item)

        if ($status -eq 'Valid' -or $status -eq 'ValidCatalog') {
            $signedOk = $true
        } else {
            $signedOk = $false
        }

        $isSysName = $SysNames.Contains($name) -and -not $RedistRx.IsMatch($name)

        $isSysPath = $false
        foreach ($p in $SysPrefixes) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isSysPath = $true; break } }

        $isFiveM = $false
        foreach ($p in $FiveMPrefixes) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isFiveM = $true; break } }
        $isFiveMPlugins = $item.StartsWith($FiveMPlugins, [StringComparison]::OrdinalIgnoreCase)
        $isFiveMBin = $item.StartsWith($FiveMBin, [StringComparison]::OrdinalIgnoreCase)

        $sev = $null
        $reason = $null
        $signal = $false

        $isStore = $item.StartsWith("$env:ProgramFiles\WindowsApps\", [StringComparison]::OrdinalIgnoreCase)

        if ($status -eq 'BadDigest') {
            $sev = 'Critical'
            $reason = 'Signature does not match the file content (file modified after signing)'
            $signal = $true
        }
        elseif ($status -eq 'Invalid') {
            $sev = 'High'
            $reason = 'Signature present but invalid (chain / format error)'
            $signal = $true
        }
        elseif ($isSysName -and -not $isSysPath -and -not $isStore) {
            if ($status -eq 'Unsigned') {
                $sev = 'High'
                $reason = "Name matches system DLL '$name', file is unsigned and outside the system folders - proxy DLL / DLL sideloading candidate"
                $signal = $true
            }
            elseif ($status -eq 'UntrustedRoot') {
                $sev = 'High'
                $reason = "Name matches system DLL '$name' with an untrusted signature - proxy DLL candidate"
                $signal = $true
            }
            elseif ($signedOk) {
                if ($signer -match 'Microsoft') {
                    $sev = 'Low'
                    $reason = "Copy of a system DLL name ('$name') outside the system folders, signed by Microsoft"
                }
                else {
                    $sev = 'Medium'
                    $reason = "Name matches system DLL '$name', signed by another publisher - belongs to the app in most cases"
                }
            }
            else {
                $sev = 'Medium'
                $reason = "Name matches system DLL '$name', signature status: $status"
            }
        }
        elseif (-not $signedOk -and -not $isStore) {
            $inUser = $false
            foreach ($p in $UserPrefixes) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $inUser = $true; break } }

            if ($status -eq 'UntrustedRoot') {
                $sev = 'Medium'
                $reason = 'Signed with an untrusted / self-signed certificate'
            }
            elseif ($status -eq 'Expired') {
                $sev = 'Low'
                $reason = 'Signing certificate expired (no timestamp)'
            }
            elseif ($status -eq 'Error') {
                $sev = 'Info'
                $reason = 'Cannot read / verify the file'
            }
            elseif ($inUser) {
                $sev = 'High'
                $reason = 'Unsigned file in a user-writable location'
                # a module actually mapped into a running process straight from Temp / Downloads / Desktop
                if ($Source -eq 'LoadedModule' -and $item -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\') {
                    $sev = 'Critical'
                    $reason = 'Unsigned DLL loaded into a running process from a Temp / Downloads / Desktop folder - injection candidate'
                    $signal = $true
                }
            }
            else {
                $sev = 'Medium'
                $reason = 'Unsigned file'
            }
        }

        if ($sev) {
            $company = ''
            $descr = ''
            try {
                $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($item)
                $company = [string]$vi.CompanyName
                $descr = [string]$vi.FileDescription
            }
            catch { }

            $isReshade = ($company -match 'crosire') -or ($descr -match 'ReShade|DXVK')

            # unsigned DLL dropped into FiveM.app\plugins -> client plugin / cheat candidate
            if ($isFiveMPlugins -and -not $signedOk -and -not $isReshade) {
                if (-not $sev -or $sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') {
                    $sev = 'High'
                    $reason = 'Unsigned DLL in the FiveM plugins folder (client plugin) - mod / cheat candidate'
                }
                $signal = $true
            }

            $verdict = ''
            $score = 0
            $overlap = 0.0
            $inds = ''

            # --- PE analysis: only unsigned / invalid-signature candidates, signed binaries are noise ---
            if (-not $signedOk -and -not $isReshade -and $status -ne 'Error' -and -not $TrustedRx.IsMatch($name)) {
                $sysCmp = $null
                if (-not $isSysPath -and $isSysName) {
                    $cand = Join-Path "$env:windir\System32" $name
                    if (Test-Path -LiteralPath $cand) { $sysCmp = $cand }
                }
                $pe = $null
                try { $pe = [PeScan]::Analyze($item, $sysCmp) } catch { }

                if ($pe -and $pe.IsPe) {
                    $score = [int]$pe.Score
                    $strong = [int]$pe.StrongCount
                    $overlap = [math]::Round([double]$pe.ProxyOverlap, 2)
                    $inds = (@($pe.Indicators) -join '; ')

                    if ($overlap -ge 0.5 -and $pe.ExportCount -ge 1 -and -not $RedistRx.IsMatch($name)) {
                        $sameAsSystem = $false
                        if ($sysCmp) {
                            try {
                                $h1 = [DllAudit]::Sha256($item)
                                $h2 = [DllAudit]::Sha256($sysCmp)
                                if ($h1 -and $h2 -and $h1 -eq $h2) { $sameAsSystem = $true }
                            }
                            catch { }
                        }
                        if ($sameAsSystem) {
                            $verdict = 'System copy'
                            $sev = 'Low'
                            $reason = "Byte-identical copy of system DLL '$name' (same SHA256) - most likely harmless"
                            $signal = $false
                        }
                        else {
                            $verdict = 'PROXY DLL'
                            $sev = 'Critical'
                            $reason = "PROXY DLL: exports $([int]($overlap * 100))% of the functions of system DLL '$name' and lives outside the system folders - classic cheat loader (DLL sideloading)"
                            $signal = $true
                        }
                    }
                    elseif ($score -ge 12 -and $strong -ge 2) {
                        $verdict = 'CHEAT'
                        $sev = 'Critical'
                        $reason = "Cheat indicators in PE (score $score): $inds"
                        $signal = $true
                    }
                    elseif ($score -ge 8 -and $strong -ge 1) {
                        $verdict = 'Suspicious'
                        if ($sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') { $sev = 'High' }
                        $reason = "$reason | PE (score $score): $inds"
                        $signal = $true
                    }
                    else {
                        $verdict = 'Clean'
                    }
                }
            }

            # FiveM.app\bin is the official FiveM build - do not report generic noise from it
            if ($isFiveMBin -and $verdict -ne 'PROXY DLL' -and $verdict -ne 'CHEAT' -and $sev -ne 'Critical') {
                $verdict = ''
                $sev = 'Low'
                $reason = 'FiveM built-in component (not reported)'
                $signal = $false
            }

            # ReShade / DXVK = legitimate post-processing injector (e.g. FiveM plugins\dxgi.dll) - never flag
            if ($isReshade) {
                $verdict = 'ReShade/DXVK'
                $sev = 'Low'
                $reason = 'ReShade/DXVK - well-known legitimate post-processing injector (FiveM / graphics mods)'
                $signal = $false
            }

            # NOTE: no per-app exceptions for system-DLL names. dwrite.dll / version.dll / dxgi.dll
            # etc. dropped outside System32 are the classic cheat loader pattern - always reported.

            $hash = $null
            if ($sev -ne 'Info') {
                try { $hash = [DllAudit]::Sha256($item) } catch { }
            }
            $fi = $null
            try { $fi = New-Object System.IO.FileInfo $item } catch { }

            $Findings.Enqueue([pscustomobject]@{
                Severity = $sev
                Signal   = $signal
                Status   = $status
                Verdict  = $verdict
                FiveM    = $isFiveM
                Source   = $Source
                FileName = $name
                Path     = $item
                Signer   = $signer
                Company  = $company
                Describe = $descr
                Reason   = $reason
                Indicators = $inds
                Score    = $score
                Proxy    = $overlap
                LoadedBy = ''
                SizeBytes = if ($fi) { $fi.Length } else { 0 }
                LastWrite = if ($fi) { $fi.LastWriteTime } else { $null }
                SHA256   = $hash
            })
        }

        $Counters[$WorkerId] = $local
    }
    $Counters[$WorkerId] = $local
}

# =====================================================================================
#  Runspace pool
# =====================================================================================
function Invoke-DllCheckPool {
    param([string[]]$Files, [string]$Source)

    if (-not $Files -or $Files.Count -eq 0) { return @() }

    $threads = [Math]::Min($Throttle, [Math]::Max(1, $Files.Count))
    $queue = [DllAudit]::CreateQueue($Files)
    $counters = New-Object 'long[]' $threads
    $findings = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()

    $pool = [runspacefactory]::CreateRunspacePool(1, $threads)
    $pool.Open()
    $handles = New-Object System.Collections.ArrayList

    for ($i = 0; $i -lt $threads; $i++) {
        $ps = [powershell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($worker)
        [void]$ps.AddArgument($i)
        [void]$ps.AddArgument($queue)
        [void]$ps.AddArgument($counters)
        [void]$ps.AddArgument($script:SysNames)
        [void]$ps.AddArgument($script:SysPrefixes)
        [void]$ps.AddArgument($script:UserPrefixes)
        [void]$ps.AddArgument($script:RedistRx)
        [void]$ps.AddArgument($findings)
        [void]$ps.AddArgument($Source)
        [void]$ps.AddArgument($script:FiveMPrefixes)
        [void]$ps.AddArgument($script:FiveMPluginsPrefix)
        [void]$ps.AddArgument($script:FiveMBinPrefix)
        [void]$ps.AddArgument($script:TrustedRx)
        $h = $ps.BeginInvoke()
        [void]$handles.Add([pscustomobject]@{ PS = $ps; Handle = $h })
    }

    $total = $Files.Count
    $last = -1
    while ($true) {
        $done = 0L
        for ($j = 0; $j -lt $counters.Length; $j++) { $done += $counters[$j] }
        if ($done -gt $total) { $done = $total }
        $pct = [int](($done * 100) / [Math]::Max(1, $total))
        if ($pct -ne $last) {
            Write-Progress -Id 1 -Activity "Scanning DLLs ($Source)" -Status ("{0:N0} / {1:N0}" -f $done, $total) -PercentComplete $pct
            $last = $pct
        }
        $alive = $false
        foreach ($h in $handles) { if (-not $h.Handle.IsCompleted) { $alive = $true; break } }
        if (-not $alive) { break }
        Start-Sleep -Milliseconds 400
    }
    Write-Progress -Id 1 -Activity "Scanning DLLs ($Source)" -Completed

    foreach ($h in $handles) {
        try { [void]$h.PS.EndInvoke($h.Handle) } catch { }
        try { $h.PS.Dispose() } catch { }
    }
    try { $pool.Close(); $pool.Dispose() } catch { }

    $out = New-Object System.Collections.Generic.List[object]
    $row = $null
    while ($findings.TryDequeue([ref]$row)) { $out.Add($row) }
    return $out
}
# =====================================================================================
#  Phase 1 - modules loaded by running processes
# =====================================================================================
$script:ModuleMap = @{}
$all = New-Object System.Collections.Generic.List[object]

if (-not $SkipLoadedModules) {
    Write-Host '[1/3] Reading modules loaded by running processes...' -ForegroundColor Cyan
    foreach ($proc in (Get-Process -ErrorAction SilentlyContinue)) {
        if ($FiveMOnly -and $proc.ProcessName -notmatch '^FiveM') { continue }
        try {
            foreach ($m in $proc.Modules) {
                $mp = $m.FileName
                if (-not $mp) { continue }
                if (-not $script:ModuleMap.ContainsKey($mp)) {
                    $script:ModuleMap[$mp] = New-Object System.Collections.Generic.List[string]
                }
                if ($script:ModuleMap[$mp].Count -lt 4) { $script:ModuleMap[$mp].Add($proc.ProcessName) }
            }
        }
        catch { }
    }

    $extSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $Extensions) { [void]$extSet.Add($e) }

    $exclArr = $excludes.ToArray()
    $mods = New-Object System.Collections.Generic.List[string]
    foreach ($k in $script:ModuleMap.Keys) {
        if (-not $extSet.Contains([System.IO.Path]::GetExtension($k))) { continue }
        $isSys = $false
        foreach ($pfx in $script:SysPrefixes) {
            if ($k.StartsWith($pfx, [StringComparison]::OrdinalIgnoreCase)) { $isSys = $true; break }
        }
        if (-not $isSys) {
            $skip = $false
            foreach ($ex in $exclArr) { if ($k.StartsWith($ex, [StringComparison]::OrdinalIgnoreCase)) { $skip = $true; break } }
            if (-not $skip) { $mods.Add($k) }
        }
    }

    # --- ghost modules: mapped into a process but the file no longer exists on disk ---
    foreach ($k in @($script:ModuleMap.Keys)) {
        if ($k -notmatch '^[A-Za-z]:\\') { continue }
        if (Test-Path -LiteralPath $k) { continue }
        $procs = (($script:ModuleMap[$k] | Select-Object -Unique) -join ', ')
        $all.Add([pscustomobject]@{
            Severity = 'Critical'; Signal = $true; Status = 'Deleted'; Verdict = 'GHOST MODULE'; FiveM = $false
            Source = 'LoadedModule'; FileName = [System.IO.Path]::GetFileName($k); Path = $k; Signer = ''; Company = ''; Describe = ''
            Reason = 'Module is mapped into a running process, but the file was DELETED from disk (injected / self-deleting cheat?)'
            Indicators = ''; Score = 0; Proxy = 0; LoadedBy = $procs; SizeBytes = 0; LastWrite = $null; SHA256 = ''
        })
    }

    # --- module loaded into a FiveM process from a user-writable path outside FiveM ---
    foreach ($kv in $script:ModuleMap.GetEnumerator()) {
        $isFivemProc = $false
        foreach ($pn in $kv.Value) { if ($pn -match '^FiveM') { $isFivemProc = $true; break } }
        if (-not $isFivemProc) { continue }
        $mp = $kv.Key
        $inFiveM = $false
        foreach ($pfx in $script:FiveMPrefixes) { if ($mp.StartsWith($pfx, [StringComparison]::OrdinalIgnoreCase)) { $inFiveM = $true; break } }
        if ($inFiveM) { continue }
        $inUser = $false
        foreach ($pfx in $script:UserPrefixes) { if ($mp.StartsWith($pfx, [StringComparison]::OrdinalIgnoreCase)) { $inUser = $true; break } }
        if (-not $inUser) { continue }
        if ($mp -match '\\FiveM') { continue }
        $procs = (($kv.Value | Select-Object -Unique) -join ', ')
        $all.Add([pscustomobject]@{
            Severity = 'High'; Signal = $true; Status = 'Unsigned'; Verdict = 'INJECTED'; FiveM = $true
            Source = 'LoadedModule'; FileName = [System.IO.Path]::GetFileName($mp); Path = $mp; Signer = ''; Company = ''; Describe = ''
            Reason = 'Module loaded into a FiveM process from a user-writable path outside the FiveM folder - injection / overlay candidate'
            Indicators = ''; Score = 0; Proxy = 0; LoadedBy = $procs; SizeBytes = 0; LastWrite = $null; SHA256 = ''
        })
    }

    Write-Host ("      Unique modules in processes: {0:N0} | to check: {1:N0}" -f $script:ModuleMap.Count, $mods.Count) -ForegroundColor DarkGray
    $loadedRes = Invoke-DllCheckPool -Files $mods.ToArray() -Source 'LoadedModule'
    foreach ($r in $loadedRes) { $all.Add($r) }
    Write-Host ("      Findings: {0:N0} (signal only are reported by default)" -f $loadedRes.Count) -ForegroundColor DarkGray
    Write-Host ''
}

# =====================================================================================
#  Phase 2 - index the disks
# =====================================================================================
Write-Host '[2/3] Indexing DLL files on disks (this can take a while)...' -ForegroundColor Cyan
Write-Host ("      Roots: {0}" -f ($Path -join ', ')) -ForegroundColor DarkGray
Write-Host ("      Excluded: {0}" -f ($excludes.ToArray() -join '; ')) -ForegroundColor DarkGray

$swIndex = [System.Diagnostics.Stopwatch]::StartNew()
$files = [DllAudit]::EnumerateFiles($Path, $excludes.ToArray(), $Extensions, $MaxFiles)
$swIndex.Stop()

Write-Host ("      Files found: {0:N0}  (indexed in {1:N1}s)" -f $files.Count, $swIndex.Elapsed.TotalSeconds) -ForegroundColor DarkGray
Write-Host ''

# =====================================================================================
#  Phase 3 - verify signatures
# =====================================================================================
Write-Host ("[3/3] Verifying signatures ({0} threads)..." -f $Throttle) -ForegroundColor Cyan
$swScan = [System.Diagnostics.Stopwatch]::StartNew()
$diskRes = Invoke-DllCheckPool -Files $files -Source 'Disk'
$swScan.Stop()
foreach ($r in $diskRes) { $all.Add($r) }

Write-Host ("      Scan time: {0:N1} min" -f $swScan.Elapsed.TotalMinutes) -ForegroundColor DarkGray
Write-Host ''

# =====================================================================================
#  Phase 4 - deleted DLL traces: ServiceDll targets + unresolved EXE imports
# =====================================================================================
Write-Host '[+] Checking ServiceDll targets and EXE imports for missing (deleted) DLLs...' -ForegroundColor Cyan

$knownNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($f in $files) { [void]$knownNames.Add([System.IO.Path]::GetFileName($f)) }
foreach ($n in $script:SysNames) { [void]$knownNames.Add($n) }
# system components that are not .dll (winspool.drv, .ocx, .cpl, .sys, ...) - avoid false "missing DLL"
foreach ($sysDir in @("$env:windir\System32", "$env:windir\SysWOW64")) {
    try {
        foreach ($sf in [System.IO.Directory]::GetFiles($sysDir)) { [void]$knownNames.Add([System.IO.Path]::GetFileName($sf)) }
    }
    catch { }
}

# service DLLs that point to a missing file
$svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
foreach ($svc in Get-ChildItem -LiteralPath $svcRoot -ErrorAction SilentlyContinue) {
    try {
        $pp = Get-ItemProperty -LiteralPath (Join-Path $svc.PSPath 'Parameters') -Name 'ServiceDll' -ErrorAction SilentlyContinue
        if (-not $pp) { continue }
        $dll = ([string]$pp.ServiceDll).Trim('"')
        $dll = $dll -replace '(?i)^\\SystemRoot\\', ($env:windir + '\')
        $dll = [Environment]::ExpandEnvironmentVariables($dll)
        if (-not $dll -or -not [System.IO.Path]::IsPathRooted($dll)) { continue }
        if (Test-Path -LiteralPath $dll) { continue }
        $all.Add([pscustomobject]@{
            Severity = 'Critical'; Signal = $true; Status = 'Missing'; Verdict = 'MISSING DLL'; FiveM = $false
            Source = 'Registry'; FileName = [System.IO.Path]::GetFileName($dll); Path = $dll; Signer = ''; Company = ''; Describe = ''
            Reason = "Service '$($svc.PSChildName)' has ServiceDll pointing to a file that does not exist (deleted payload / service hijack)"
            Indicators = ''; Score = 0; Proxy = 0; LoadedBy = ''; SizeBytes = 0; LastWrite = $null; SHA256 = ''
        })
    }
    catch { }
}

# EXEs in user-writable locations importing a DLL that is missing everywhere
$exeFiles = [DllAudit]::EnumerateFiles($Path, $excludes.ToArray(), @('.exe'), 0)
$missingSeen = @{}
foreach ($exe in $exeFiles) {
    $inUser = $false
    foreach ($pfx in $script:UserPrefixes) { if ($exe.StartsWith($pfx, [StringComparison]::OrdinalIgnoreCase)) { $inUser = $true; break } }
    if (-not $inUser) { continue }

    $deps = $null
    try { $deps = [DllAudit]::GetImportDlls($exe) } catch { }
    if (-not $deps) { continue }
    foreach ($d in $deps) {
        if ($d -match '^(?i)(api-ms-win-|ext-ms-)') { continue }
        if ($knownNames.Contains($d)) { continue }
        $key = ($exe + '|' + $d).ToLowerInvariant()
        if ($missingSeen.ContainsKey($key)) { continue }
        $missingSeen[$key] = $true
        $sevM = 'Medium'
        if ($exe -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\') { $sevM = 'High' }
        $all.Add([pscustomobject]@{
            Severity = $sevM; Signal = $true; Status = 'Missing'; Verdict = 'MISSING DLL'; FiveM = $false
            Source = 'ImportTable'; FileName = [System.IO.Path]::GetFileName($exe); Path = $exe; Signer = ''; Company = ''; Describe = ''
            Reason = "EXE imports '$d' but that DLL does not exist anywhere on disk (deleted / removed)"
            Indicators = ''; Score = 0; Proxy = 0; LoadedBy = ''; SizeBytes = 0; LastWrite = $null; SHA256 = ''
        })
    }
}
Write-Host ("      EXEs checked: {0:N0} | missing-DLL findings: {1:N0}" -f $exeFiles.Count, ($all | Where-Object { $_.Verdict -eq 'MISSING DLL' }).Count) -ForegroundColor DarkGray
Write-Host ''

# =====================================================================================
#  Report
# =====================================================================================
$order = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$minRank = $order[$MinSeverity]

# --- unsigned files in System32/SysWOW64 that are not part of the Windows image -> Critical ---
if (-not $SkipWinSxSCheck) {
    $corePrefixes = @("$env:windir\System32\", "$env:windir\SysWOW64\")
    $coreSys = @($all | Where-Object {
        $p = $_.Path
        $inCore = $false
        foreach ($cp in $corePrefixes) { if ($p.StartsWith($cp, [StringComparison]::OrdinalIgnoreCase)) { $inCore = $true; break } }
        $inCore -and ($_.Status -eq 'Unsigned' -or $_.Status -eq 'UntrustedRoot' -or $_.Status -eq 'Expired') -and $_.FileName -notmatch '^api-ms-win-|^ext-ms-'
    })

    if ($coreSys.Count -gt 0) {
        Write-Host ("[+] Checking {0} unsigned system-folder files against the Windows image (WinSxS)..." -f $coreSys.Count) -ForegroundColor Cyan
        $names = @($coreSys | ForEach-Object { $_.FileName } | Select-Object -Unique)
        $missing = [DllAudit]::MissingInTree("$env:windir\WinSxS", [string[]]$names)
        if ($missing.Count -gt 0) {
            $missSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$missing, [StringComparer]::OrdinalIgnoreCase)
            foreach ($c in $coreSys) {
                if ($missSet.Contains($c.FileName)) {
                    $c.Severity = 'Critical'
                    $c.Signal = $true
                    $c.Reason = 'Unsigned file in a system folder that does NOT exist in the Windows image (WinSxS) - dropped from outside / planted. Check it manually!'
                }
            }
        }
    }
}

# deduplicate by path (keep the highest severity)
$dedup = @{}
foreach ($r in $all) {
    $key = $r.Path.ToLowerInvariant()
    if (-not $dedup.ContainsKey($key) -or $order[$r.Severity] -lt $order[$dedup[$key].Severity]) { $dedup[$key] = $r }
}

$report = New-Object System.Collections.Generic.List[object]
$hiddenCount = 0
foreach ($r in $dedup.Values) {
    if ($order[$r.Severity] -gt $minRank) { continue }
    if (-not $ShowAll -and -not $r.Signal) { $hiddenCount++; continue }
    $lb = ''
    if ($script:ModuleMap.ContainsKey($r.Path)) {
        $lb = (($script:ModuleMap[$r.Path] | Select-Object -Unique) -join ', ')
    }
    $r | Add-Member -NotePropertyName LoadedBy -NotePropertyValue $lb -Force
    $report.Add($r)
}

$report = @($report | Sort-Object @{ Expression = { $order[$_.Severity] } }, FileName, Path)

$csvPath = Join-Path $OutputFolder 'findings.csv'
$txtPath = Join-Path $OutputFolder 'report.txt'

if ($report.Count -gt 0) {
    $report | Select-Object Severity, Verdict, FiveM, Score, Proxy, Status, Source, FileName, Path, Signer, Company, Describe, Reason, Indicators, LoadedBy, SizeBytes, LastWrite, SHA256 |
        Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
}
else {
    'No findings.' | Set-Content -LiteralPath $csvPath -Encoding UTF8
}

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('============================================================')
[void]$sb.AppendLine(' CHECKINGMETHODS - report')
[void]$sb.AppendLine('============================================================')
[void]$sb.AppendLine(("Date        : {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
[void]$sb.AppendLine(("Computer    : {0}" -f $env:COMPUTERNAME))
[void]$sb.AppendLine(("User        : {0}" -f $env:USERNAME))
[void]$sb.AppendLine(("Administrator: {0}" -f $isAdmin))
[void]$sb.AppendLine(("Roots       : {0}" -f ($Path -join ', ')))
[void]$sb.AppendLine(("DLL files   : {0:N0}" -f $files.Count))
[void]$sb.AppendLine(("Mode        : {0}" -f $(if ($ShowAll) { 'all findings (-ShowAll)' } else { 'signal only (default)' })))
[void]$sb.AppendLine(("Time        : {0:N1} min" -f ((Get-Date) - $script:Started).TotalMinutes))
[void]$sb.AppendLine('')

foreach ($sev in @('Critical', 'High', 'Medium', 'Low', 'Info')) {
    $grp = @($report | Where-Object { $_.Severity -eq $sev })
    if ($grp.Count -eq 0) { continue }
    [void]$sb.AppendLine('------------------------------------------------------------')
    [void]$sb.AppendLine((" {0} ({1})" -f $sev.ToUpper(), $grp.Count))
    [void]$sb.AppendLine('------------------------------------------------------------')
    foreach ($g in $grp) {
        [void]$sb.AppendLine(("  {0}" -f $g.Path))
        [void]$sb.AppendLine(("    status : {0}" -f $g.Status))
        if ($g.Verdict) { [void]$sb.AppendLine(("    verdict: {0} (score {1})" -f $g.Verdict, $g.Score)) }
        [void]$sb.AppendLine(("    reason : {0}" -f $g.Reason))
        if ($g.Indicators) { [void]$sb.AppendLine(("    PE     : {0}" -f $g.Indicators)) }
        if ($g.Company) { [void]$sb.AppendLine(("    company: {0} | {1}" -f $g.Company, $g.Describe)) }
        if ($g.Signer) { [void]$sb.AppendLine(("    signer : {0}" -f $g.Signer)) }
        if ($g.LoadedBy) { [void]$sb.AppendLine(("    loaded by: {0}" -f $g.LoadedBy)) }
        [void]$sb.AppendLine(("    sha256 : {0}" -f $g.SHA256))
        [void]$sb.AppendLine('')
    }
}
$sb.ToString() | Set-Content -LiteralPath $txtPath -Encoding UTF8

# --- console ---------------------------------------------------------------
Write-Host ''
Write-Host '============================================================' -ForegroundColor DarkCyan
Write-Host ' RESULTS' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor DarkCyan

$counts = @{}
foreach ($sev in @('Critical', 'High', 'Medium', 'Low', 'Info')) { $counts[$sev] = 0 }
foreach ($r in $report) { $counts[$r.Severity] = $counts[$r.Severity] + 1 }

$sevColor = @{ Critical = 'Red'; High = 'Yellow'; Medium = 'DarkYellow'; Low = 'Gray'; Info = 'DarkGray' }
foreach ($sev in @('Critical', 'High', 'Medium', 'Low', 'Info')) {
    Write-Host ("  {0,-9}: {1,6}" -f $sev, $counts[$sev]) -ForegroundColor $sevColor[$sev]
}
$cheats = @($report | Where-Object { $_.Verdict -eq 'CHEAT' -or $_.Verdict -eq 'PROXY DLL' })
if ($cheats.Count -gt 0) {
    Write-Host ("  Cheats / proxy DLL: {0}" -f $cheats.Count) -ForegroundColor Red
}
if (-not $ShowAll) {
    Write-Host ("  hidden generic unsigned noise: {0:N0} (use -ShowAll to see them)" -f $hiddenCount) -ForegroundColor DarkGray
}

$top = @($report | Where-Object { $_.Severity -eq 'Critical' -or $_.Severity -eq 'High' -or $_.Verdict -eq 'CHEAT' -or $_.Verdict -eq 'PROXY DLL' } | Sort-Object @{ Expression = { if ($_.Verdict -eq 'CHEAT' -or $_.Verdict -eq 'PROXY DLL') { 0 } else { $order[$_.Severity] + 1 } } }, Path)
if ($top.Count -gt 0) {
    Write-Host ''
    Write-Host ' Top findings:' -ForegroundColor White
    $i = 0
    $seenTop = @{}
    foreach ($t in $top) {
        if ($seenTop.ContainsKey($t.Path)) { continue }
        $seenTop[$t.Path] = $true
        if ($i -ge 25) { Write-Host ("  ... and {0} more in the report" -f ($top.Count - 25)) -ForegroundColor DarkGray; break }
        $tag = if ($t.Verdict -eq 'CHEAT' -or $t.Verdict -eq 'PROXY DLL') { "$($t.Severity.ToUpper())/$($t.Verdict)" } else { $t.Severity.ToUpper() }
        if ($t.FiveM) { $tag = "$tag/FiveM" }
        Write-Host ("  [{0}] {1}" -f $tag, $t.Path) -ForegroundColor $sevColor[$t.Severity]
        Write-Host ("          {0}" -f $t.Reason) -ForegroundColor DarkGray
        if ($t.LoadedBy) { Write-Host ("          loaded by: {0}" -f $t.LoadedBy) -ForegroundColor DarkGray }
        $i++
    }
}

Write-Host ''
Write-Host ' Reports:' -ForegroundColor White
Write-Host ("   CSV : {0}" -f $csvPath) -ForegroundColor Green
Write-Host ("   TXT : {0}" -f $txtPath) -ForegroundColor Green
Write-Host ''
Write-Host (" Finished in {0:N1} min." -f ((Get-Date) - $script:Started).TotalMinutes) -ForegroundColor DarkGray
Write-Host ''
Write-Host ' Note: by default only high-signal findings are reported (cheats, proxy DLLs,' -ForegroundColor DarkGray
Write-Host ' tampered/planted system files). Generic unsigned DLLs are hidden - use -ShowAll' -ForegroundColor DarkGray
Write-Host ' to see every unsigned DLL on the machine.' -ForegroundColor DarkGray
Write-Host ''




