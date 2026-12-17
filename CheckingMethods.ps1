#Requires -Version 3.0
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
          - DLLs whose name matches a REAL Windows DLL (present in the Windows image,
            WinSxS) but which sit outside the system folders -> DLL search-order hijack /
            proxy DLL (e.g. dwmapi.dll, version.dll, msimg32.dll, dwrite.dll, dxgi.dll)
            Vendor DLLs merely dropped into System32 by a driver/installer are NOT treated
            as system DLLs (no more 7z.dll / C-Media / OpenAL false positives)
          - PE analysis (exports, imports, strings) -> Verdict: PROXY DLL / CHEAT /
            Suspicious / Clean, with a risk Score and indicator list; known frameworks
            (Qt, FFmpeg, Blender, Unity/Mono managed, JVM runtime, CitizenFX, VST plugins,
            Microsoft debugger redistributables, OpenIV / CodeWalker, ENB, Online-Fix crack)
            are classified as Low / hidden instead of being scored by keyword noise
          - DLLs with a broken signature (BadDigest = file modified after signing)
          - unsigned DLLs in System32/SysWOW64 that are not part of the Windows image (WinSxS)
            or whose SHA256 does not match any WinSxS copy of the same name (replaced / planted):
            hijack-prone names (version.dll, dwmapi.dll, winmm.dll...) or files with malicious
            indicators -> Critical; ordinary third-party vendor DLLs -> Medium, hidden
          - DLLs loaded into running processes that fail the same checks
          - packed / encrypted PE sections, embedded PE images and Microsoft impersonation
            (unsigned files claiming Microsoft in drop locations)
          - DELETED DLLs: modules still mapped into a live process but gone from disk,
            ServiceDll registry entries pointing to a removed file, and EXEs in
            user-writable folders that import a DLL which no longer exists anywhere
          - modules injected into a FiveM process from outside the FiveM folder
          - unsigned DLLs dropped into FiveM.app\plugins
          - DLLs in FiveM folders where DLLs do not belong (mods, data\cache,
            citizen\resources, logs, crashes, CitizenFX profile) and in system folders
            where DLLs never belong (Windows\Temp, Tasks, Fonts, Help, Media, drive root)
          - inline hooks in modules loaded by a running FiveM process (jmp detours
            pointing to a plugin DLL or unbacked memory) -> Verdict: HOOK
          - EXE loader / injector scan (unsigned EXEs with remote-process injection API
            sets, manual mapping, debug privilege + FiveM/GTA/Minecraft/cheat context)
            -> Verdict: LOADER
          - processes holding a read/write/create-thread handle to a running FiveM process
            -> Verdict: HANDLE
          - persistence: Run/RunOnce, AppInit_DLLs, AppCertDlls, Winlogon, services from
            suspicious locations / ServiceDll outside System32 -> Verdict: PERSISTENCE
          - known vulnerable kernel drivers (RTCore64, iqvw64e, WinRing0, ...) registered
            as a service or dropped in Temp/Downloads -> Verdict: BYOVD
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
        .\CheckingMethods.ps1 -SkipPersistence -SkipHandleScan -SkipHooks -SkipExeScan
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
    # Default: High (show only Critical + High). Use -MinSeverity Low -ShowAll for full noise.
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
    [string]$MinSeverity = 'High',

    # Report EVERYTHING, including generic unsigned DLL noise (Program Files, AppData, Temp, .node, etc.).
    [Alias('All')]
    [switch]$ShowAll,

    # Scan only the FiveM folders (FiveM.app, plugins, mods, CitizenFX cache).
    [switch]$FiveMOnly,

    # Skip the inline-hook scan of running FiveM processes.
    [switch]$SkipHooks,

    # Skip scanning EXE files for cheat-loader / injector behaviour.
    [switch]$SkipExeScan,

    # Skip the process-handle scan (processes holding read/write handles to FiveM).
    [switch]$SkipHandleScan,

    # Skip the persistence / vulnerable kernel driver scan (Run keys, AppInit, AppCert, Winlogon, services, BYOVD).
    [switch]$SkipPersistence,

    # Skip checking whether unsigned System32 files exist in the Windows image (WinSxS).
    [switch]$SkipWinSxSCheck,

    # File limit (for testing).
    [int]$MaxFiles = 0
)

$ErrorActionPreference = 'Stop'
$script:Started = Get-Date

# Make web/remote one-liners work on older Windows (TLS 1.2 for GitHub/raw downloads)
try {
    $sp = [Net.ServicePointManager]::SecurityProtocol
    if (($sp -band [Net.SecurityProtocolType]::Tls12) -eq 0) {
        [Net.ServicePointManager]::SecurityProtocol = $sp -bor [Net.SecurityProtocolType]::Tls12
    }
} catch { }

# when launched with -File a comma list "a,b" arrives as one string
if ($Path) { $Path = @($Path | ForEach-Object { $_ -split ',' } | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() }) }

# If launched from a one-liner (Invoke-Expression) there may be no script file path.
# We keep execution in-memory friendly and only write reports to a safe local folder.
$script:IsInteractiveSession = [Environment]::UserInteractive
try { if ($Host -and $Host.Name -match 'ISE|ConsoleHost') { } } catch { }

if (-not $OutputFolder) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    if (-not $desktop) { $desktop = Join-Path $env:USERPROFILE 'Desktop' }
    if (-not $desktop) { $desktop = $env:TEMP }
    $OutputFolder = Join-Path $desktop ('CheckingMethods_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
try {
    if (-not (Test-Path -LiteralPath $OutputFolder)) { New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null }
} catch {
    $fallback = Join-Path $env:TEMP ('CheckingMethods_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    New-Item -ItemType Directory -Path $fallback -Force | Out-Null
    $OutputFolder = $fallback
}

$isAdmin = $false
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {
    $isAdmin = $false
}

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
$script:FiveMAppRoot = "$env:LOCALAPPDATA\FiveM\FiveM.app"

# Folders where DLLs legitimately live inside the FiveM install (besides root .dll files handled separately).
$script:FiveMOfficialPrefixes = @(
    "$env:LOCALAPPDATA\FiveM\FiveM.app\bin\",
    "$env:LOCALAPPDATA\FiveM\FiveM.app\citizen\",
    "$env:LOCALAPPDATA\FiveM\FiveM.app\data\game-storage\",
    "$env:LOCALAPPDATA\FiveM\FiveM.app\data\nui-storage\"
) | ForEach-Object { $_.TrimEnd('\') + '\' }

# Folders where a DLL is never expected (mods, downloaded cache, resources, logs, crashes, CitizenFX profile).
$script:FiveMBadDllPrefixes = @(
    "$env:LOCALAPPDATA\FiveM\FiveM.app\mods\",
    "$env:LOCALAPPDATA\FiveM\FiveM.app\data\cache\",
    "$env:LOCALAPPDATA\FiveM\FiveM.app\citizen\resources\",
    "$env:LOCALAPPDATA\FiveM\FiveM.app\logs\",
    "$env:LOCALAPPDATA\FiveM\FiveM.app\crashes\",
    "$env:APPDATA\CitizenFX\",
    "$env:LOCALAPPDATA\CitizenFX\"
) | ForEach-Object { $_.TrimEnd('\') + '\' }

# System folders where a DLL should never be dropped
$script:BadSysDllPrefixes = @(
    "$env:windir\Temp\",
    "$env:windir\Tasks\",
    "$env:windir\Fonts\",
    "$env:windir\Help\",
    "$env:windir\Media\",
    "$env:windir\System32\Tasks\"
) | ForEach-Object { $_.TrimEnd('\') + '\' }

# known legitimate frameworks - string heuristics are meaningless for them (huge keyword corpus)
$script:TrustedRx = [regex]'(?i)^(libcef|chrome_elf|gameassembly|mono-2\.0|icu|libglesv2|libegl|vulkan-1|dxcompiler|dxil|onnxruntime|directml|sqlite3|e_sqlite3|node\.dll|ffmpeg|swiftshader|d3dcompiler|nvngx|nvapi|amd_ags|openvr|steam_api|steamclient|tier0|vstdlib|physx|cefsharp|libvlc|avcodec|avfilter|avformat|avutil|swscale|sentry|qt\d|openimageio|openvdb|opensubdiv|alembic|oiio|opencolorio|citizenfx|usd|boost_)'
# a trusted framework name only skips PE analysis when the version info names a real framework vendor
$script:TrustedVendorRx = [regex]'(?i)Microsoft|Google|Mozilla|Unity|Xamarin|Epic Games|Valve|NVIDIA|AMD|Intel|Khronos|Python|JetBrains|Discord|Spotify|Red Hat|MSYS2|Cygwin|VideoLAN|SQLite|Sentry|Widevine|Apple|Adobe|CEF|Chromium|Electron|ANGLE|IL2CPP|Qt Company|Qt Project|FFmpeg|Blender|Academy Software Foundation|OpenImageIO|Mono|CitizenFX'

# ReShade / DXVK files only exist under these names; anything else (dwrite.dll, version.dll...) is never whitelisted
$script:ReshadeNames = @('dxgi.dll', 'd3d9.dll', 'd3d10.dll', 'd3d11.dll', 'd3d12.dll', 'opengl32.dll', 'vulkan-1.dll', 'd3d8.dll')

# Names that are high-value DLL hijacking targets. A third-party file with one of these
# names inside System32 is far more dangerous than, say, an audio driver's own helper DLL.
$script:HijackNames = @(
    'version.dll', 'dwmapi.dll', 'msimg32.dll', 'dwrite.dll', 'dxgi.dll', 'd3d9.dll',
    'd3d10.dll', 'd3d11.dll', 'd3d12.dll', 'opengl32.dll', 'winmm.dll', 'dbghelp.dll',
    'dbgcore.dll', 'dbgeng.dll', 'wininet.dll', 'winhttp.dll', 'secur32.dll', 'cryptbase.dll',
    'mswsock.dll', 'uxtheme.dll', 'propsys.dll', 'comctl32.dll', 'comdlg32.dll',
    'setupapi.dll', 'wintrust.dll', 'shlwapi.dll', 'userenv.dll', 'avrt.dll', 'dsound.dll',
    'dinput8.dll', 'xinput1_3.dll', 'xinput9_1_0.dll', 'xinput1_4.dll', 'netapi32.dll',
    'iphlpapi.dll', 'dnsapi.dll', 'wtsapi32.dll', 'pdh.dll', 'psapi.dll', 'mscoree.dll',
    'mshtml.dll', 'urlmon.dll', 'ws2_32.dll', 'wsock32.dll', 'mpr.dll', 'ntlanman.dll'
)

# Kernel drivers with publicly known arbitrary read/write / MSR / physical-memory primitives (BYOVD)
$script:KnownVulnDrivers = @(
    'rtcore64.sys', 'iqvw64e.sys', 'winring0.sys', 'winring0x64.sys', 'gdrv.sys', 'gdrv2.sys',
    'dbutil_2_3.sys', 'dbutil.sys', 'physmem.sys', 'cpuz141.sys', 'cpuz152.sys', 'cpuz.sys',
    'asio.sys', 'asio64.sys', 'eneio64.sys', 'enetechio64.sys', 'speedfan.sys', 'msio64.sys',
    'winio64.sys', 'winio32.sys', 'inpoutx64.sys', 'inpout32.sys', 'lha.sys', 'vd44.sys',
    'rwdrv.sys', 'kldrv.sys', 'aquila.sys', 'atsziosrv.sys', 'pcdsrvc_x64.sys',
    'nvoclock.sys', 'rtcore.sys', 'gpcidrv.sys', 'nitropdfdrv.sys', 'drveng.sys', 'semav6msr64.sys'
)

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

    // Wszystkie nazwy plikow .dll w drzewie (WinSxS) - budowane raz i cache'owane.
    // Sluzy do odroznienia prawdziwych komponentow Windows od plikow, ktore jakis
    // sterownik / instalator po prostu wrzucil do System32.
    private static readonly object _treeLock = new object();
    private static Dictionary<string, HashSet<string>> _treeNames = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

    public static HashSet<string> TreeFileNames(string root)
    {
        if (string.IsNullOrEmpty(root)) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        lock (_treeLock)
        {
            HashSet<string> cached;
            if (_treeNames.TryGetValue(root, out cached)) return cached;

            HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Stack<string> stack = new Stack<string>();
            if (Directory.Exists(LongPath(root))) stack.Push(root);
            while (stack.Count > 0)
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
                    string[] files = Directory.GetFiles(LongPath(dir), "*.dll");
                    for (int i = 0; i < files.Length; i++) set.Add(Path.GetFileName(files[i]));
                }
                catch { }
            }
            _treeNames[root] = set;
            return set;
        }
    }

    // Dla kazdej nazwy sprawdza, czy w drzewie (WinSxS) istnieje plik o tej samej
    // nazwie, rozmiarze i SHA256. Wykrywa podmiane System32 DLL o legalnej nazwie.
    public static bool[] TreeHashMatches(string root, string[] names, string[] hashes, long[] sizes)
    {
        bool[] match = new bool[names.Length];
        if (names == null || names.Length == 0) return match;
        Dictionary<string, List<int>> want = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < names.Length; i++)
        {
            if (names[i] == null || names[i].Length == 0) continue;
            List<int> list;
            if (!want.TryGetValue(names[i], out list)) { list = new List<int>(); want[names[i]] = list; }
            list.Add(i);
        }
        if (want.Count == 0) return match;
        int left = want.Count;
        Stack<string> stack = new Stack<string>();
        if (!string.IsNullOrEmpty(root) && Directory.Exists(LongPath(root))) stack.Push(root);
        while (stack.Count > 0 && left > 0)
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
                    string fname = Path.GetFileName(files[i]);
                    List<int> idx;
                    if (!want.TryGetValue(fname, out idx)) continue;
                    long fsize = 0;
                    try { fsize = new FileInfo(files[i]).Length; } catch { continue; }
                    for (int k = 0; k < idx.Count; k++)
                    {
                        int w = idx[k];
                        if (match[w] || sizes[w] != fsize) continue;
                        string h = Sha256(files[i]);
                        if (h != null && string.Equals(h, hashes[w], StringComparison.OrdinalIgnoreCase))
                        {
                            match[w] = true;
                            left--;
                            break;
                        }
                    }
                    bool allDone = true;
                    for (int k = 0; k < idx.Count; k++) { if (!match[idx[k]]) { allDone = false; break; } }
                    if (allDone) want.Remove(fname);
                    if (left <= 0) break;
                }
            }
            catch { }
        }
        return match;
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

public class LoaderResult
{
    public bool IsPe;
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
        public bool Packed;
        public bool EmbeddedPe;
        public long OverlaySize;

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
            long lastRawEnd = 0;
            for (int i = 0; i < numSections; i++)
            {
                int so = secOff + i * 40;
                if (so + 40 > b.Length) break;
                string secName = Encoding.ASCII.GetString(b, so, 8).TrimEnd('\0');
                int vs = BitConverter.ToInt32(b, so + 8);
                int va = BitConverter.ToInt32(b, so + 12);
                int rsz = BitConverter.ToInt32(b, so + 16);
                int raw = BitConverter.ToInt32(b, so + 20);
                int ch = BitConverter.ToInt32(b, so + 36);
                p.Vs[i] = vs;
                p.Va[i] = va;
                p.Rsz[i] = rsz;
                p.Raw[i] = raw;
                if (raw > 0 && rsz > 0 && (long)raw + rsz > lastRawEnd) lastRawEnd = (long)raw + rsz;

                // packer signatures: known section names, virtual-only executable sections,
                // or high-entropy executable section content
                if (Regex.IsMatch(secName, @"(?i)^(UPX|MPRESS|ASPack|\.petite|Themida|VMProtect|enigma|\.packed)")) p.Packed = true;
                bool execSec = (ch & 0x20000000) != 0;
                if (execSec && rsz == 0 && vs > 0x1000) p.Packed = true;
                if (execSec && rsz >= 4096 && raw > 0 && (long)raw + rsz <= b.Length && rsz <= 8 * 1024 * 1024)
                {
                    double ent = 0.0;
                    int[] freq = new int[256];
                    for (int k = 0; k < rsz; k++) freq[b[raw + k]]++;
                    for (int k = 0; k < 256; k++)
                    {
                        if (freq[k] == 0) continue;
                        double pr = (double)freq[k] / rsz;
                        ent -= pr * Math.Log(pr, 2.0);
                    }
                    if (ent > 7.6) p.Packed = true;
                }
            }
            if (b.Length - lastRawEnd > 0x400) p.OverlaySize = b.Length - lastRawEnd;
            p.EmbeddedPe = HasEmbeddedPe(b);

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

    private static bool HasEmbeddedPe(byte[] b)
    {
        try
        {
            // look for a second valid PE image inside the file (dropper / embedded payload)
            int limit = b.Length - 0x100;
            for (int i = 0x200; i < limit; i++)
            {
                if (b[i] != 0x4D || b[i + 1] != 0x5A) continue;
                int lfanew = BitConverter.ToInt32(b, i + 0x3C);
                if (lfanew <= 0 || lfanew > 0x1000) continue;
                int pe = i + lfanew;
                if (pe + 0x18 >= b.Length) continue;
                if (b[pe] == 0x50 && b[pe + 1] == 0x45 && b[pe + 2] == 0 && b[pe + 3] == 0)
                {
                    ushort mach = BitConverter.ToUInt16(b, pe + 4);
                    if (mach == 0x14C || mach == 0x8664 || mach == 0xAA64) return true;
                }
                i += 2;
            }
        }
        catch { }
        return false;
    }

    private static void ExtractStringsRange(byte[] b, int start, int len, HashSet<string> set, int maxChars)
    {
        if (start < 0) start = 0;
        if (start >= b.Length) return;
        if (start + len > b.Length) len = b.Length - start;
        byte[] slice = new byte[len];
        Array.Copy(b, start, slice, 0, len);
        ExtractStrings(slice, set, maxChars);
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

            // Huge legitimate binaries (CEF, Unity GameAssembly, Electron) contain every keyword known,
            // so for files > 30 MB only the head and tail are scanned (headers + appended payload).
            bool huge = p.B != null && p.B.Length > 30 * 1024 * 1024;
            if (p.B != null)
            {
                HashSet<string> strings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (!huge) ExtractStrings(p.B, strings, 4000000);
                else
                {
                    ExtractStringsRange(p.B, 0, 8 * 1024 * 1024, strings, 1500000);
                    ExtractStringsRange(p.B, p.B.Length - 8 * 1024 * 1024, 8 * 1024 * 1024, strings, 1500000);
                }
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

            if (p.Packed)
            {
                inds.Add("packed / encrypted PE sections (packer or crypter)");
                score += 4;
            }
            if (p.EmbeddedPe)
            {
                inds.Add("embedded PE image inside the file (dropper / hidden payload)");
                score += 5;
            }
            if (p.OverlaySize > 512 * 1024 && p.EmbeddedPe)
            {
                inds.Add("large overlay with embedded PE");
                score += 2;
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

    // =================================================================================
    //  EXE loader / injector analysis (external cheat loaders, injectors)
    // =================================================================================
    private static bool Has(string text, string pattern)
    {
        return Regex.IsMatch(text, pattern, RegexOptions.IgnoreCase);
    }

    private static void AddLoaderInd(List<string> inds, List<string> samples, string text, string pattern, string name, int sc, bool strong, ref int score, ref int strongCount)
    {
        Match m = Regex.Match(text, pattern, RegexOptions.IgnoreCase);
        if (!m.Success) return;
        inds.Add(name);
        score += sc;
        if (strong) strongCount++;
        if (samples.Count < 12) samples.Add(m.Value);
    }

    public static LoaderResult AnalyzeLoader(string path)
    {
        LoaderResult r = new LoaderResult();
        r.Indicators = new string[0];
        r.Samples = new string[0];
        r.Verdict = "";
        try
        {
            PeFile p = Load(path);
            if (!p.IsPe) return r;
            r.IsPe = true;

            HashSet<string> strings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            ExtractStrings(p.B, strings, 2500000);
            StringBuilder sb = new StringBuilder(2500000);
            foreach (string s in strings) { sb.Append(s).Append('\n'); if (sb.Length > 2500000) break; }
            string text = sb.ToString();

            List<string> inds = new List<string>();
            List<string> samples = new List<string>();
            int score = 0;
            int strong = 0;
            bool ctx = false;

            bool openProc = Has(text, @"\bOpenProcess\b");
            bool writeMem = Has(text, @"\bWriteProcessMemory\b|NtWriteVirtualMemory|ZwWriteVirtualMemory");
            bool readMem = Has(text, @"\bReadProcessMemory\b|NtReadVirtualMemory|ZwReadVirtualMemory");
            bool allocEx = Has(text, @"\bVirtualAllocEx\b");
            bool remoteThread = Has(text, @"CreateRemoteThread|RtlCreateUserThread|NtCreateThreadEx");
            bool hookApi = Has(text, @"SetWindowsHookEx|QueueUserAPC|SetThreadContext");
            bool dbgPriv = Has(text, @"AdjustTokenPrivileges|SeDebugPrivilege");
            bool ntsection = Has(text, @"NtCreateSection");
            bool ntmap = Has(text, @"NtMapViewOfSection");
            bool ntdll = Has(text, @"ntdll\.dll|\\\\.\\pipe\\|LdrLoadDll");

            if (openProc && writeMem && (remoteThread || hookApi))
            {
                AddLoaderInd(inds, samples, text, @"\bOpenProcess\b", "remote process injection API set (OpenProcess + WriteProcessMemory + remote thread)", 10, true, ref score, ref strong);
            }
            else if (writeMem && remoteThread)
            {
                AddLoaderInd(inds, samples, text, @"CreateRemoteThread|RtlCreateUserThread|NtCreateThreadEx", "process injection API set (WriteProcessMemory + remote thread)", 6, false, ref score, ref strong);
            }
            if (writeMem && readMem)
            {
                AddLoaderInd(inds, samples, text, @"\bWriteProcessMemory\b|NtWriteVirtualMemory", "reads / writes another process memory", 4, false, ref score, ref strong);
            }
            if (writeMem && allocEx)
            {
                AddLoaderInd(inds, samples, text, @"\bVirtualAllocEx\b", "remote memory allocation + write (VirtualAllocEx + WriteProcessMemory)", 5, false, ref score, ref strong);
            }
            if (ntsection && ntmap)
            {
                AddLoaderInd(inds, samples, text, @"NtMapViewOfSection", "manual mapping / section mapping (NtCreateSection + NtMapViewOfSection)", 8, true, ref score, ref strong);
            }
            if (dbgPriv)
            {
                AddLoaderInd(inds, samples, text, @"AdjustTokenPrivileges|SeDebugPrivilege", "enables debug privilege (SeDebugPrivilege)", 2, false, ref score, ref strong);
            }
            if (hookApi)
            {
                AddLoaderInd(inds, samples, text, @"SetWindowsHookEx|QueueUserAPC|SetThreadContext", "thread / hook injection API", 3, false, ref score, ref strong);
            }
            if (openProc)
            {
                AddLoaderInd(inds, samples, text, @"\bOpenProcess\b", "opens other processes (OpenProcess)", 2, false, ref score, ref strong);
            }
            if (ntdll && (writeMem || remoteThread))
            {
                AddLoaderInd(inds, samples, text, @"ntdll\.dll|LdrLoadDll|\\\\.\\pipe\\", "low-level NT / ntdll usage", 2, false, ref score, ref strong);
            }

            bool gameTarget = Has(text, @"(?i)fivem|citizenfx|gta5\.exe|\bgta5\b|rage::|five\.exe|gta v|gta_v");
            bool mcTarget = Has(text, @"(?i)minecraft|javaw|lunarclient|badlion");
            bool cheatKw = Has(text, @"(?i)aimbot|triggerbot|killaura|wallhack|\besp\b|silent.?aim|magic.?bullet|\bgodmode\b|\bnoclip\b|\bexploit\b|\binjector\b");
            bool menu = Has(text, @"(?i)\beulen\b|redengine|\bskeet\b|gamesense|neverlose|onetap|\bfatality\b");
            bool injectionWords = Has(text, @"(?i)\binject(or|ion|ed)?\b|manual.?map|dll inject");

            if (gameTarget) { AddLoaderInd(inds, samples, text, @"(?i)fivem|citizenfx|gta5\.exe|rage::|five\.exe", "references FiveM / GTA V", 6, true, ref score, ref strong); ctx = true; }
            if (mcTarget) { AddLoaderInd(inds, samples, text, @"(?i)minecraft|javaw|lunarclient|badlion", "references Minecraft", 5, true, ref score, ref strong); ctx = true; }
            if (menu) { AddLoaderInd(inds, samples, text, @"(?i)\beulen\b|redengine|\bskeet\b|gamesense|neverlose|onetap|\bfatality\b", "known cheat menu name", 8, true, ref score, ref strong); ctx = true; }
            if (cheatKw) { AddLoaderInd(inds, samples, text, @"(?i)aimbot|triggerbot|killaura|wallhack|silent.?aim|magic.?bullet|\bgodmode\b|\bnoclip\b|\bexploit\b", "cheat keywords", 5, true, ref score, ref strong); ctx = true; }
            if (injectionWords) { AddLoaderInd(inds, samples, text, @"(?i)\binject(or|ion|ed)?\b|manual.?map|dll inject", "injection keywords", 3, false, ref score, ref strong); ctx = true; }

            if (p.EmbeddedPe) { inds.Add("embedded PE image inside the file (dropper / hidden payload)"); score += 5; strong++; }
            if (p.Packed) { inds.Add("packed / encrypted PE sections"); score += 3; }

            r.Score = score;
            r.StrongCount = strong;
            r.Indicators = inds.ToArray();
            r.Samples = samples.ToArray();
            if (score >= 12 && strong >= 2 && ctx) r.Verdict = "LOADER";
            else if (score >= 8 && strong >= 2 && ctx) r.Verdict = "Suspicious";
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
#  Inline hook scan of FiveM modules (usermode cheat hooks)
# =====================================================================================
$csHook = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

public class HookFinding
{
    public int Pid;
    public string ProcessName;
    public string ModulePath;
    public string ModuleName;
    public string Function;
    public string Target;
    public string TargetPath;
    public bool TargetUnbacked;
}

public static class HookScan
{
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint PROCESS_VM_READ = 0x0010;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    public static string LastError = "";

    private class ModInfo
    {
        public long Base;
        public long Size;
        public string Path;
    }

    private class ExportInfo
    {
        public string Name;
        public int Rva;
    }

    private class DiskFile
    {
        public byte[] B;
        public int[] Va;
        public int[] Vs;
        public int[] Raw;
        public int[] Rsz;
        public int[] Ch;
        public bool Is64;

        public int RvaToOff(int rva)
        {
            for (int i = 0; i < Va.Length; i++)
            {
                int size = Math.Max(Vs[i], Rsz[i]);
                if (rva >= Va[i] && rva < Va[i] + size) return Raw[i] + (rva - Va[i]);
            }
            return -1;
        }

        public bool IsExec(int rva)
        {
            for (int i = 0; i < Va.Length; i++)
            {
                int size = Math.Max(Vs[i], Rsz[i]);
                if (rva >= Va[i] && rva < Va[i] + size) return (Ch[i] & 0x20000000) != 0;
            }
            return false;
        }
    }

    private static bool MatchPrefix(string path, string[] prefixes)
    {
        if (path == null) return false;
        for (int i = 0; i < prefixes.Length; i++)
        {
            string p = prefixes[i];
            if (p == null || p.Length == 0) continue;
            string q = p.TrimEnd('\\') + "\\";
            if (path.StartsWith(q, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static DiskFile LoadDisk(string path)
    {
        try
        {
            byte[] b = File.ReadAllBytes(path);
            if (b.Length < 0x100 || b[0] != 0x4D || b[1] != 0x5A) return null;
            int pe = BitConverter.ToInt32(b, 0x3C);
            if (pe <= 0 || pe + 0x18 >= b.Length) return null;
            if (b[pe] != 0x50 || b[pe + 1] != 0x45) return null;
            DiskFile d = new DiskFile();
            d.B = b;
            int coff = pe + 4;
            int nsec = BitConverter.ToUInt16(b, coff + 2);
            int optSize = BitConverter.ToUInt16(b, coff + 16);
            int opt = coff + 20;
            d.Is64 = BitConverter.ToUInt16(b, opt) == 0x20B;
            if (nsec < 0 || nsec > 96) nsec = 0;
            d.Va = new int[nsec];
            d.Vs = new int[nsec];
            d.Raw = new int[nsec];
            d.Rsz = new int[nsec];
            d.Ch = new int[nsec];
            int sec = opt + optSize;
            for (int i = 0; i < nsec; i++)
            {
                int so = sec + i * 40;
                if (so + 40 > b.Length) break;
                d.Vs[i] = BitConverter.ToInt32(b, so + 8);
                d.Va[i] = BitConverter.ToInt32(b, so + 12);
                d.Rsz[i] = BitConverter.ToInt32(b, so + 16);
                d.Raw[i] = BitConverter.ToInt32(b, so + 20);
                d.Ch[i] = BitConverter.ToInt32(b, so + 36);
            }
            return d;
        }
        catch { return null; }
    }

    private static List<ExportInfo> Exports(DiskFile d)
    {
        List<ExportInfo> list = new List<ExportInfo>();
        try
        {
            int pe = BitConverter.ToInt32(d.B, 0x3C);
            int coff = pe + 4;
            int opt = coff + 20;
            int dd = opt + (d.Is64 ? 112 : 96);
            if (dd + 16 > d.B.Length) return list;
            int expRva = BitConverter.ToInt32(d.B, dd);
            int expSize = BitConverter.ToInt32(d.B, dd + 4);
            if (expRva == 0) return list;
            int eoff = d.RvaToOff(expRva);
            if (eoff <= 0 || eoff + 40 > d.B.Length) return list;
            int numNames = BitConverter.ToInt32(d.B, eoff + 24);
            int af = d.RvaToOff(BitConverter.ToInt32(d.B, eoff + 28));
            int an = d.RvaToOff(BitConverter.ToInt32(d.B, eoff + 32));
            int ao = d.RvaToOff(BitConverter.ToInt32(d.B, eoff + 36));
            if (numNames < 0 || numNames > 20000) numNames = 0;
            for (int i = 0; i < numNames; i++)
            {
                int nRva = BitConverter.ToInt32(d.B, an + i * 4);
                int no = d.RvaToOff(nRva);
                if (no < 0) continue;
                int end = no;
                while (end < d.B.Length && d.B[end] != 0 && end - no < 200) end++;
                string name = Encoding.ASCII.GetString(d.B, no, end - no);
                int ord = BitConverter.ToUInt16(d.B, ao + i * 2);
                int fRva = BitConverter.ToInt32(d.B, af + ord * 4);
                if (fRva >= expRva && fRva < expRva + expSize) continue;
                if (!d.IsExec(fRva)) continue;
                ExportInfo e = new ExportInfo();
                e.Name = name;
                e.Rva = fRva;
                list.Add(e);
                if (list.Count >= 6000) break;
            }
        }
        catch { }
        return list;
    }

    private static bool ReadMem(IntPtr h, long addr, byte[] buf)
    {
        try
        {
            IntPtr read;
            return ReadProcessMemory(h, new IntPtr(addr), buf, new IntPtr(buf.Length), out read) && read.ToInt64() >= 6;
        }
        catch { return false; }
    }

    private static ModInfo FindMod(List<ModInfo> mods, long addr)
    {
        for (int i = 0; i < mods.Count; i++)
        {
            ModInfo m = mods[i];
            if (addr >= m.Base && addr < m.Base + m.Size) return m;
        }
        return null;
    }

    public static HookFinding[] ScanProcess(int pid, string[] scanPrefixes, string[] trustedPrefixes, string trustedRootDir, int maxHooks)
    {
        LastError = "";
        List<HookFinding> result = new List<HookFinding>();
        IntPtr h = IntPtr.Zero;
        try
        {
            Process proc = Process.GetProcessById(pid);
            List<ModInfo> mods = new List<ModInfo>();
            try
            {
                foreach (ProcessModule pm in proc.Modules)
                {
                    try
                    {
                        ModInfo mi = new ModInfo();
                        mi.Base = pm.BaseAddress.ToInt64();
                        mi.Size = pm.ModuleMemorySize;
                        mi.Path = pm.FileName;
                        mods.Add(mi);
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                LastError = "cannot enumerate modules: " + ex.Message;
                return result.ToArray();
            }

            h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (h == IntPtr.Zero)
            {
                LastError = "OpenProcess failed (" + Marshal.GetLastWin32Error() + ")";
                return result.ToArray();
            }

            Dictionary<string, List<ExportInfo>> expCache = new Dictionary<string, List<ExportInfo>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, DiskFile> diskCache = new Dictionary<string, DiskFile>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (ModInfo m in mods)
            {
                if (!MatchPrefix(m.Path, scanPrefixes)) continue;
                string name = Path.GetFileName(m.Path);
                if (name.Length == 0) continue;
                if (Regex.IsMatch(name, @"^(?i)(libcef|node|v8|chrome_elf|mono-2\.0|icudtl|d3dcompiler)")) continue;
                long size = 0;
                try { size = new FileInfo(m.Path).Length; } catch { }
                if (size > 50L * 1024 * 1024) continue;

                DiskFile df;
                List<ExportInfo> exps;
                if (!diskCache.TryGetValue(m.Path, out df))
                {
                    df = LoadDisk(m.Path);
                    diskCache[m.Path] = df;
                    if (df == null) { expCache[m.Path] = new List<ExportInfo>(); continue; }
                    exps = Exports(df);
                    expCache[m.Path] = exps;
                }
                else
                {
                    exps = expCache[m.Path];
                }
                if (df == null || exps.Count == 0) continue;

                int found = 0;
                for (int i = 0; i < exps.Count; i++)
                {
                    ExportInfo e = exps[i];
                    long addr = m.Base + e.Rva;
                    int off = df.RvaToOff(e.Rva);
                    if (off < 0 || off + 16 > df.B.Length) continue;
                    byte[] mem = new byte[16];
                    if (!ReadMem(h, addr, mem)) continue;
                    bool same = true;
                    for (int k = 0; k < 8; k++) { if (mem[k] != df.B[off + k]) { same = false; break; } }
                    if (same) continue;

                    long target = 0;
                    string kind = "";
                    if (mem[0] == 0xE9) { target = addr + 5 + BitConverter.ToInt32(mem, 1); kind = "jmp rel32"; }
                    else if (mem[0] == 0xEB) { target = addr + 2 + (sbyte)mem[1]; kind = "jmp rel8"; }
                    else if (mem[0] == 0xFF && mem[1] == 0x25)
                    {
                        long ptr = addr + 6 + BitConverter.ToInt32(mem, 2);
                        byte[] pb = new byte[8];
                        if (ReadMem(h, ptr, pb)) { target = BitConverter.ToInt64(pb, 0); kind = "jmp [rip+disp]"; }
                    }
                    else if (mem[0] == 0x48 && mem[1] == 0xB8 && mem[10] == 0xFF && (mem[11] == 0xE0 || mem[11] == 0xE1))
                    {
                        target = BitConverter.ToInt64(mem, 2);
                        kind = "mov rax,imm64; jmp rax";
                    }
                    else if (mem[0] == 0x68 && mem[5] == 0xC3)
                    {
                        target = (long)(uint)BitConverter.ToInt32(mem, 1);
                        kind = "push imm32; ret";
                    }
                    else if (mem[0] == 0xB8 && mem[5] == 0xFF && mem[6] == 0xE0)
                    {
                        target = (long)(uint)BitConverter.ToInt32(mem, 1);
                        kind = "mov eax,imm; jmp eax";
                    }
                    else continue;

                    if (target == 0) continue;
                    if (target >= m.Base && target < m.Base + m.Size) continue;

                    ModInfo tm = FindMod(mods, target);
                    string targetPath = tm != null ? tm.Path : "";
                    bool unbacked = tm == null;
                    bool trusted = false;
                    if (!unbacked)
                    {
                        if (MatchPrefix(targetPath, trustedPrefixes)) trusted = true;
                        if (!trusted && !string.IsNullOrEmpty(trustedRootDir) && targetPath.StartsWith(trustedRootDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                        {
                            string rest = targetPath.Substring(trustedRootDir.TrimEnd('\\').Length + 1);
                            if (rest.IndexOf('\\') < 0) trusted = true;
                        }
                    }
                    if (trusted) continue;

                    string key = m.Path + "|" + e.Name + "|" + target.ToString("X");
                    if (!seen.Add(key)) continue;

                    HookFinding f = new HookFinding();
                    f.Pid = pid;
                    f.ProcessName = proc.ProcessName;
                    f.ModulePath = m.Path;
                    f.ModuleName = name;
                    f.Function = e.Name;
                    f.Target = "0x" + target.ToString("X") + (unbacked ? " (unbacked)" : "") + " [" + kind + "]";
                    f.TargetPath = targetPath;
                    f.TargetUnbacked = unbacked;
                    result.Add(f);
                    found++;
                    if (found >= maxHooks) break;
                }
            }
        }
        catch (Exception ex) { LastError = ex.Message; }
        finally { if (h != IntPtr.Zero) CloseHandle(h); }
        return result.ToArray();
    }
}
'@

if (-not ('HookScan' -as [type])) {
    Add-Type -TypeDefinition $csHook -Language CSharp -ErrorAction Stop
}

# =====================================================================================
#  Handle scan: processes holding a read/write/thread handle to a running FiveM process
# =====================================================================================
$csHandle = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

public class HandleFinding
{
    public int TargetPid;
    public string TargetName;
    public int HolderPid;
    public string HolderName;
    public string Rights;
}

public static class HandleScan
{
    private const int SystemExtendedHandleInformation = 64;
    private const uint PROCESS_DUP_HANDLE = 0x0040;
    private const uint DUPLICATE_SAME_ACCESS = 0x00000002;
    private const uint STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
    {
        public IntPtr Object;
        public IntPtr UniqueProcessId;
        public IntPtr HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, IntPtr buf, int len, out int retLen);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcHandle, IntPtr dstProc, out IntPtr dstHandle, uint access, bool inherit, uint options);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetProcessId(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    public static string LastError = "";

    private static string RightsText(uint access)
    {
        List<string> r = new List<string>();
        if ((access & 0x0002) != 0) r.Add("CREATE_THREAD");
        if ((access & 0x0008) != 0) r.Add("VM_OPERATION");
        if ((access & 0x0020) != 0) r.Add("VM_WRITE");
        if ((access & 0x0010) != 0) r.Add("VM_READ");
        if ((access & 0x0001) != 0) r.Add("TERMINATE");
        if ((access & 0x0004) != 0) r.Add("SET_INFORMATION");
        return string.Join("|", r.ToArray());
    }

    public static HandleFinding[] ScanForTarget(int targetPid, string[] excludeNames)
    {
        LastError = "";
        List<HandleFinding> result = new List<HandleFinding>();
        IntPtr buf = IntPtr.Zero;
        try
        {
            string targetProcName = "";
            try { Process tp = Process.GetProcessById(targetPid); targetProcName = tp.ProcessName; } catch { }
            int size = 1 << 20;
            int retLen = 0;
            int status = unchecked((int)STATUS_INFO_LENGTH_MISMATCH);
            for (int attempt = 0; attempt < 8; attempt++)
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal(size);
                status = NtQuerySystemInformation(SystemExtendedHandleInformation, buf, size, out retLen);
                if (status != unchecked((int)STATUS_INFO_LENGTH_MISMATCH)) break;
                size = Math.Max(size * 2, retLen + (1 << 16));
            }
            if (status != 0)
            {
                LastError = "NtQuerySystemInformation failed: 0x" + status.ToString("X");
                return result.ToArray();
            }
            int count = Marshal.ReadIntPtr(buf).ToInt32();
            int entrySize = Marshal.SizeOf(typeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));
            // SYSTEM_HANDLE_INFORMATION_EX: NumberOfHandles + Reserved (two pointer-sized fields)
            long basePtr = buf.ToInt64() + 2L * IntPtr.Size;
            IntPtr curProc = GetCurrentProcess();
            int selfPid = Process.GetCurrentProcess().Id;
            Dictionary<int, IntPtr> holders = new Dictionary<int, IntPtr>();
            Dictionary<int, string> holderNames = new Dictionary<int, string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                for (int i = 0; i < count; i++)
                {
                    IntPtr p = new IntPtr(basePtr + (long)i * entrySize);
                    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX e = (SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)Marshal.PtrToStructure(p, typeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));
                    uint access = e.GrantedAccess;
                    if ((access & 0x002A) == 0) continue;
                    long holderPid64 = e.UniqueProcessId.ToInt64();
                    if (holderPid64 <= 0 || holderPid64 > int.MaxValue) continue;
                    int holderPid = (int)holderPid64;
                    if (holderPid == 0 || holderPid == 4 || holderPid == selfPid || holderPid == targetPid) continue;
                    IntPtr srcProc;
                    if (!holders.TryGetValue(holderPid, out srcProc))
                    {
                        srcProc = OpenProcess(PROCESS_DUP_HANDLE, false, holderPid);
                        holders[holderPid] = srcProc;
                        string hn = "";
                        try { hn = Process.GetProcessById(holderPid).ProcessName; } catch { }
                        holderNames[holderPid] = hn;
                    }
                    if (srcProc == IntPtr.Zero) continue;
                    string hname = holderNames[holderPid];
                    if (hname.Length == 0) continue;
                    bool skip = false;
                    if (excludeNames != null)
                    {
                        for (int x = 0; x < excludeNames.Length; x++)
                        {
                            if (hname.Equals(excludeNames[x], StringComparison.OrdinalIgnoreCase)) { skip = true; break; }
                        }
                    }
                    if (skip) continue;
                    IntPtr dup;
                    if (!DuplicateHandle(srcProc, e.HandleValue, curProc, out dup, 0, false, DUPLICATE_SAME_ACCESS)) continue;
                    bool match = false;
                    try
                    {
                        if (dup != IntPtr.Zero && dup != new IntPtr(-1))
                        {
                            uint pid = GetProcessId(dup);
                            if (pid == (uint)targetPid) match = true;
                        }
                    }
                    finally { if (dup != IntPtr.Zero && dup != new IntPtr(-1)) CloseHandle(dup); }
                    if (!match) continue;
                    string rights = RightsText(access);
                    string key = holderPid + "|" + rights;
                    if (!seen.Add(key)) continue;
                    HandleFinding f = new HandleFinding();
                    f.TargetPid = targetPid;
                    f.TargetName = targetProcName;
                    f.HolderPid = holderPid;
                    f.HolderName = hname;
                    f.Rights = rights;
                    result.Add(f);
                }
            }
            finally
            {
                foreach (KeyValuePair<int, IntPtr> kv in holders)
                {
                    if (kv.Value != IntPtr.Zero && kv.Value != new IntPtr(-1)) CloseHandle(kv.Value);
                }
            }
        }
        catch (Exception ex) { LastError = ex.Message; }
        finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); }
        return result.ToArray();
    }
}
'@

if (-not ('HandleScan' -as [type])) {
    Add-Type -TypeDefinition $csHandle -Language CSharp -ErrorAction Stop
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
$script:SysNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($d in @("$env:windir\System32", "$env:windir\SysWOW64")) {
    if (Test-Path -LiteralPath $d) {
        foreach ($f in [System.IO.Directory]::EnumerateFiles($d, '*.dll')) { [void]$script:SysNames.Add([System.IO.Path]::GetFileName($f)) }
    }
}

# Real Windows components live in WinSxS. A file that merely sits in System32 (installed by an
# audio driver, 7-Zip, a vendor tool...) must NOT be treated as a system DLL - otherwise every
# such application looks like a "proxy DLL" false positive.
$script:WinSxSNames = $null
if (-not $SkipWinSxSCheck) {
    Write-Progress -Id 0 -Activity 'Preparing' -Status 'Indexing Windows image (WinSxS) DLL names...'
    try { $script:WinSxSNames = [DllAudit]::TreeFileNames("$env:windir\WinSxS") } catch { $script:WinSxSNames = $null }
}

# DLL redystrybuowalne - legalnie leza przy aplikacjach, nie traktujemy ich jako hijack
$script:RedistRx = [regex]'(?i)^(api-ms-win-|ext-ms-|msvcp\d|msvcr\d|vcruntime\d|vccorlib\d|concrt\d|ucrtbase[d]?\.dll$|mfc\d|atl\d|vcomp\d|d3dcompiler_\d|d3dx\d|xinput\d|vulkan-1|dxcompiler|dxil|onnxruntime|directml|icu|libcef|chrome_elf|mono-2\.0|sqlite3|e_sqlite3|swiftshader|libegl|libglesv2|vk_swiftshader|nvngx)'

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
    param($WorkerId, $Queue, $Counters, $SysNames, $WinSxSNames, $SysPrefixes, $UserPrefixes, $RedistRx, $Findings, $Source, $FiveMPrefixes, $FiveMPlugins, $FiveMBin, $FiveMOfficial, $FiveMBad, $FiveMAppRoot, $BadSysDirs, $TrustedRx, $TrustedVendorRx, $ReshadeNames)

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

        # Only names that exist in the Windows image (WinSxS) are real system DLLs.
        # A vendor DLL dropped into System32 by a driver/installer is not one of them.
        $isProtectedSysName = $false
        if ($WinSxSNames) { $isProtectedSysName = $WinSxSNames.Contains($name) }
        else { $isProtectedSysName = $SysNames.Contains($name) }
        $isSysName = $isProtectedSysName -and -not $RedistRx.IsMatch($name)

        $isSysPath = $false
        foreach ($p in $SysPrefixes) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isSysPath = $true; break } }

        $isFiveM = $false
        foreach ($p in $FiveMPrefixes) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isFiveM = $true; break } }
        $isFiveMPlugins = $item.StartsWith($FiveMPlugins, [StringComparison]::OrdinalIgnoreCase)
        $isFiveMBin = $item.StartsWith($FiveMBin, [StringComparison]::OrdinalIgnoreCase)

        # FiveM: official install dirs / root-level DLLs are expected; everything else is suspicious
        $isFiveMOfficial = $false
        foreach ($p in $FiveMOfficial) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isFiveMOfficial = $true; break } }
        if (-not $isFiveMOfficial -and $item.StartsWith($FiveMAppRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $relFiveM = $item.Substring($FiveMAppRoot.Length + 1)
            if ($relFiveM.IndexOf('\') -lt 0) { $isFiveMOfficial = $true }
        }
        $isFiveMBad = $false
        foreach ($p in $FiveMBad) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isFiveMBad = $true; break } }

        $isBadSysDir = $false
        foreach ($p in $BadSysDirs) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isBadSysDir = $true; break } }
        $isDriveRootDll = ($item -match '^[A-Za-z]:\\[^\\]+\.dll$')

        $sev = $null
        $reason = $null
        $signal = $false
        $misplacedKind = $null

        $isStore = $item.StartsWith("$env:ProgramFiles\WindowsApps\", [StringComparison]::OrdinalIgnoreCase)

        if ($status -eq 'BadDigest') {
            $sev = 'High'
            if ($item -match '(?i)\\Windows\\|\\Temp\\|\\Downloads\\|\\Desktop\\') { $sev = 'Critical' }
            $reason = 'Signature does not match the file content (file modified after signing)'
            $signal = $true
            # patched / cracked audio plugins are very common and unrelated to game cheats
            if ($item -match '(?i)\\(VSTPlugins|VST3)\\') { $sev = 'Medium'; $signal = $false }
        }
        elseif ($status -eq 'Invalid') {
            # Broken/odd chains are common on legit files; keep as review-only unless other signals escalate it.
            $sev = 'Medium'
            $reason = 'Signature present but invalid (chain / format error)'
            $signal = $false
        }
        elseif ($isSysName -and -not $isSysPath -and -not $isStore) {
            # Name-collision alone is noisy (e.g. some apps ship proxies). Keep it visible
            # only when the file is unsigned/untrusted AND sits in a user-writable/drop location,
            # or when PE analysis later confirms a real proxy/cheat. This cuts false positives hard.
            $isDropLocation = $false
            foreach ($p in $UserPrefixes) { if ($item.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $isDropLocation = $true; break } }
            if ($status -eq 'Unsigned') {
                if ($isDropLocation) {
                    $sev = 'High'
                    $reason = "Name matches system DLL '$name', file is unsigned and outside the system folders in a user-writable location - proxy DLL / DLL sideloading candidate"
                    $signal = $true
                }
                else {
                    $sev = 'Medium'
                    $reason = "Name matches system DLL '$name', file is unsigned and outside the system folders - review manually (possible proxy DLL)"
                    $signal = $false
                }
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
                $isDropUser = ($item -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\|\\Windows\\Tasks\\') -or ($item -match '^[A-Za-z]:\\Users\\[^\\]+\\[^\\]+\.dll$')
                if ($Source -eq 'LoadedModule' -and $item -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\') {
                    $sev = 'Critical'
                    $reason = 'Unsigned DLL loaded into a running process from a Temp / Downloads / Desktop folder - injection candidate'
                    $signal = $true
                }
                elseif ($isDropUser) {
                    $sev = 'High'
                    $reason = 'Unsigned file in a common drop location (Temp/Downloads/Desktop/Tasks)'
                    $signal = $true
                }
                else {
                    # AppData/ProgramData unsigned DLLs are extremely common; keep them low-noise.
                    # Real threats still surface via PE/proxy/cheat detection, system-name collision,
                    # loaded-module checks, or explicit bad locations.
                    $sev = 'Medium'
                    $reason = 'Unsigned file in a user-writable location (review manually if unexpected)'
                    $signal = $false
                }
            }
            else {
                $sev = 'Medium'
                $reason = 'Unsigned file'
            }
        }

        # --- DLL in a folder where DLLs do not belong -------------------------------------
        if ($isFiveMBad -or ($isFiveM -and -not $isFiveMOfficial -and -not $isFiveMPlugins -and -not $isFiveMBin)) {
            $misplacedKind = 'MISPLACED'
            if ($signedOk) {
                if (-not $sev -or $sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') { $sev = 'High' }
            }
            else {
                if ($sev -ne 'Critical') { $sev = 'Critical' }
            }
            $reason = "DLL in a FiveM folder where DLLs do not belong ($([System.IO.Path]::GetDirectoryName($item))) - dropped payload / cheat component"
            $signal = $true
        }
        elseif ($isBadSysDir -and -not $signedOk) {
            $misplacedKind = 'MISPLACED'
            if (-not $sev -or $sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') { $sev = 'High' }
            $reason = "Unsigned DLL in a system folder where DLLs do not belong ($([System.IO.Path]::GetDirectoryName($item)))"
            $signal = $true
        }
        elseif ($isDriveRootDll -and -not $signedOk) {
            $misplacedKind = 'MISPLACED'
            if (-not $sev -or $sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') { $sev = 'High' }
            $reason = 'Unsigned DLL lying in a drive root (not a normal application folder)'
            $signal = $true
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

            $len = 0
            try { $len = (New-Object System.IO.FileInfo $item).Length } catch { }

            # ReShade / DXVK whitelist hardened: must use a real ReShade/DXVK DLL name,
            # carry the crosire/ReShade/DXVK identity and be a plausibly sized module.
            $isReshade = ($ReshadeNames -contains $name.ToLowerInvariant()) -and (($company -match '(?i)crosire') -or ($descr -match '(?i)ReShade|DXVK')) -and ($len -gt 150000)
            # MSYS2 / Cygwin POSIX runtime shipped with Git for Windows / MinGit / MSYS2.
            # It legitimately uses ReadProcessMemory, WriteProcessMemory, remote threads and has hooking strings.
            $isMsysRuntime = ($name -match '(?i)^(msys|cygwin)-.*\.dll$') -and (($company -match '(?i)Red Hat|MSYS2|Cygwin') -or ($descr -match '(?i)Cygwin|MSYS2|POSIX'))
            # Trusted framework name only skips PE analysis when the vendor info matches a known framework vendor,
            # the file is plausibly sized and it is not sitting in a drop folder / FiveM plugin folder.
            # A few frameworks never carry version info (Unity GameAssembly, ANGLE, FFmpeg) - accept those by
            # name + realistic size only.
            $vendorlessKnown = ($name -match '(?i)^(gameassembly\.dll|libglesv2\.dll|libegl\.dll|ffmpeg.*|avcodec.*|avfilter.*|avformat.*|avutil.*|swscale.*|sqlite3\.dll|e_sqlite3\.dll|openimageio.*|openvdb.*|opensubdiv.*|alembic.*|oiio.*|opencolorio.*)$') -and ($len -gt 500000)
            $isTrustedFramework = $TrustedRx.IsMatch($name) -and (($TrustedVendorRx.IsMatch($company) -or $TrustedVendorRx.IsMatch($descr)) -or $vendorlessKnown) -and ($len -gt 100000) -and (-not $isFiveMPlugins) -and ($item -notmatch '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\')

            # Managed Unity/Mono/.NET assemblies: native keyword heuristics are meaningless there.
            $isManaged = ($item -match '(?i)\\Managed\\[^\\]+\.dll$') -or ($item -match '(?i)\\Reference Assemblies\\|\\Microsoft SDKs\\|\\dotnet\\(shared|sdk|packs)\\|\\WindowsPowerShell\\|\\System\.Management\.Automation\\')
            # Audio VST plugins: contain harmless anti-debug / copy-protection strings.
            $isVstPlugin = ($item -match '(?i)\\(VSTPlugins|VST3)\\[^\\]+\.dll$')
            # Java runtime DLLs shipped with the installed JRE/JDK.
            $isJvmRuntime = ($item -match '(?i)\\java-runtime[^\\]*\\|\\(jdk|jre)[\d._-]*\\')
            # CitizenFX / FiveM runtime copies (e.g. citizen\clr2\lib\mono) - legitimate client files.
            $isCitizenRuntime = ($item -match '(?i)\\citizen\\clr2\\lib\\mono\\') -or (($item -match '(?i)\\citizen\\(clr2|common|resources)\\') -and (($company -match '(?i)CitizenFX|Mono|Microsoft') -or ($name -match '(?i)^(citizenfx|mono-)')))
            # Microsoft debugger redistributables (dbgeng / dbgcore / dbghelp) shipped next to games / SDKs.
            $isMicrosoftDebug = ($name -match '(?i)^(dbgeng|dbgcore|dbghelp|dbgmodel|dbgui|dbgshim)\.dll$') -and ($company -match '(?i)Microsoft')
            # Known GTA / FiveM modding tools (OpenIV, CodeWalker).
            $isModTool = ($company -match '(?i)New Technology Studio|CodeWalker|dexyfex') -or ($descr -match '(?i)OpenIV|CodeWalker') -or ($item -match '(?i)\\OpenIV\\|\\CodeWalker\\')
            # ENB graphics mod (d3d11 proxy) - visual mod, not a cheat.
            $isEnb = ($company -match '(?i)\bENB\b|ENBSeries') -or ($descr -match '(?i)ENBSeries')
            # Online-Fix game crack loader (winmm proxy) - piracy component, not a cheat.
            $isOnlineFix = ($company -match '(?i)Online-Fix') -or ($descr -match '(?i)DllLoader')
            # unsigned binary pretending to be Microsoft in its version info
            $isFakeMs = (-not $signedOk) -and ($status -ne 'Error') -and ($company -match '(?i)^Microsoft')

            # unsigned DLL dropped into FiveM.app\plugins -> client plugin / cheat candidate
            if ($isFiveMPlugins -and -not $signedOk -and -not $isReshade) {
                if (-not $sev -or $sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') {
                    $sev = 'High'
                }
                if (-not $misplacedKind) {
                    $reason = 'Unsigned DLL in the FiveM plugins folder (client plugin) - mod / cheat candidate'
                }
                $signal = $true
            }

            # unsigned DLL sitting directly in a user profile root (e.g. C:\Users\name\*.dll) is suspicious
            if (-not $signedOk -and -not $isReshade -and -not $misplacedKind) {
                $userRootDll = $false
                if ($item -match '^(?i)[A-Za-z]:\\Users\\[^\\]+\\[^\\]+\.dll$') { $userRootDll = $true }
                if ($userRootDll) {
                    if (-not $sev -or $sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') { $sev = 'High' }
                    $reason = 'Unsigned DLL sitting directly in a user profile root folder - unusual and worth checking'
                    $signal = $true
                }
            }

            $verdict = ''
            $score = 0
            $overlap = 0.0
            $inds = ''

            # --- PE analysis: only unsigned / invalid-signature candidates, signed binaries are noise ---
            $skipPeAnalysis = $isReshade -or $isMsysRuntime -or $isTrustedFramework -or $isManaged -or $isVstPlugin -or $isJvmRuntime -or $isCitizenRuntime -or $isMicrosoftDebug -or $isModTool -or $isEnb -or $isOnlineFix
            if (-not $signedOk -and -not $skipPeAnalysis -and $status -ne 'Error') {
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

            # unsigned binary whose version info claims Microsoft -> impersonation.
            # Only in truly suspicious drop locations. Microsoft legitimately ships many unsigned
            # SDK/interop/DirectX DLLs in Program Files and Windows - those are not flagged.
            $msDropLoc = ($item -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\') -or ($item -match '^[A-Za-z]:\\[^\\]+\.dll$') -or $isFiveMBad -or ($isFiveM -and -not $isFiveMOfficial -and -not $isFiveMBin)
            $msHighContext = ($item -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\') -or ($item -match '^[A-Za-z]:\\[^\\]+\.dll$') -or $isFiveMBad -or $isSysName
            if ($isFakeMs -and -not $isTrustedFramework -and $msDropLoc -and $verdict -ne 'CHEAT' -and $verdict -ne 'PROXY DLL' -and $verdict -ne 'Suspicious') {
                $verdict = 'IMPERSONATION'
                if ($msHighContext) {
                    if (-not $sev -or $sev -eq 'Low' -or $sev -eq 'Medium' -or $sev -eq 'Info') { $sev = 'High' }
                    $reason = "Unsigned file claims '$company' in its version info - possible Microsoft impersonation in a drop location"
                    $signal = $true
                }
                else {
                    $sev = 'Medium'
                    $reason = "Unsigned file claims '$company' in its version info - review manually (low-confidence impersonation signal)"
                    $signal = $false
                }
            }

            # Legitimate frameworks / managed assemblies / known runtimes / game modding tools -> Low,
            # hidden by default. Never applied to misplaced files or genuinely tampered signatures.
            if (-not $misplacedKind -and $status -ne 'BadDigest' -and $verdict -ne 'CHEAT' -and $verdict -ne 'PROXY DLL' -and $verdict -ne 'IMPERSONATION') {
                if ($isManaged) {
                    $verdict = 'Managed assembly'
                    $sev = 'Low'
                    $reason = 'Managed .NET / Unity assembly - native cheat keyword heuristics do not apply'
                    $signal = $false
                }
                elseif ($isVstPlugin) {
                    $verdict = 'VST plugin'
                    $sev = 'Low'
                    $reason = 'Audio VST plugin - anti-debug / licensing strings are normal for copy-protected plugins'
                    $signal = $false
                }
                elseif ($isJvmRuntime) {
                    $verdict = 'JVM runtime'
                    $sev = 'Low'
                    $reason = 'Java runtime DLL (JRE / JDK) - legitimate runtime component'
                    $signal = $false
                }
                elseif ($isCitizenRuntime) {
                    $verdict = 'CitizenFX runtime'
                    $sev = 'Low'
                    $reason = 'CitizenFX / FiveM runtime component (mono / citizen folder) - legitimate client file'
                    $signal = $false
                }
                elseif ($isMicrosoftDebug) {
                    $verdict = 'Microsoft redistributable'
                    $sev = 'Low'
                    $reason = 'Microsoft debugger component (dbgeng/dbgcore/dbghelp) shipped with the application - legitimate redistributable'
                    $signal = $false
                }
                elseif ($isModTool) {
                    $verdict = 'MOD TOOL'
                    $sev = 'Low'
                    $reason = 'GTA / FiveM modding tool component (OpenIV / CodeWalker) - legitimate, not a cheat'
                    $signal = $false
                }
                elseif ($isEnb) {
                    $verdict = 'GRAPHICS MOD'
                    $sev = 'Low'
                    $reason = 'ENB graphics mod proxy DLL - visual mod, not a cheat'
                    $signal = $false
                }
                elseif ($isOnlineFix) {
                    $verdict = 'CRACK LOADER'
                    $sev = 'Medium'
                    $reason = 'Online-Fix game crack loader (DLL proxy) - piracy component, not a cheat'
                    $signal = $false
                }
                elseif ($isTrustedFramework) {
                    $verdict = 'Trusted framework'
                    $sev = 'Low'
                    $reason = 'Known legitimate framework / runtime (vendor matches, realistic size) - not analyzed with keyword heuristics'
                    $signal = $false
                }
            }

            # FiveM.app\bin is the official FiveM build - do not report generic noise from it
            if ($isFiveMBin -and $verdict -ne 'PROXY DLL' -and $verdict -ne 'CHEAT' -and $sev -ne 'Critical') {
                $verdict = ''
                $sev = 'Low'
                $reason = 'FiveM built-in component (not reported)'
                $signal = $false
            }

            # ReShade / DXVK = legitimate post-processing injector (e.g. FiveM plugins\dxgi.dll) - never flag,
            # but only in a legitimate location (a ReShade DLL dropped in mods/cache is still misplaced)
            if ($isReshade -and -not $misplacedKind) {
                $verdict = 'ReShade/DXVK'
                $sev = 'Low'
                $reason = 'ReShade/DXVK - well-known legitimate post-processing injector (FiveM / graphics mods)'
                $signal = $false
            }

            # misplaced DLL keeps its location finding unless PE analysis already classified it as CHEAT / PROXY / Suspicious
            if ($misplacedKind) {
                if (-not $verdict -or $verdict -eq 'Clean') {
                    $verdict = 'MISPLACED'
                    if ($isFiveMBad -or ($isFiveM -and -not $isFiveMOfficial -and -not $isFiveMPlugins -and -not $isFiveMBin)) {
                        $reason = "DLL in a FiveM folder where DLLs do not belong ($([System.IO.Path]::GetDirectoryName($item))) - dropped payload / cheat component"
                    }
                    elseif ($isBadSysDir) {
                        $reason = "Unsigned DLL in a system folder where DLLs do not belong ($([System.IO.Path]::GetDirectoryName($item)))"
                    }
                    elseif ($isDriveRootDll) {
                        $reason = 'Unsigned DLL lying in a drive root (not a normal application folder)'
                    }
                    $signal = $true
                }
            }
            elseif ($isFiveMPlugins -and -not $signedOk -and -not $isReshade -and (-not $verdict -or $verdict -eq 'Clean')) {
                $verdict = 'PLUGIN'
            }

            # legit MSYS2 / Cygwin runtime outside FiveM is not cheat noise
            if ($isMsysRuntime -and -not $isFiveM -and -not $misplacedKind) {
                $verdict = 'Trusted runtime'
                $sev = 'Low'
                $reason = 'MSYS2 / Cygwin POSIX runtime (Git for Windows / MSYS2) - legitimate'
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
    $findings = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'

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
        [void]$ps.AddArgument($script:WinSxSNames)
        [void]$ps.AddArgument($script:SysPrefixes)
        [void]$ps.AddArgument($script:UserPrefixes)
        [void]$ps.AddArgument($script:RedistRx)
        [void]$ps.AddArgument($findings)
        [void]$ps.AddArgument($Source)
        [void]$ps.AddArgument($script:FiveMPrefixes)
        [void]$ps.AddArgument($script:FiveMPluginsPrefix)
        [void]$ps.AddArgument($script:FiveMBinPrefix)
        [void]$ps.AddArgument($script:FiveMOfficialPrefixes)
        [void]$ps.AddArgument($script:FiveMBadDllPrefixes)
        [void]$ps.AddArgument($script:FiveMAppRoot)
        [void]$ps.AddArgument($script:BadSysDllPrefixes)
        [void]$ps.AddArgument($script:TrustedRx)
        [void]$ps.AddArgument($script:TrustedVendorRx)
        [void]$ps.AddArgument($script:ReshadeNames)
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

    $extSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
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

$knownNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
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
        $sevM = 'Low'
        $sigM = $false
        if ($exe -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\') { $sevM = 'High'; $sigM = $true }
        elseif ($exe -match '(?i)\\FiveM\\|\\CitizenFX\\') { $sevM = 'Medium'; $sigM = $true }
        $all.Add([pscustomobject]@{
            Severity = $sevM; Signal = $sigM; Status = 'Missing'; Verdict = 'MISSING DLL'; FiveM = $false
            Source = 'ImportTable'; FileName = [System.IO.Path]::GetFileName($exe); Path = $exe; Signer = ''; Company = ''; Describe = ''
            Reason = "EXE imports '$d' but that DLL does not exist anywhere on disk (deleted / removed)"
            Indicators = ''; Score = 0; Proxy = 0; LoadedBy = ''; SizeBytes = 0; LastWrite = $null; SHA256 = ''
        })
    }
}
Write-Host ("      EXEs checked: {0:N0} | missing-DLL findings: {1:N0}" -f $exeFiles.Count, ($all | Where-Object { $_.Verdict -eq 'MISSING DLL' }).Count) -ForegroundColor DarkGray
Write-Host ''

# =====================================================================================
#  Phase 5 - inline hooks in running FiveM processes
# =====================================================================================
if (-not $SkipHooks) {
    Write-Host '[+] Scanning FiveM processes for inline hooks...' -ForegroundColor Cyan
    $fiveMProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^FiveM' })
    if ($fiveMProcs.Count -eq 0) {
        Write-Host '      FiveM is not running - hook scan skipped' -ForegroundColor DarkGray
    }
    else {
        $trustedHookTargets = @(
            "$env:LOCALAPPDATA\FiveM\FiveM.app\bin\",
            "$env:LOCALAPPDATA\FiveM\FiveM.app\citizen\",
            "$env:LOCALAPPDATA\FiveM\FiveM.app\data\game-storage\",
            "$env:LOCALAPPDATA\FiveM\FiveM.app\data\nui-storage\"
        ) + $script:SysPrefixes
        $hookCount = 0
        foreach ($hp in $fiveMProcs) {
            $hooks = $null
            try { $hooks = [HookScan]::ScanProcess($hp.Id, [string[]]$script:FiveMRoots, [string[]]$trustedHookTargets, $script:FiveMAppRoot, 100) } catch { }
            if ([HookScan]::LastError) {
                Write-Host ("      PID {0} ({1}): {2}" -f $hp.Id, $hp.ProcessName, [HookScan]::LastError) -ForegroundColor DarkYellow
            }
            if (-not $hooks -or $hooks.Length -eq 0) { continue }

            $byMod = @{}
            foreach ($hk in $hooks) {
                if (-not $byMod.ContainsKey($hk.ModulePath)) { $byMod[$hk.ModulePath] = New-Object System.Collections.Generic.List[object] }
                [void]$byMod[$hk.ModulePath].Add($hk)
            }
            foreach ($mp in $byMod.Keys) {
                $list = $byMod[$mp]
                $first = $list[0]
                $parts = @()
                $hasUnbacked = $false
                foreach ($h in $list) {
                    $t = "$($h.Function) -> $($h.Target)"
                    if ($h.TargetPath) { $t = "$t -> $($h.TargetPath)" }
                    $parts += $t
                    if ($h.TargetUnbacked) { $hasUnbacked = $true }
                }
                $sigH = $null
                try { $sigH = [DllAudit]::CheckSignature($mp) } catch { }
                $unsignedH = $false
                if ($sigH) {
                    if ($sigH.Status -eq 'Unsigned' -or $sigH.Status -eq 'Invalid' -or $sigH.Status -eq 'BadDigest' -or $sigH.Status -eq 'UntrustedRoot') { $unsignedH = $true }
                }
                $sevH = 'High'
                if ($unsignedH -and $hasUnbacked) { $sevH = 'Critical' }
                $companyH = ''
                $descrH = ''
                try {
                    $viH = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($mp)
                    $companyH = [string]$viH.CompanyName
                    $descrH = [string]$viH.FileDescription
                }
                catch { }
                $hashH = $null
                try { $hashH = [DllAudit]::Sha256($mp) } catch { }
                $fiH = $null
                try { $fiH = New-Object System.IO.FileInfo $mp } catch { }
                $all.Add([pscustomobject]@{
                    Severity = $sevH; Signal = $true; Status = if ($sigH) { [string]$sigH.Status } else { 'Unknown' }
                    Verdict = 'HOOK'; FiveM = $true; Source = 'HookScan'; FileName = $first.ModuleName; Path = $mp
                    Signer = if ($sigH) { [string]$sigH.Signer } else { '' }; Company = $companyH; Describe = $descrH
                    Reason = ("Inline hook(s) in $($first.ModuleName) loaded by $($first.ProcessName) (PID $($first.Pid)): " + ($parts -join '; '))
                    Indicators = ''; Score = $list.Count; Proxy = 0; LoadedBy = [string]$first.ProcessName
                    SizeBytes = if ($fiH) { $fiH.Length } else { 0 }; LastWrite = if ($fiH) { $fiH.LastWriteTime } else { $null }; SHA256 = $hashH
                })
                $hookCount++
            }
        }
        Write-Host ("      FiveM processes: {0} | hooked modules: {1}" -f $fiveMProcs.Count, $hookCount) -ForegroundColor DarkGray
    }
    Write-Host ''
}

# =====================================================================================
#  Phase 6 - EXE loader / injector scan
# =====================================================================================
if (-not $SkipExeScan) {
    Write-Host '[+] Scanning EXE files for cheat-loader / injector behaviour...' -ForegroundColor Cyan
    $loaderCount = 0
    $exeScanned = 0
    foreach ($exe in $exeFiles) {
        $inUser = $false
        foreach ($pfx in $script:UserPrefixes) { if ($exe.StartsWith($pfx, [StringComparison]::OrdinalIgnoreCase)) { $inUser = $true; break } }
        if (-not $inUser) { continue }
        $en = [System.IO.Path]::GetFileName($exe)
        if ($en -match '(?i)^(setup|install|unins|update|patch|redist|vc_redist|dxsetup|dotnet|node|python|java|javaw).*\.exe$') { continue }
        $efi = $null
        try { $efi = New-Object System.IO.FileInfo $exe } catch { }
        if ($efi -and $efi.Length -gt 80MB) { continue }
        $esig = $null
        try { $esig = [DllAudit]::CheckSignature($exe) } catch { }
        if (-not $esig) { continue }
        if ($esig.Status -eq 'Valid' -or $esig.Status -eq 'ValidCatalog') { continue }
        # known GTA / FiveM modding tools (OpenIV, CodeWalker) are not cheats
        $compL0 = ''
        $descL0 = ''
        try {
            $viL0 = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
            $compL0 = [string]$viL0.CompanyName
            $descL0 = [string]$viL0.FileDescription
        }
        catch { }
        if (($compL0 -match '(?i)New Technology Studio|CodeWalker|dexyfex') -or ($descL0 -match '(?i)OpenIV|CodeWalker') -or ($exe -match '(?i)\\OpenIV\\|\\CodeWalker\\')) { continue }
        $lr = $null
        try { $lr = [PeScan]::AnalyzeLoader($exe) } catch { }
        if (-not $lr -or -not $lr.IsPe) { continue }
        $exeScanned++
        if ($lr.Verdict -ne 'LOADER' -and $lr.Verdict -ne 'Suspicious') { continue }
        $sevL = 'High'
        if ($lr.Verdict -eq 'Suspicious') { $sevL = 'Medium' }
        if ($esig.Status -eq 'BadDigest') { $sevL = 'Critical' }
        $indsL = (@($lr.Indicators) -join '; ')
        $hashL = $null
        try { $hashL = [DllAudit]::Sha256($exe) } catch { }
        $compL = ''
        $descL = ''
        try {
            $viL = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
            $compL = [string]$viL.CompanyName
            $descL = [string]$viL.FileDescription
        }
        catch { }
        $all.Add([pscustomobject]@{
            Severity = $sevL; Signal = $true; Status = [string]$esig.Status; Verdict = 'LOADER'; FiveM = $false
            Source = 'ExeScan'; FileName = $en; Path = $exe; Signer = [string]$esig.Signer; Company = $compL; Describe = $descL
            Reason = ("EXE loader indicators (score $([int]$lr.Score)): " + $indsL)
            Indicators = $indsL; Score = [int]$lr.Score; Proxy = 0; LoadedBy = ''
            SizeBytes = if ($efi) { $efi.Length } else { 0 }; LastWrite = if ($efi) { $efi.LastWriteTime } else { $null }; SHA256 = $hashL
        })
        $loaderCount++
    }
    Write-Host ("      EXEs checked: {0:N0} | unsigned analyzed: {1:N0} | loader findings: {2}" -f $exeFiles.Count, $exeScanned, $loaderCount) -ForegroundColor DarkGray
    Write-Host ''
}

# =====================================================================================
#  Helpers for extra findings (handles, persistence, vulnerable drivers)
# =====================================================================================
function Get-CmdTargetPath {
    param([string]$Command)
    if (-not $Command) { return '' }
    $s = [string]$Command
    try { $s = [Environment]::ExpandEnvironmentVariables($s) } catch { }
    $s = $s.Trim()
    $s = $s -replace '^\\\?\?\\', ''
    $s = $s -replace '(?i)^\\SystemRoot\\', ($env:windir.TrimEnd('\') + '\')
    if ($s -match '^"([^"]+?\.(?:exe|dll|sys))') { return $matches[1] }
    if ($s -match '(?i)^([A-Za-z]:\\[^",]+?\.(?:exe|dll|sys))\b') { return $matches[1] }
    if ($s -match '(?i)([A-Za-z]:\\[^",]+?\.(?:exe|dll|sys))') { return $matches[1] }
    if ($s -match '(?i)^(?:rundll32(?:\.exe)?\s+)?([^,\s"]+\.dll)') {
        $p = $matches[1]
        if ($p -notmatch '^[A-Za-z]:\\' -and $p -match '\\') { $p = Join-Path $env:windir $p }
        return $p
    }
    return ''
}

function Test-SuspiciousTargetPath {
    param([string]$FilePath)
    if (-not $FilePath) { return $false }
    if ($FilePath -match '(?i)\\Temp\\|\\Downloads\\|\\Desktop\\') { return $true }
    if ($FilePath -match '(?i)^[A-Za-z]:\\[^\\]+\.(exe|dll|sys)$') { return $true }
    return $false
}

function Get-AncestorPids {
    param([int]$ProcessId)
    $set = @{}
    $cur = $ProcessId
    for ($i = 0; $i -lt 16; $i++) {
        $p = $null
        try { $p = Get-CimInstance Win32_Process -Filter ("ProcessId=$cur") -ErrorAction Stop } catch { break }
        if (-not $p) { break }
        $parent = 0
        try { $parent = [int]$p.ParentProcessId } catch { break }
        if ($parent -le 0 -or $set.ContainsKey($parent)) { break }
        $set[$parent] = $true
        $cur = $parent
    }
    return $set
}

function New-AuditFinding {
    param($Severity, [string]$Verdict, [string]$Source, [string]$Path, [string]$Reason, [string]$Indicators = '', [int]$Score = 0, [string]$LoadedBy = '', [bool]$FiveM = $false)
    $sig = $null; $company = ''; $descr = ''; $hash = $null; $fi = $null
    $exists = $false
    try { $exists = Test-Path -LiteralPath $Path -PathType Leaf } catch { }
    if ($exists) {
        try { $sig = [DllAudit]::CheckSignature($Path) } catch { }
        try { $fi = New-Object System.IO.FileInfo $Path } catch { }
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
            $company = [string]$vi.CompanyName
            $descr = [string]$vi.FileDescription
        }
        catch { }
        try { $hash = [DllAudit]::Sha256($Path) } catch { }
    }
    $fn = ''
    try { $fn = [System.IO.Path]::GetFileName($Path) } catch { }
    return [pscustomobject]@{
        Severity = $Severity; Signal = $true; Status = if ($sig) { [string]$sig.Status } else { '' }
        Verdict = $Verdict; FiveM = $FiveM; Source = $Source; FileName = $fn; Path = $Path
        Signer = if ($sig) { [string]$sig.Signer } else { '' }; Company = $company; Describe = $descr
        Reason = $Reason; Indicators = $Indicators; Score = $Score; Proxy = 0; LoadedBy = $LoadedBy
        SizeBytes = if ($fi) { $fi.Length } else { 0 }; LastWrite = if ($fi) { $fi.LastWriteTime } else { $null }; SHA256 = $hash
    }
}

# =====================================================================================
#  Phase 7 - processes holding read/write handles to a running FiveM process
# =====================================================================================
if (-not $SkipHandleScan) {
    Write-Host '[+] Looking for processes with a read/write handle to FiveM...' -ForegroundColor Cyan
    $handleFiveM = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^FiveM' })
    if ($handleFiveM.Count -eq 0) {
        Write-Host '      FiveM is not running - handle scan skipped' -ForegroundColor DarkGray
    }
    else {
        $excludeHolders = @('MsMpEng', 'NisSrv', 'SecurityHealthService', 'MsSense', 'csrss', 'wininit', 'services', 'System', 'Registry', 'smss', 'MemCompression', 'Idle')
        $handleCount = 0
        $holderCache = @{}
        foreach ($tp in $handleFiveM) {
            $hf = @()
            try { $hf = [HandleScan]::ScanForTarget($tp.Id, [string[]]$excludeHolders) } catch { }
            if ([HandleScan]::LastError) {
                Write-Host ("      PID {0} ({1}): {2}" -f $tp.Id, $tp.ProcessName, [HandleScan]::LastError) -ForegroundColor DarkYellow
            }
            # parent processes / launchers legitimately keep an all-access handle to the child
            $ancestors = Get-AncestorPids -ProcessId $tp.Id
            foreach ($h in $hf) {
                if ($ancestors.ContainsKey([int]$h.HolderPid)) { continue }
                if ($h.HolderName -match '(?i)^(OpenConsole|conhost|WindowsTerminal|WindowsTerminalPreview|wt)$') { continue }
                $holderPath = ''
                if ($holderCache.ContainsKey([int]$h.HolderPid)) { $holderPath = [string]$holderCache[[int]$h.HolderPid] }
                else {
                    try { $holderPath = [string](Get-Process -Id $h.HolderPid -ErrorAction Stop).Path } catch { }
                    $holderCache[[int]$h.HolderPid] = $holderPath
                }
                $holderUnsigned = $true
                if ($holderPath) {
                    try {
                        $hs = [DllAudit]::CheckSignature($holderPath)
                        if ($hs -and ($hs.Status -eq 'Valid' -or $hs.Status -eq 'ValidCatalog')) { $holderUnsigned = $false }
                    }
                    catch { }
                }
                $sevHd = 'High'
                if ($holderUnsigned -or (Test-SuspiciousTargetPath $holderPath)) { $sevHd = 'Critical' }
                $who = "'" + $h.HolderName + "' (PID " + $h.HolderPid + ")"
                if ($holderPath) { $who = $who + " " + $holderPath }
                $reasonHd = "Process $who holds a handle to FiveM '$($h.TargetName)' (PID $($h.TargetPid)) with rights $($h.Rights) - external cheat / overlay injection candidate"
                $holderTarget = ''
                if ($holderPath) { $holderTarget = $holderPath }
                else { $holderTarget = "PID " + $h.HolderPid + " (" + $h.HolderName + ")" }
                $all.Add((New-AuditFinding -Severity $sevHd -Verdict 'HANDLE' -Source 'HandleScan' -Path $holderTarget -Reason $reasonHd -Indicators $h.Rights -Score 0 -LoadedBy ([string]$h.TargetName) -FiveM $true))
                $handleCount++
            }
        }
        Write-Host ("      FiveM processes: {0} | suspicious handle holders: {1}" -f $handleFiveM.Count, $handleCount) -ForegroundColor DarkGray
    }
    Write-Host ''
}

# =====================================================================================
#  Phase 8 - persistence (Run keys, AppInit, AppCert, Winlogon, services) + BYOVD drivers
# =====================================================================================
if (-not $SkipPersistence) {
    Write-Host '[+] Checking persistence points and vulnerable kernel drivers...' -ForegroundColor Cyan
    $persistCount = 0
    $byovdCount = 0
    $auditCache = @{}

    function Test-IsUnsigned {
        param([string]$FilePath)
        try {
            $s = [DllAudit]::CheckSignature($FilePath)
            if (-not $s) { return $true }
            if ($s.Status -eq 'Valid' -or $s.Status -eq 'ValidCatalog') { return $false }
            return $true
        }
        catch { return $true }
    }

    # --- Run / RunOnce keys -----------------------------------------------------------
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    foreach ($rk in $runKeys) {
        if (-not (Test-Path -LiteralPath $rk)) { continue }
        $key = $null
        try { $key = Get-Item -LiteralPath $rk -ErrorAction Stop } catch { continue }
        foreach ($vn in @($key.GetValueNames())) {
            $cmd = ''
            try { $cmd = [string]$key.GetValue($vn, '', 'DoNotExpandEnvironmentNames') } catch { }
            if (-not $cmd) { continue }
            $target = Get-CmdTargetPath $cmd
            if (-not $target) { continue }
            if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { continue }
            if (-not (Test-SuspiciousTargetPath $target)) { continue }
            if (-not (Test-IsUnsigned $target)) { continue }
            $sevP = 'High'
            $all.Add((New-AuditFinding -Severity $sevP -Verdict 'PERSISTENCE' -Source 'Persistence' -Path $target -Reason "Autorun entry '$vn' in $rk launches an unsigned file from a suspicious location: $cmd"))
            $persistCount++
        }
    }

    # --- AppInit_DLLs -----------------------------------------------------------------
    $winKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )
    foreach ($wk in $winKeys) {
        if (-not (Test-Path -LiteralPath $wk)) { continue }
        $wp = $null
        try { $wp = Get-ItemProperty -LiteralPath $wk -ErrorAction Stop } catch { continue }
        $appInit = [string]$wp.AppInit_DLLs
        $loadInit = $wp.LoadAppInit_DLLs
        $initOn = $false
        if ($null -ne $loadInit) { $initOn = ([string]$loadInit -eq '1' -or [string]$loadInit -eq '0x1') }
        if (-not $appInit -or -not $appInit.Trim() -or -not $initOn) { continue }
        foreach ($dll in @($appInit -split '[,\s]+' | Where-Object { $_ })) {
            $dpath = [string]$dll
            try { $dpath = [Environment]::ExpandEnvironmentVariables($dpath) } catch { }
            if ($dpath -notmatch '^[A-Za-z]:\\') { $dpath = Join-Path "$env:windir\System32" $dpath }
            if (-not (Test-Path -LiteralPath $dpath -PathType Leaf)) { continue }
            $underSys = $false
            foreach ($sp in $script:SysPrefixes) { if ($dpath.StartsWith($sp, [StringComparison]::OrdinalIgnoreCase)) { $underSys = $true; break } }
            if ($underSys -and -not (Test-IsUnsigned $dpath)) { continue }
            $sevA = 'High'
            if (Test-SuspiciousTargetPath $dpath -or (Test-IsUnsigned $dpath)) { $sevA = 'High' }
            $all.Add((New-AuditFinding -Severity $sevA -Verdict 'PERSISTENCE' -Source 'AppInit' -Path $dpath -Reason "AppInit_DLLs is enabled and loads '$dpath' into every user process (global DLL injection)"))
            $persistCount++
        }
    }

    # --- AppCertDlls ------------------------------------------------------------------
    $certKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCertDlls',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AppCertDlls'
    )
    foreach ($ck in $certKeys) {
        if (-not (Test-Path -LiteralPath $ck)) { continue }
        $cp = $null
        try { $cp = Get-ItemProperty -LiteralPath $ck -ErrorAction Stop } catch { continue }
        foreach ($prop in @($cp.PSObject.Properties)) {
            if ($prop.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
            $dpath = Get-CmdTargetPath ([string]$prop.Value)
            if (-not $dpath) { continue }
            if (-not (Test-Path -LiteralPath $dpath -PathType Leaf)) { continue }
            $sevC = 'High'
            if (-not (Test-IsUnsigned $dpath)) { $sevC = 'Medium' }
            $all.Add((New-AuditFinding -Severity $sevC -Verdict 'PERSISTENCE' -Source 'AppCertDlls' -Path $dpath -Reason "AppCertDlls entry '$($prop.Name)' loads '$dpath' into every process that calls CreateProcess (global injection, rarely legitimate)"))
            $persistCount++
        }
    }

    # --- Winlogon Shell / Userinit ----------------------------------------------------
    $wlKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if (Test-Path -LiteralPath $wlKey) {
        $wl = $null
        try { $wl = Get-ItemProperty -LiteralPath $wlKey -ErrorAction Stop } catch { }
        if ($wl) {
            $shellVal = ([string]$wl.Shell).Trim()
            if ($shellVal -and $shellVal -notmatch '(?i)^explorer\.exe$') {
                $shPath = $env:windir + '\explorer.exe'
                $all.Add((New-AuditFinding -Severity 'High' -Verdict 'PERSISTENCE' -Source 'Winlogon' -Path $shPath -Reason "Winlogon Shell was modified to '$shellVal' (default is explorer.exe) - logon persistence / shell hijack"))
                $persistCount++
            }
            $uiVal = ([string]$wl.Userinit).Trim()
            if ($uiVal) {
                $firstUi = Get-CmdTargetPath (($uiVal -split ',')[0].Trim())
                if ($firstUi) {
                    $okUi = $firstUi.Equals(($env:windir.TrimEnd('\') + '\system32\userinit.exe'), [StringComparison]::OrdinalIgnoreCase) -or $firstUi.Equals(($env:windir.TrimEnd('\') + '\SysWOW64\userinit.exe'), [StringComparison]::OrdinalIgnoreCase)
                    if (-not $okUi) {
                        $sevU = 'High'
                        if (Test-Path -LiteralPath $firstUi -PathType Leaf) {
                            if (-not (Test-IsUnsigned $firstUi)) { $sevU = 'High' }
                        }
                        $all.Add((New-AuditFinding -Severity $sevU -Verdict 'PERSISTENCE' -Source 'Winlogon' -Path $firstUi -Reason "Winlogon Userinit was modified to '$uiVal' (default is userinit.exe) - logon persistence"))
                        $persistCount++
                    }
                }
            }
        }
    }

    # --- Services: ServiceDll hijack, binaries outside system folders, vulnerable drivers
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $svcKeys = @()
    try { $svcKeys = @(Get-ChildItem -LiteralPath $svcRoot -ErrorAction Stop) } catch { }
    foreach ($sk in $svcKeys) {
        $svcName = $sk.PSChildName
        $imgRaw = ''
        try { $imgRaw = [string]($sk.GetValue('ImagePath', '', 'DoNotExpandEnvironmentNames')) } catch { }
        $img = Get-CmdTargetPath $imgRaw
        if ($img) {
            $imgBase = ''
            try { $imgBase = [System.IO.Path]::GetFileName($img).ToLowerInvariant() } catch { }
            $imgExists = $false
            try { $imgExists = Test-Path -LiteralPath $img -PathType Leaf } catch { }

            # known vulnerable kernel driver registered as a service (BYOVD)
            if ($imgBase -and ($script:KnownVulnDrivers -contains $imgBase) -and ($imgExists -or $imgBase -like '*.sys')) {
                if (-not $imgExists) { continue }
                $svcState = 'unknown'
                try { $svcState = [string](Get-Service -Name $svcName -ErrorAction Stop).Status } catch { }
                $uns = Test-IsUnsigned $img
                $sevB = 'High'
                if ($svcState -ne 'Running' -and -not $uns) { $sevB = 'Medium' }
                if ($uns) { $sevB = 'Critical' }
                if (Test-SuspiciousTargetPath $img) { $sevB = 'Critical' }
                $all.Add((New-AuditFinding -Severity $sevB -Verdict 'BYOVD' -Source 'Service' -Path $img -Reason "Known vulnerable kernel driver '$imgBase' is registered as service '$svcName' (state: $svcState) - bring-your-own-vulnerable-driver kernel R/W candidate"))
                $byovdCount++
            }
            elseif ($imgExists -and (Test-SuspiciousTargetPath $img)) {
                $unsI = Test-IsUnsigned $img
                $sevS = 'High'
                if ($unsI) { $sevS = 'Critical' }
                $all.Add((New-AuditFinding -Severity $sevS -Verdict 'PERSISTENCE' -Source 'Service' -Path $img -Reason "Service '$svcName' runs a binary from a suspicious location ($img) - persistence / dropped service"))
                $persistCount++
            }
        }

        # ServiceDll (svchost) pointing outside the system image
        $sdRaw = ''
        try {
            $paramsKey = Join-Path $sk.PSPath 'Parameters'
            if (Test-Path -LiteralPath $paramsKey) {
                $pk = Get-Item -LiteralPath $paramsKey -ErrorAction Stop
                $sdRaw = [string]$pk.GetValue('ServiceDll', '', 'DoNotExpandEnvironmentNames')
            }
        }
        catch { }
        if ($sdRaw) {
            $sd = Get-CmdTargetPath $sdRaw
            if ($sd -and (Test-Path -LiteralPath $sd -PathType Leaf)) {
                $underSysSd = $false
                foreach ($sp in $script:SysPrefixes) { if ($sd.StartsWith($sp, [StringComparison]::OrdinalIgnoreCase)) { $underSysSd = $true; break } }
                if (-not $underSysSd) {
                    $unsSd = Test-IsUnsigned $sd
                    $sevSd = 'High'
                    if ($unsSd) { $sevSd = 'Critical' }
                    $all.Add((New-AuditFinding -Severity $sevSd -Verdict 'PERSISTENCE' -Source 'ServiceDll' -Path $sd -Reason "Service '$svcName' has ServiceDll outside the system folders ($sd) - svchost DLL hijack / persistence"))
                    $persistCount++
                }
            }
        }
    }

    # --- known vulnerable driver files dropped in user temp / downloads ---------------
    $dropDirs = @("$env:TEMP", "$env:windir\Temp", "$env:USERPROFILE\Downloads")
    $dropSeen = @{}
    foreach ($dd in $dropDirs) {
        if (-not (Test-Path -LiteralPath $dd)) { continue }
        $sysFiles = @()
        try { $sysFiles = @(Get-ChildItem -LiteralPath $dd -Recurse -Filter '*.sys' -File -ErrorAction SilentlyContinue) } catch { }
        foreach ($sf in $sysFiles) {
            $bn = $sf.Name.ToLowerInvariant()
            if ($script:KnownVulnDrivers -notcontains $bn) { continue }
            $full = $sf.FullName
            if ($dropSeen.ContainsKey($full.ToLowerInvariant())) { continue }
            $dropSeen[$full.ToLowerInvariant()] = $true
            $unsD = Test-IsUnsigned $full
            $sevD = 'High'
            if ($unsD) { $sevD = 'Critical' }
            $all.Add((New-AuditFinding -Severity $sevD -Verdict 'BYOVD' -Source 'DriverDrop' -Path $full -Reason "Known vulnerable kernel driver '$bn' dropped in a temp / download folder - BYOVD candidate"))
            $byovdCount++
        }
    }

    Write-Host ("      persistence findings: {0} | vulnerable driver (BYOVD) findings: {1}" -f $persistCount, $byovdCount) -ForegroundColor DarkGray
    Write-Host ''
}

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
        $missSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        if ($script:WinSxSNames) {
            foreach ($n in $names) { if (-not $script:WinSxSNames.Contains($n)) { [void]$missSet.Add($n) } }
        }
        else {
            $missing = [DllAudit]::MissingInTree("$env:windir\WinSxS", [string[]]$names)
            foreach ($n in $missing) { [void]$missSet.Add($n) }
        }
        foreach ($c in $coreSys) {
            if (-not $missSet.Contains($c.FileName)) { continue }
            if ($c.Verdict -eq 'CHEAT' -or $c.Verdict -eq 'PROXY DLL' -or $c.Verdict -eq 'IMPERSONATION') { continue }
            $bn = ([string]$c.FileName).ToLowerInvariant()
            $dangerous = ([string]$c.Indicators) -match '(?i)service DLL hijack|writes ServiceDll|embedded PE|kernel R/W|abuses a vulnerable kernel driver|manual map'
            if (($script:HijackNames -contains $bn) -or $dangerous) {
                $c.Severity = 'Critical'
                $c.Signal = $true
                $c.Reason = "Unsigned file '$($c.FileName)' in a system folder that is NOT part of the Windows image (WinSxS) and has hijack / malicious indicators - planted / dropped file. Check it manually!"
            }
            else {
                $c.Severity = 'Medium'
                $c.Signal = $false
                $c.Reason = 'Third-party DLL in a system folder, not part of the Windows image (WinSxS) - installed by a driver / application, not a Windows component. Low risk unless paired with hijack indicators.'
            }
        }

        # The name may exist in WinSxS while the System32 copy was replaced. Compare SHA256
        # against every WinSxS copy of the same name - no match means tampered / planted.
        $hashCandidates = @($coreSys | Where-Object { -not $missSet.Contains($_.FileName) })
        if ($hashCandidates.Count -gt 0) {
            $hNames = New-Object System.Collections.Generic.List[string]
            $hHashes = New-Object System.Collections.Generic.List[string]
            $hSizes = New-Object System.Collections.Generic.List[long]
            $hRows = New-Object System.Collections.Generic.List[object]
            foreach ($c in $hashCandidates) {
                $h = [string]$c.SHA256
                if (-not $h) { try { $h = [DllAudit]::Sha256($c.Path) } catch { } }
                if (-not $h) { continue }
                $sz = [long]$c.SizeBytes
                if ($sz -le 0) { try { $sz = (New-Object System.IO.FileInfo $c.Path).Length } catch { } }
                $hNames.Add([string]$c.FileName)
                $hHashes.Add($h)
                $hSizes.Add([long]$sz)
                $hRows.Add($c)
            }
            if ($hNames.Count -gt 0) {
                $matchArr = [DllAudit]::TreeHashMatches("$env:windir\WinSxS", $hNames.ToArray(), $hHashes.ToArray(), $hSizes.ToArray())
                for ($hi = 0; $hi -lt $hRows.Count; $hi++) {
                    if ($hi -lt $matchArr.Length -and -not $matchArr[$hi]) {
                        $c = $hRows[$hi]
                        $c.Severity = 'Critical'
                        $c.Signal = $true
                        $c.Reason = "Unsigned system DLL '$($c.FileName)' whose SHA256 does NOT match any copy in the Windows image (WinSxS) - replaced / planted Windows file. Check it manually!"
                    }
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
    elseif ($r.LoadedBy) {
        $lb = [string]$r.LoadedBy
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
[void]$sb.AppendLine(("Mode        : {0}" -f $(if ($ShowAll) { 'all findings (-ShowAll)' } else { 'Critical+High only (default, low-noise)' })))
[void]$sb.AppendLine(("MinSeverity : {0}" -f $MinSeverity))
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
$displaySevs = @('Critical', 'High')
if ($ShowAll -or $MinSeverity -eq 'Medium' -or $MinSeverity -eq 'Low' -or $MinSeverity -eq 'Info') {
    $displaySevs = @('Critical', 'High', 'Medium', 'Low', 'Info')
}
foreach ($sev in $displaySevs) {
    Write-Host ("  {0,-9}: {1,6}" -f $sev, $counts[$sev]) -ForegroundColor $sevColor[$sev]
}
$cheats = @($report | Where-Object { $_.Verdict -eq 'CHEAT' -or $_.Verdict -eq 'PROXY DLL' })
if ($cheats.Count -gt 0) {
    Write-Host ("  Cheats / proxy DLL: {0}" -f $cheats.Count) -ForegroundColor Red
}
$loadersHooks = @($report | Where-Object { $_.Verdict -eq 'LOADER' -or $_.Verdict -eq 'HOOK' })
if ($loadersHooks.Count -gt 0) {
    Write-Host ("  Loaders / hooks: {0}" -f $loadersHooks.Count) -ForegroundColor Red
}
$misplaced = @($report | Where-Object { $_.Verdict -eq 'MISPLACED' })
if ($misplaced.Count -gt 0) {
    Write-Host ("  Misplaced DLLs: {0}" -f $misplaced.Count) -ForegroundColor Yellow
}
$persistF = @($report | Where-Object { $_.Verdict -eq 'PERSISTENCE' })
if ($persistF.Count -gt 0) {
    Write-Host ("  Persistence: {0}" -f $persistF.Count) -ForegroundColor Yellow
}
$byovdF = @($report | Where-Object { $_.Verdict -eq 'BYOVD' })
if ($byovdF.Count -gt 0) {
    Write-Host ("  Vulnerable drivers (BYOVD): {0}" -f $byovdF.Count) -ForegroundColor Red
}
$handleF = @($report | Where-Object { $_.Verdict -eq 'HANDLE' })
if ($handleF.Count -gt 0) {
    Write-Host ("  Suspicious process handles: {0}" -f $handleF.Count) -ForegroundColor Red
}
$impF = @($report | Where-Object { $_.Verdict -eq 'IMPERSONATION' })
if ($impF.Count -gt 0) {
    Write-Host ("  Microsoft impersonation: {0}" -f $impF.Count) -ForegroundColor Yellow
}
if (-not $ShowAll) {
    Write-Host ("  hidden generic unsigned noise: {0:N0} (use -ShowAll to see them)" -f $hiddenCount) -ForegroundColor DarkGray
}

$top = @($report | Where-Object {
    $_.Severity -eq 'Critical' -or $_.Severity -eq 'High' -or $_.Verdict -eq 'CHEAT' -or $_.Verdict -eq 'PROXY DLL' -or $_.Verdict -eq 'LOADER' -or $_.Verdict -eq 'HOOK' -or $_.Verdict -eq 'MISPLACED' -or $_.Verdict -eq 'HANDLE' -or $_.Verdict -eq 'BYOVD' -or $_.Verdict -eq 'PERSISTENCE' -or $_.Verdict -eq 'IMPERSONATION'
} | Sort-Object @{ Expression = {
    if ($_.Verdict -eq 'CHEAT' -or $_.Verdict -eq 'PROXY DLL') { 0 }
    elseif ($_.Verdict -eq 'LOADER' -or $_.Verdict -eq 'HOOK' -or $_.Verdict -eq 'HANDLE' -or $_.Verdict -eq 'BYOVD' -or $_.Verdict -eq 'PERSISTENCE' -or $_.Verdict -eq 'IMPERSONATION') { 1 }
    elseif ($_.Verdict -eq 'MISPLACED') { 2 }
    else { $order[$_.Severity] + 3 }
} }, Path)
if ($top.Count -gt 0) {
    Write-Host ''
    Write-Host ' Top findings:' -ForegroundColor White
    $i = 0
    $seenTop = @{}
    foreach ($t in $top) {
        if ($seenTop.ContainsKey($t.Path)) { continue }
        $seenTop[$t.Path] = $true
        if ($i -ge 25) { Write-Host ("  ... and {0} more in the report" -f ($top.Count - 25)) -ForegroundColor DarkGray; break }
        $verdictTag = @('CHEAT', 'PROXY DLL', 'LOADER', 'HOOK', 'MISPLACED', 'PLUGIN', 'MISSING DLL', 'GHOST MODULE', 'HANDLE', 'BYOVD', 'PERSISTENCE', 'IMPERSONATION')
        $tag = if ($verdictTag -contains $t.Verdict) { "$($t.Severity.ToUpper())/$($t.Verdict)" } else { $t.Severity.ToUpper() }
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
Write-Host ' Note: default view is low-noise (Critical + High only). Medium/Low/Info are hidden to avoid' -ForegroundColor DarkGray
Write-Host ' false-positive spam. Use -ShowAll or -MinSeverity Low for full details.' -ForegroundColor DarkGray
Write-Host ''







