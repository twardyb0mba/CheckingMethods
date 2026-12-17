# CheckingMethods.ps1 â€” whole-machine DLL cheat / sideloading scanner

PowerShell 5.1+ script. Scans **every fixed drive** for DLLs and reports only the
suspicious ones: cheat DLLs, proxy DLLs (DLL sideloading), tampered or planted system
files, injected modules, **deleted DLLs** that are still referenced, **misplaced DLLs**,
**EXE cheat loaders / injectors**, **inline hooks in a running FiveM process**,
**processes holding read/write handles to FiveM**, **persistence**, **vulnerable kernel
drivers (BYOVD)** and **Microsoft impersonation**.

Built with FiveM cheats first, but it checks the whole machine (Windows, Program Files,
AppData, Temp, ProgramData, other users, game librariesâ€¦).

By default it prints **only Critical + High findings** (a handful of rows), not every
unsigned DLL on the disk and not Medium/Low noise. This keeps false positives low while still
surfacing the DLLs that matter.

## Run

Najpewniejsza lokalna komenda (działa też gdy zwykłe uruchamianie `.ps1` jest blokowane):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Users\stani\Desktop\dsa\CheckingMethods.ps1"
```

Wersja one-liner (gdy skrypt jest hostowany pod URL) — naprawia TLS na starszych Windows i używa `UseBasicParsing`:

```powershell
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; Set-ExecutionPolicy -Scope Process Bypass -Force; & ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing 'https://raw.githubusercontent.com/twardyb0mba/CheckingMethods/main/CheckingMethods.ps1')))
```

Alternatywnie w PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
& "C:\Users\stani\Desktop\dsa\CheckingMethods.ps1"
```

Run as **Administrator** (otherwise Windows / Program Files / other users are skipped).
Reports land on the Desktop in `CheckingMethods_YYYYMMDD_HHMMSS\` unless `-OutputFolder`
is given.

Common variants:

```powershell
.\CheckingMethods.ps1                 # whole machine, Critical+High only (low-noise default)
.\CheckingMethods.ps1 -FiveMOnly      # only FiveM.app / plugins / mods / CitizenFX cache (+ FiveM processes)
.\CheckingMethods.ps1 -SkipHooks      # do not scan running FiveM processes for inline hooks
.\CheckingMethods.ps1 -SkipExeScan    # do not scan EXE files for loader / injector behaviour
.\CheckingMethods.ps1 -SkipHandleScan # do not look for processes holding handles to FiveM
.\CheckingMethods.ps1 -SkipPersistence # skip Run/AppInit/AppCert/Winlogon/services/BYOVD checks
.\CheckingMethods.ps1 -ShowAll        # EVERYTHING, including generic unsigned DLL noise
.\CheckingMethods.ps1 -Path "C:\Program Files\Spotify"
.\CheckingMethods.ps1 -MinSeverity High
.\CheckingMethods.ps1 -IncludeWinSxS -Throttle 16
```

## What is reported by default (signal only)

| Severity | Meaning |
|---|---|
| **Critical** | `BadDigest` (file modified after signing); unsigned file in `System32`/`SysWOW64` that is **not in the Windows image (WinSxS)** or whose **SHA256 does not match any WinSxS copy** of the same name â€” planted/replaced; **PROXY DLL**; **CHEAT**; **GHOST MODULE** (mapped into a process, deleted from disk); `ServiceDll` pointing to a deleted file; unsigned DLL loaded into a process from Temp / Downloads / Desktop; unsigned DLL dropped into a FiveM folder where no DLL belongs (`mods`, `data\cache`, `citizen\resources`, `logs`, `crashes`, CitizenFX profile); **HOOK** into unbacked memory from an unsigned module; **HANDLE** held by an unsigned or temp/download process; unsigned **PERSISTENCE**; unsigned/**dropped BYOVD** driver |
| **High** | unsigned DLL with a **system DLL name** (`dwmapi.dll`, `version.dll`, `msimg32.dll`, `dwrite.dll`, `dxgi.dll`, â€¦) outside the system folders; unsigned DLL in **FiveM\plugins**; module injected into a FiveM process; **Suspicious** PE verdict; EXE importing a missing DLL; **LOADER** (unsigned EXE with injection APIs + FiveM/GTA/Minecraft/cheat context); **HOOK** (inline detour in a FiveM module pointing to a plugin DLL or unbacked memory); signed DLL in a FiveM folder where DLLs do not belong; unsigned DLL in `Windows\Temp`, `Tasks`, `Fonts`, `Help`, `Media` or a drive root; **HANDLE** held by a signed process; **PERSISTENCE** entry; known vulnerable driver **BYOVD**; **IMPERSONATION** (unsigned file in a drop location claiming Microsoft) |
| **Medium** | signed system-name DLL from another publisher; untrusted self-signed certificate; EXE in a non-user folder importing a missing DLL; **Suspicious** EXE loader candidate; stopped signed vulnerable driver service; signed AppCertDlls entry |

Hidden by default (visible with `-ShowAll`): generic unsigned DLLs in Program Files,
AppData, Temp, `.node` modules, signed copies of system DLLs, Store apps, ReShade/DXVK,
FiveM built-in components.

The summary shows how many generic rows were hidden, e.g. `hidden generic unsigned noise: 617`.

## How a file is judged

1. **Signature** â€” embedded + catalog Authenticode (Microsoft files are not falsely â€œunsignedâ€).
2. **Name collision** â€” the file name exists in `System32`/`SysWOW64` but the file sits outside
   the system folders â†’ proxy DLL / DLL sideloading pattern. No per-app exceptions: `dwrite.dll`
   in Discord, `version.dll` in a game folder etc. are always reported (users confirmed these
   names are abused by cheat loaders).
3. **PE analysis** â€” exports (incl. forwarded exports), import table, ASCII + UTF-16 strings,
   then a weighted score. Also detects **packed / encrypted sections** (UPX/MPRESS/â€¦ names,
   virtual-only executable sections, entropy > 7.6), **embedded PE images** (dropper / hidden
   payload) and large overlays containing a PE.
4. **Hardened trust lists** â€” a framework name (`libcef`, `mono-2.0`, `icu`, `gameassembly`,
   `vulkan-1`, `dxcompiler`, â€¦) only skips PE heuristics when the file also has a matching
   vendor in its version info (or a realistic size for vendorless ANGLE / FFmpeg / GameAssembly),
   is plausibly large and is **not** in Temp / Downloads / Desktop / FiveM plugins. ReShade/DXVK
   is only whitelisted under a real ReShade/DXVK DLL name (`dxgi.dll`, `d3d9.dll`, `d3d11.dll`,
   `opengl32.dll`, `vulkan-1.dll`, â€¦), with crosire/ReShade/DXVK identity and > 150 KB.
   Binaries > 30 MB are no longer skipped completely â€” their head and tail (8 MB each) are
   still scanned, closing the padding evasion gap.
5. **System32 verification** â€” unsigned `System32`/`SysWOW64` DLLs are checked against WinSxS
   twice: the file name must exist there, and its SHA256 must match one of the WinSxS copies.
   A planted DLL that reuses a legitimate Windows name is therefore still `Critical`.

`Verdict` column: `PROXY DLL`, `CHEAT`, `Suspicious`, `Clean`, `System copy`, `ReShade/DXVK`,
`GHOST MODULE`, `INJECTED`, `MISSING DLL`, `MISPLACED`, `HOOK`, `LOADER`, `PLUGIN`,
`Trusted runtime`, `HANDLE`, `PERSISTENCE`, `BYOVD`, `IMPERSONATION`.

Strong indicators (CHEAT needs score â‰¥ 12 and â‰¥ 2 strong; Suspicious needs score â‰¥ 8 and â‰¥ 1 strong):

| Indicator | Score |
|---|---|
| kernel R/W primitives (`MmCopyVirtualMemory`, `KeStackAttachProcess`, â€¦) | 6 |
| vulnerable kernel driver (`RTCore64`, `iqvw64e`, `WinRing0`, `DBUtil.sys`, â€¦) | 8 |
| service DLL hijack (`PcaSvc`, `winloc`) | 6 |
| `csrss` tampering | 6 |
| targets Minecraft (`minecraft`, `lunarclient`, `badlion`, â€¦) | 6 |
| ImGui overlay | 4 |
| cheat features (`aimbot`, `killaura`, `godmode`, `noclip`, `magic bullet`, `silent aim`, `ESP`, â€¦) | 5 |
| known cheat menu names (`Eulen`, `RedEngine`, `Skeet`, `Gamesense`, `Neverlose`, `OneTap`, `Fatality`) | 8 |
| GTA/FiveM cheat natives (`SET_PLAYER_INVINCIBLE`, `GIVE_WEAPON_TO_PED`, â€¦) | 6 |
| HWID / auth (`hwid`, `auth.gg`, `keyauth`) | 4 |
| Discord webhook (exfiltration) | 5 |
| forwarded exports / proxy export overlap | 4 / 10 |

Weak (context only, never enough alone): `ReadProcessMemory`, `WriteProcessMemory`,
`CreateRemoteThread`, hooks, anti-debug, `cheat/hack/bypass` keywords, input simulation,
NT APIs.

A `PROXY DLL` verdict means: the file exports â‰¥ 50% of the functions of the real system DLL
with the same name (even a single export is enough) and is unsigned â†’ classic cheat loader.
A byte-identical copy of the system DLL (same SHA256) is downgraded to `Low / System copy`.

## Deleted DLL detection

- **Ghost modules** â€” `Get-Process` shows the module is mapped into a running process, but the
  file no longer exists on disk â†’ `Critical / GHOST MODULE` (injected / self-deleting payload).
- **ServiceDll** â€” `HKLM\SYSTEM\CurrentControlSet\Services\*\Parameters\ServiceDll` pointing to
  a file that does not exist â†’ `Critical / MISSING DLL`.
- **Unresolved EXE imports** â€” `.exe` files in user-writable folders (Users, ProgramData, Windows\Temp)
  whose PE import table names a DLL that exists nowhere on disk â†’ `High` (Temp/Downloads/Desktop)
  or `Medium / MISSING DLL`.

## Misplaced DLL detection

- **FiveM folders where a DLL never belongs** â€” `mods`, `data\cache`, `citizen\resources`,
  `logs`, `crashes`, `%APPDATA%\CitizenFX`, `%LOCALAPPDATA%\CitizenFX` â†’
  `Critical / MISPLACED` (unsigned) or `High / MISPLACED` (signed).
- **Unexpected FiveM subfolders** â€” any DLL under `FiveM.app` that is not a root-level DLL and
  not in `bin`, `citizen`, `data\game-storage`, `data\nui-storage` or `plugins`.
- **System folders where a DLL never belongs** â€” `Windows\Temp`, `Windows\Tasks`,
  `Windows\Fonts`, `Windows\Help`, `Windows\Media`, `System32\Tasks` and drive roots:
  unsigned DLL â†’ `High / MISPLACED`.
- `plugins` is handled separately: any unsigned DLL â†’ `High / PLUGIN`; ReShade/DXVK are
  whitelisted, but only when they sit in a legitimate location (a ReShade DLL dropped in
  `mods` or `data\cache` is still reported as misplaced).

## EXE loader scan

- Scans `.exe` files in user-writable folders (Users, ProgramData, Windows\Temp); signed
  EXEs are skipped, installers/updaters by name are skipped.
- Loader indicators:
  - remote-process injection set: `OpenProcess` + `WriteProcessMemory` +
    `CreateRemoteThread` / `NtCreateThreadEx` / `QueueUserAPC` / `SetThreadContext`,
  - manual mapping: `NtCreateSection` + `NtMapViewOfSection`,
  - `VirtualAllocEx` + `WriteProcessMemory`, `SeDebugPrivilege`,
  - ntdll / named-pipe / low-level loader usage.
- A finding requires **context**: FiveM / GTA V, Minecraft, a known cheat-menu name, cheat
  keywords or injection keywords. Verdict `LOADER` (High) or `Suspicious` (Medium);
  a `BadDigest` EXE is Critical.

## Inline hook scan (FiveM)

- Runs only when a `FiveM*` process is running (`-SkipHooks` disables it).
- For every exported function of modules loaded from the FiveM tree, the bytes in memory are
  compared with the DLL on disk. Detected prologues: `jmp rel32`, `jmp rel8`,
  `jmp [rip+disp]`, `mov rax,imm64 + jmp`, `push imm32 + ret`.
- A finding is reported only when the hook target is **outside the module** and not in a
  trusted location (FiveM official modules, System32). Targets in `plugins`, `mods`, cache,
  user paths or unbacked `VirtualAlloc` memory are reported as `High / HOOK` â€” or `Critical`
  when the hooking module is unsigned and the target is unbacked.
- Limitations: it scans module exports (not D3D `Present` hooks inside `dxgi.dll`), requires
  Administrator/`OpenProcess`, and some legitimate overlays/anti-cheats also hook. Review
  individual hooks before acting.

## Process handle scan (FiveM)

- Runs only when a `FiveM*` process is running (`-SkipHandleScan` disables it).
- Enumerates system handles (`NtQuerySystemInformation`) and duplicates candidate handles to
  find processes holding a handle to the FiveM process with `PROCESS_VM_WRITE`,
  `PROCESS_VM_OPERATION` or `PROCESS_CREATE_THREAD` rights â€” the typical external cheat /
  overlay injection access.
- Excludes the scan itself, protected/system processes, console hosts and the FiveM process's
  own parent/launcher chain (which legitimately keeps an all-access child handle).
- Holder path unsigned or in Temp / Downloads / Desktop â†’ `Critical / HANDLE`, otherwise
  `High / HANDLE`. If the holder was opened without query rights, `GetProcessId` cannot map it
  to a target and it is skipped (limitation).

## Persistence and vulnerable drivers

- **Run / RunOnce** (`HKLM`/`HKCU`, both 32/64-bit, policy Run keys) â€” an unsigned file launched
  from Temp / Downloads / Desktop or a drive root â†’ `High / PERSISTENCE`.
- **AppInit_DLLs** (when `LoadAppInit_DLLs` is enabled) and **AppCertDlls** â€” global DLL
  injection. Missing/empty values and default Windows configuration are not reported.
- **Winlogon** `Shell` / `Userinit` deviating from `explorer.exe` / `userinit.exe`.
- **Services** â€” `ImagePath` pointing at a binary in Temp / Downloads / Desktop / drive root,
  and `ServiceDll` outside the system folders.
- **BYOVD** â€” known vulnerable kernel drivers (`RTCore64.sys`, `iqvw64e.sys`, `WinRing0.sys`,
  `gdrv.sys`, `DBUtil*.sys`, `physmem.sys`, CPU-Z/ASIO/ENE/InpOut drivers, â€¦) registered as a
  service or dropped as `.sys` files in Temp / Windows\Temp / Downloads â†’
  `High` / `Critical / BYOVD`. Signed, stopped service drivers are `Medium`.
- `-SkipPersistence` disables all of the above.

## Microsoft impersonation

- An unsigned file whose version info says `Microsoftâ€¦` is reported as `High / IMPERSONATION`,
  but only in drop locations (Temp / Downloads / Desktop, FiveM / CitizenFX, drive root) and
  only when the framework whitelist does not apply. Microsoft legitimately ships many unsigned
  SDK, interop and DirectX DLLs in Program Files and Windows â€” those are not flagged.
- Combined with the existing checks, a fake `Microsoft Corporation` DLL dropped next to a game
  or in FiveM is still reported for its location / plugin rules and now also as impersonation.

## FiveM specifics

- FiveM folders are auto-detected: `%LOCALAPPDATA%\FiveM`, `%APPDATA%\CitizenFX`, `%LOCALAPPDATA%\CitizenFX`.
- `-FiveMOnly` scans just those, and only inspects modules of `FiveM*` processes.
- `FiveM.app\plugins` â€” any unsigned DLL is reported `High` (client plugin / cheat candidate);
  ReShade/DXVK are whitelisted only under a real ReShade/DXVK DLL name with matching
  crosire/ReShade/DXVK version info and a realistic size (a fake `dwrite.dll` is never
  whitelisted).
- Modules mapped into a `FiveM*` process from a user-writable path **outside** FiveM â†’
  `High / INJECTED` (overlay / injection candidate).
- `FiveM.app\bin` â€” official build, generic noise suppressed; only `PROXY DLL` / `CHEAT` /
  `Critical` are reported. CEF, Mono, ICU, EasyHook, Vulkan, dxcompiler, libGLESv2,
  chrome_elf, etc. are on the trusted list.

## Output

- `findings.csv` â€” Severity, Verdict, FiveM, Score, Proxy, Status, Source, FileName, Path,
  Signer, Company, Describe, Reason, Indicators, LoadedBy, SizeBytes, LastWrite, SHA256.
- `report.txt` â€” human-readable, grouped by severity.
- `LoadedBy` = processes that currently have the DLL mapped (empty = not loaded).

Nothing is deleted or modified â€” the script only reads files/registry and writes the reports.

## Notes / known false positives

- `SysWOW64\D2D1Debug2.dll` may show as `Critical` â€” it is the Direct2D Debug Layer installed
  by the Windows SDK (not part of WinSxS). Safe if you have the SDK installed.
- â€œUnsignedâ€ alone does not mean malicious. Use `-ShowAll` only when you want the full noise.
- BYOVD detection is name-based plus service/temp location, so a legitimate MSI Afterburner /
  CPU-Z driver installed as a service will be reported â€” it is genuinely a vulnerable driver.
- Handle scan can still report legitimate overlay apps holding write access to FiveM; review
  the process name/path before acting.



