# CheckingMethods.ps1 — whole-machine DLL cheat / sideloading scanner

PowerShell 5.1+ script. Scans **every fixed drive** for DLLs and reports only the
suspicious ones: cheat DLLs, proxy DLLs (DLL sideloading), tampered or planted system
files, injected modules and **deleted DLLs** that are still referenced.

Built with FiveM cheats first, but it checks the whole machine (Windows, Program Files,
AppData, Temp, ProgramData, other users, game libraries…).

By default it prints **only high-signal findings** (a handful of rows), not every
unsigned DLL on the disk.

## Run

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
& "C:\Users\stani\Desktop\dsa\CheckingMethods.ps1"
```

Run as **Administrator** (otherwise Windows / Program Files / other users are skipped).
Reports land on the Desktop in `CheckingMethods_YYYYMMDD_HHMMSS\` unless `-OutputFolder`
is given.

Common variants:

```powershell
.\CheckingMethods.ps1                 # whole machine, signal only
.\CheckingMethods.ps1 -FiveMOnly      # only FiveM.app / plugins / mods / CitizenFX cache (+ FiveM processes)
.\CheckingMethods.ps1 -ShowAll        # EVERYTHING, including generic unsigned DLL noise
.\CheckingMethods.ps1 -Path "C:\Program Files\Spotify"
.\CheckingMethods.ps1 -MinSeverity High
.\CheckingMethods.ps1 -IncludeWinSxS -Throttle 16
```

## What is reported by default (signal only)

| Severity | Meaning |
|---|---|
| **Critical** | `BadDigest` (file modified after signing); unsigned file in `System32`/`SysWOW64` that is **not in the Windows image (WinSxS)** — planted; **PROXY DLL**; **CHEAT**; **GHOST MODULE** (mapped into a process, deleted from disk); `ServiceDll` pointing to a deleted file; unsigned DLL loaded into a process from Temp / Downloads / Desktop |
| **High** | unsigned DLL with a **system DLL name** (`dwmapi.dll`, `version.dll`, `msimg32.dll`, `dwrite.dll`, `dxgi.dll`, …) outside the system folders; unsigned DLL in **FiveM\plugins**; module injected into a FiveM process; **Suspicious** PE verdict; EXE importing a missing DLL |
| **Medium** | signed system-name DLL from another publisher; untrusted self-signed certificate; EXE in a non-user folder importing a missing DLL |

Hidden by default (visible with `-ShowAll`): generic unsigned DLLs in Program Files,
AppData, Temp, `.node` modules, signed copies of system DLLs, Store apps, ReShade/DXVK,
FiveM built-in components.

The summary shows how many generic rows were hidden, e.g. `hidden generic unsigned noise: 617`.

## How a file is judged

1. **Signature** — embedded + catalog Authenticode (Microsoft files are not falsely “unsigned”).
2. **Name collision** — the file name exists in `System32`/`SysWOW64` but the file sits outside
   the system folders → proxy DLL / DLL sideloading pattern. No per-app exceptions: `dwrite.dll`
   in Discord, `version.dll` in a game folder etc. are always reported (users confirmed these
   names are abused by cheat loaders).
3. **PE analysis** — exports (incl. forwarded exports), import table, ASCII + UTF-16 strings,
   then a weighted score. Large frameworks (CEF, Chrome, Mono, ICU, EasyHook, Vulkan,
   dxcompiler, GameAssembly, GLES/EGL, PhysX, …) skip string heuristics, and binaries > 30 MB
   skip strings entirely (every big framework contains every keyword).

`Verdict` column: `PROXY DLL`, `CHEAT`, `Suspicious`, `Clean`, `System copy`, `ReShade/DXVK`,
`GHOST MODULE`, `INJECTED`, `MISSING DLL`.

Strong indicators (CHEAT needs score ≥ 12 and ≥ 2 strong; Suspicious needs score ≥ 8 and ≥ 1 strong):

| Indicator | Score |
|---|---|
| kernel R/W primitives (`MmCopyVirtualMemory`, `KeStackAttachProcess`, …) | 6 |
| vulnerable kernel driver (`RTCore64`, `iqvw64e`, `WinRing0`, `DBUtil.sys`, …) | 8 |
| service DLL hijack (`PcaSvc`, `winloc`) | 6 |
| `csrss` tampering | 6 |
| targets Minecraft (`minecraft`, `lunarclient`, `badlion`, …) | 6 |
| ImGui overlay | 4 |
| cheat features (`aimbot`, `killaura`, `godmode`, `noclip`, `magic bullet`, `silent aim`, `ESP`, …) | 5 |
| known cheat menu names (`Eulen`, `RedEngine`, `Skeet`, `Gamesense`, `Neverlose`, `OneTap`, `Fatality`) | 8 |
| GTA/FiveM cheat natives (`SET_PLAYER_INVINCIBLE`, `GIVE_WEAPON_TO_PED`, …) | 6 |
| HWID / auth (`hwid`, `auth.gg`, `keyauth`) | 4 |
| Discord webhook (exfiltration) | 5 |
| forwarded exports / proxy export overlap | 4 / 10 |

Weak (context only, never enough alone): `ReadProcessMemory`, `WriteProcessMemory`,
`CreateRemoteThread`, hooks, anti-debug, `cheat/hack/bypass` keywords, input simulation,
NT APIs.

A `PROXY DLL` verdict means: the file exports ≥ 50% of the functions of the real system DLL
with the same name (even a single export is enough) and is unsigned → classic cheat loader.
A byte-identical copy of the system DLL (same SHA256) is downgraded to `Low / System copy`.

## Deleted DLL detection

- **Ghost modules** — `Get-Process` shows the module is mapped into a running process, but the
  file no longer exists on disk → `Critical / GHOST MODULE` (injected / self-deleting payload).
- **ServiceDll** — `HKLM\SYSTEM\CurrentControlSet\Services\*\Parameters\ServiceDll` pointing to
  a file that does not exist → `Critical / MISSING DLL`.
- **Unresolved EXE imports** — `.exe` files in user-writable folders (Users, ProgramData, Windows\Temp)
  whose PE import table names a DLL that exists nowhere on disk → `High` (Temp/Downloads/Desktop)
  or `Medium / MISSING DLL`.

## FiveM specifics

- FiveM folders are auto-detected: `%LOCALAPPDATA%\FiveM`, `%APPDATA%\CitizenFX`, `%LOCALAPPDATA%\CitizenFX`.
- `-FiveMOnly` scans just those, and only inspects modules of `FiveM*` processes.
- `FiveM.app\plugins` — any unsigned DLL is reported `High` (client plugin / cheat candidate);
  ReShade/DXVK are whitelisted (detected by `crosire` / `ReShade` / `DXVK`).
- Modules mapped into a `FiveM*` process from a user-writable path **outside** FiveM →
  `High / INJECTED` (overlay / injection candidate).
- `FiveM.app\bin` — official build, generic noise suppressed; only `PROXY DLL` / `CHEAT` /
  `Critical` are reported. CEF, Mono, ICU, EasyHook, Vulkan, dxcompiler, libGLESv2,
  chrome_elf, etc. are on the trusted list.

## Output

- `findings.csv` — Severity, Verdict, FiveM, Score, Proxy, Status, Source, FileName, Path,
  Signer, Company, Describe, Reason, Indicators, LoadedBy, SizeBytes, LastWrite, SHA256.
- `report.txt` — human-readable, grouped by severity.
- `LoadedBy` = processes that currently have the DLL mapped (empty = not loaded).

Nothing is deleted or modified — the script only reads files/registry and writes the reports.

## Notes / known false positives

- `SysWOW64\D2D1Debug2.dll` may show as `Critical` — it is the Direct2D Debug Layer installed
  by the Windows SDK (not part of WinSxS). Safe if you have the SDK installed.
- “Unsigned” alone does not mean malicious. Use `-ShowAll` only when you want the full noise.
