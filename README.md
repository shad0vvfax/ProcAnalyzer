# procAnalyzer

A Windows process-analysis and defensive-RE workbench for .NET 10 (WinForms, VB.NET). Enumerates running processes and their modules, handles, threads, memory and network state; opens files in built-in hex / disassembler / .NET decompiler views; hunts hijacks and persistence across the common Windows surfaces; and exposes the usual injection + tracing primitives for authorized testing.

Requires **Windows 10/11 on x64**. Target framework: `net10.0-windows10.0.26100.0`. Some features need elevation (AppInit / IFEO / HKLM writes, LocalMachine certificate stores, scheduled-task deletion, process debugging of system / PPL processes).

## Build

```powershell
dotnet build procAnalyzer/ProcAnalyzer.vbproj
```

```powershell
dotnet run --project procAnalyzer
```

## Features

### Main toolbar

- **Enum Procs** — primary process list with filter / search
- **Modules**, **Handles**, **Threads**, **Mem Regions**, **Network**, **PE Info** — per-process views for the selected PID
- **Launch** — start a new process with the args from the input box
- **Debug** — attach a user-mode debugger session
- **Search Grid**, **Export Grid** — operate on whatever grid is in front

### File Tools

- **Hex Editor** — streamed hex viewer/editor with diff-mask caching
- **Disassembler** — native-code disassembly with symbol resolution
- **Decompiler (.NET)** — ILSpy-style decompiler (CSharpDecompiler), tree of types/members with C# / IL / Metadata output modes
- **Diff Files** — side-by-side hex diff viewer
- **Delete on Reboot** — schedule PendingFileRename deletions
- **Patch DLL (Reflective Loader)** — add a reflective loader stub to an existing DLL

### Utilities

- **Reverse API Hash** — lookup for obfuscated API hashes
- **Object Namespace Browser** — walk the NT Object Manager tree
- **RPC Endpoint Mapper Viewer** — enumerate RPC endpoints
- **Port Scanner** — TCP scan with results grid
- **Directory Buster (Wordlist)** — HTTP path enumeration
- **Full Packet Capture (pktmon)** — ring-buffered live capture via pktmon

### Bulk & Reports

- **Batch Malware Scan** — run the scanner across a folder of files
- **HTML Report from JSON Files** — render saved scan results as HTML

### System-Wide Views

- **Loaded Drivers** — kernel driver inventory
- **Autoruns** — persistence locations across registry / startup folders
- **DLL Hijack Scanner** — search-path hijack candidates
- **Browser Hijack Scanner** — audits shortcuts, policies, profile JSON, hosts, proxy/DNS, autoruns, AppInit/IFEO, root CAs, scheduled tasks, URL/file handlers, native messaging hosts, Chromium `master_preferences`, External Extensions, Firefox autoconfig/policies, IE Zone Map, bookmarks, PWAs, search engines. Right-click a finding → **Fix selected item…** for an in-app delete (registry value/key, file, scheduled task, certificate) with a confirmation prompt.
- **ETW Provider Explorer** — browse ETW providers, keywords, and live events
- **Task Scheduler (in app)** — in-app task viewer and manipulation

### ProcAnalyzer (settings menu)

- **Reload YARA Rules**, **Debug .yar Loading** — manage the rule set used by the malware scanner
- **Clear Symbols Cache** — flush the local symbol store
- **Open Settings File** — open the user settings JSON
- **Restore Includes…** — restore bundled include/header assets
- **Patch PHNT Headers** — on-demand PHNT header patching
- **Save Log to File…** — persist the running log
- **Log Heap Breakdown** — dumps managed heap usage per registered heavy form (DecompilerForm, DisassemblerForm, ETW/Pktmon/Msg/Api capture forms, DisplayForm, scanners, HexEditor/HexDiff, DeltaTracker, etc.)
- **Restart (Admin)** — relaunch elevated
- **About**

### Per-process context menu (right-click a process row)

Built in `ProcMenuBuilder.vb`. Items dispatch against the selected PID.

- **Process** — Suspend / Resume / Terminate / Set Priority (Idle · Below Normal · Normal · Above Normal · High · Realtime) / Set I/O Priority (Very Low · Low · Normal · High) / Set Processor Affinity…
- **State** — Token Info · Windows · Environment Block · Named Pipes (system) · Job / Container / PPL · Process Mitigations · Managed Runtime (.NET) · Heap Blocks
- **Runtime Internals** — PEB LDR Walk (vs. Toolhelp) · Vectored Exception Handlers · SEH Function Tables · Syscalls (SSN Table) · RPC Runtime (rpcrt4 walker)
- **Modules & Memory** — File Properties · Open in Hex Editor · Open in Disassembler · Open in .NET Decompiler · Dump Process (MiniDump)
- **Threat Scans** — Scan for Hooks (IAT / Inline) · AMSI / ETW-TI Patch Scan · Anti-Debug Technique Scan · Suspicious Executable Memory · Module Integrity Check · Scan For Malware Indicators · Verify Signature (Authenticode)
- **Capture & Trace** — Debug Strings (OutputDebugString) · Console Buffer Capture · Delta Tracker (handles/threads/modules) · Live Network Trace (ETW) · Live API Tracer · Message Queue Capture (WH_CALLWNDPROC / GETMESSAGE) · Attach Debugger
- **Inject** — Inject DLL · Inject DLL (Manual Map) · Inject DLL (Reflective) · Inject DLL (APC) · Inject DLL (SetWindowsHookEx) · Inject EXE (Spawn via target) · Inject EXE (Parent spoof) · Inject EXE (Thread hijack) · Inject Shellcode · Process Hollowing · Build Call Snippet

## Intended use

For defensive security, incident triage, software reverse engineering, and authorized testing on systems you own or have explicit permission to analyze. The injection, hooking, and process-manipulation primitives exist because real-world malware analysis needs them — don't point them at anything you aren't authorized to touch.
