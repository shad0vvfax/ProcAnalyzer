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

### Per-view (DisplayForm) context menus

Each data grid in `DisplayForm` builds its own right-click menu in `DgvContextMenu_Opening`, keyed to what the view is showing. Items that only work against an on-disk file are hidden or disabled for manual-mapped / dynamic rows.

- **Module row** — View Exported Functions · Open in Hex Editor · Show Hashes (MD5 / SHA1 / SHA256 / ssdeep) · Disassemble .text Section · Eject DLL
  - *On-Disk Analysis* submenu (disabled for manual-mapped modules): File Properties… · View PE Info · View Strings · View Entropy / Sections Chart · View File Access Info · Show TLS Callbacks · Diff Live vs On-Disk · Scan For Malware Indicators · Resolve API Hash Against This Module… · View .NET Metadata (if CLR) · Decompile (.NET) · View Code-Signing Chain · Extract Resources · Extract Overlay
- **Function row** — Resolve Params (PDB/phnt/SDK) · Resolve All Params · Reverse Params (Best Effort) · Reverse Params (Manual Mapped) for MM modules · Disassemble Function · Build Call Snippet
- **PE Info** — View Strings · View Entropy / Sections Chart · View File Access Info · Extract Resources · Extract Overlay · Disassemble .text Section · Open In Hex Editor · Scan For Malware Indicators · Diff Against Microsoft Symbol Server · View Code-Signing Chain · Open a PE File…
- **Handle row** — Decode Access Flags · Open In Explorer / View PE Info (file handles only) · Duplicate Handle (source keeps handle) · Duplicate Handle With Custom Access… · Steal Handle (close in source) · Show Handle Graph (all processes referencing this object) · Close Handle
- **Memory Region row** — Highlight Anomalous RX Regions · Open Region In Hex Editor · Dump Region To File · Scan Region For Pattern… · Scan All Executable Regions For Shellcode Prologues · Disassemble Region (EXECUTE regions) · Change Protection → NOACCESS / READONLY / READWRITE / EXECUTE / EXECUTE_READ / EXECUTE_READWRITE
- **Heap row** — Open Block In Hex Editor · Show Heap Summary
- **Thread row** — View Registers · Resolve Start Address · Show Wait Chain · Show SEH Chain · Dump Stack (Unwind) · Show TLS Slot Values · Set Priority (Idle · Lowest · Below Normal · Normal · Above Normal · Highest · Time Critical) · Set Affinity… · Set Description… · Suspend / Resume / Terminate Thread
- **Network row** — Copy Remote IP · Block With Windows Firewall · Whois Lookup · Fetch TLS Certificate Chain · Reverse DNS Lookup · Lookup ISP / Location (ip-api.com) · Trace Route (tracert) · Block Local Port (firewall) · Unblock Local Port · Close Connection
- **System Named Pipes row** — View Pipe Security (DACL) · Peek Pipe Contents (512 B / 4 KB / 32 KB preview) · Open Owner Process Handles · Highlight Suspicious Pipes · toggle Show Only Pipes Owned By PID ↔ Show All Pipes
- **Windows row** — Hide / Show Window · Bring To Front · Toggle Topmost · Set Opacity… · Rename Window Title… · Send WM_CLOSE · Screenshot Window · Enumerate Child Controls · Decode Style Flags
- **Hook Scan row** — Disassemble at VA
- **VEH row** — Disassemble at Decoded Handler · Open Region In Hex Editor
- **SEH Function Table row** — Disassemble at MinAddress · Disassemble at Callback (RF_CALLBACK only) · Open Region In Hex Editor · toggle Show/Hide CoreCLR JIT Stubs · toggle Show/Hide CoreCLR JIT Code Heaps
- **Module Integrity row** — View PE Info · Show Tampered Bytes (TAMPERED rows only)
- **Authenticode row** — Check Revocation (Online)
- **Environment Block row** — Copy All to Clipboard
- **Token row** — Enable Privilege / Disable Privilege (per-row, state-aware) · Show Linked Token · Impersonate & Spawn Child…
- **Managed Runtime (.NET) row** — Dump Metadata Blob to File… / View Metadata Blob in Hex Editor (dynamic assemblies with a readable blob) · Decompile (.NET) / View .NET Metadata / Disassemble .text Section (PE-backed assemblies) · List Types in Module · GC Heap Instances of This Module's Types · CLR Heap Summary (process-wide) · Enumerate Pinned Objects (process-wide) · Managed Call Stacks (all threads)

## Intended use

For defensive security, incident triage, software reverse engineering, and authorized testing on systems you own or have explicit permission to analyze. The injection, hooking, and process-manipulation primitives exist because real-world malware analysis needs them — don't point them at anything you aren't authorized to touch.

[![Donate via PayPal](https://shields.io)](https://paypal.me/shad0vvfax)
