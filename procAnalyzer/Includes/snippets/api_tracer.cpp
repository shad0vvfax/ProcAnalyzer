// api_tracer.cpp — live per-process API call tracer for ProcAnalyzer.
//
// Compiles through the existing snippet pipeline (CompileAndRun.CompileSnippet).
// Unlike a normal snippet it exports MORE than just Run(): Install, Uninstall,
// and Run (the latter is a no-op stub required so the pipeline can locate
// something named "Run" during smoke testing).  ApiTracer.vb drives Install /
// Uninstall directly via CallRemoteFunctionMultiArg, bypassing
// RunCompiledSnippet's automatic eject-after-run so the DLL stays resident
// while hooks are active.
//
// Hooking method — two flavours:
//
//   1. IAT patching for the kernel32/advapi32 preset APIs.  For every loaded
//      module in the target process we walk the Import Directory and swap
//      any matching import slot with a pointer to our hook stub.  Reversal
//      is a straight write-back.  Misses APIs resolved via GetProcAddress
//      at runtime (which is why GetProcAddress itself is on the hook list).
//
//   2. Inline patching for the NTDLL syscall stubs (Nt* APIs at the bottom
//      of the preset list).  IAT hooking is useless for ntdll — almost no
//      module imports it directly; kernel32 calls into it through internal
//      pointers.  See Includes\snippets\inline_hook.h for the mechanism.
//      Only works on the standard x64 syscall-stub prologue; refuses to
//      hook anything else, so a Windows update that changes the layout
//      turns into a clean "prologue mismatch" log line rather than a crash.
//
// Preset list (matches g_hooks[] below AND the ApiTraceForm checklist):
//   IAT hooks
//     0  kernel32.dll   CreateFileW
//     1  kernel32.dll   WriteFile
//     2  kernel32.dll   ReadFile
//     3  kernel32.dll   VirtualAllocEx
//     4  kernel32.dll   LoadLibraryW
//     5  advapi32.dll   RegOpenKeyExW
//     6  kernel32.dll   CreateProcessW
//     7  kernel32.dll   GetProcAddress
//     8  kernel32.dll   WriteProcessMemory
//     9  kernel32.dll   VirtualProtectEx
//    10  advapi32.dll   RegSetValueExW
//   Inline hooks (ntdll)
//    11  ntdll.dll      NtCreateFile
//    12  ntdll.dll      NtReadFile
//    13  ntdll.dll      NtWriteFile
//    14  ntdll.dll      NtFsControlFile
//    15  ntdll.dll      NtOpenKey
//    16  ntdll.dll      NtOpenKeyEx
//    17  ntdll.dll      NtCreateKey
//    18  ntdll.dll      NtQueryValueKey
//    19  ntdll.dll      NtSetValueKey
//    20  ntdll.dll      NtEnumerateKey
//    21  ntdll.dll      NtEnumerateValueKey
//    22  ntdll.dll      NtDeleteKey
//    23  ntdll.dll      NtDeleteValueKey
//    24  ntdll.dll      NtQueryKey
//    25  ntdll.dll      NtClose               (handle lifecycle — CloseHandle
//                                              and RegCloseKey both funnel
//                                              here, so one hook evicts from
//                                              the host's handle→name map)
//
// x64 only.  Re-entrancy is guarded by a TLS depth counter — when a hook
// stub calls anything that ends up hitting one of our own hooks (kernel32
// helpers ultimately calling Nt*), the nested call skips logging and
// tail-calls the real function.  Prevents infinite recursion, at the price
// of missing legitimately nested calls originating from user code inside a
// callback triggered by a hooked function.

// Deliberately NOT including SnippetContract.h — this tracer doesn't use its
// syscall helpers, and its unguarded __readgsqword declaration clashes with
// winnt.h's own extern-"C" declaration when compiled as C++ (LNK2732).
// SNIPPET_EXPORT is defined here directly instead.
#include <windows.h>
#include <psapi.h>
#include <intrin.h>       // _ReturnAddress with correct extern "C" linkage
#include <stdint.h>
#include <strsafe.h>      // StringCbPrintfW — length-checked replacement for wsprintfW

#include "inline_hook.h"

#ifdef __cplusplus
  #define SNIPPET_EXPORT extern "C" __declspec(dllexport)
#else
  #define SNIPPET_EXPORT __declspec(dllexport)
#endif

#define API_TRACER_MAX_EVENTS   4096
#define API_TRACER_NUM_APIS     26
#define API_TRACER_STR_CHARS    128       // max wchars we snapshot per event
#define API_TRACER_BYTES_CAP    128       // max bytes we snapshot per event

// API index constants — kept as an enum here (vs a #define chain) so the
// hook stubs can refer to them by name.  Must stay in lock-step with
// ApiTracer.vb's ApiId enum and the g_hooks[] initializer below.
enum {
    API_CreateFileW        = 0,
    API_WriteFile          = 1,
    API_ReadFile           = 2,
    API_VirtualAllocEx     = 3,
    API_LoadLibraryW       = 4,
    API_RegOpenKeyExW      = 5,
    API_CreateProcessW     = 6,
    API_GetProcAddress     = 7,
    API_WriteProcessMemory = 8,
    API_VirtualProtectEx   = 9,
    API_RegSetValueExW     = 10,
    API_NtCreateFile       = 11,
    API_NtReadFile         = 12,
    API_NtWriteFile        = 13,
    API_NtFsControlFile    = 14,
    API_NtOpenKey          = 15,
    API_NtOpenKeyEx        = 16,
    API_NtCreateKey        = 17,
    API_NtQueryValueKey    = 18,
    API_NtSetValueKey      = 19,
    API_NtEnumerateKey     = 20,
    API_NtEnumerateValueKey= 21,
    API_NtDeleteKey        = 22,
    API_NtDeleteValueKey   = 23,
    API_NtQueryKey         = 24,
    API_NtClose            = 25
};

#pragma pack(push, 8)
typedef struct {
    uint64_t timestamp;                     // GetSystemTimeAsFileTime
    uint32_t tid;
    uint32_t api_id;
    uint64_t args[4];                       // first 4 args by calling convention (RCX, RDX, R8, R9)
                                            // — but Nt* hooks REPACK this to hold the four
                                            //   most-useful args regardless of position:
                                            //   NtCreateFile        : {FileHandle*, DesiredAccess, ObjectAttrs*, CreateDisp}
                                            //   NtReadFile          : {FileHandle,  Buffer,        Length,       ByteOffset*}
                                            //   NtWriteFile         : {FileHandle,  Buffer,        Length,       ByteOffset*}
                                            //   NtFsControlFile     : {FileHandle,  FsCtlCode,     InBuffer,     InBufLen}
                                            //   NtOpenKey           : {KeyHandle*,  DesiredAccess, ObjectAttrs*, 0}
                                            //   NtOpenKeyEx         : {KeyHandle*,  DesiredAccess, ObjectAttrs*, OpenOptions}
                                            //   NtCreateKey         : {KeyHandle*,  DesiredAccess, ObjectAttrs*, CreateOptions}
                                            //   NtQueryValueKey     : {KeyHandle,   ValueName*,    InfoClass,    Length}
                                            //   NtSetValueKey       : {KeyHandle,   ValueName*,    Type,         DataSize}
                                            //   NtEnumerateKey      : {KeyHandle,   Index,         InfoClass,    Length}
                                            //   NtEnumerateValueKey : {KeyHandle,   Index,         InfoClass,    Length}
                                            //   NtDeleteKey         : {KeyHandle,   0,             0,            0}
                                            //   NtDeleteValueKey    : {KeyHandle,   ValueName*,    0,            0}
                                            //   NtQueryKey          : {KeyHandle,   InfoClass,     KeyInfo*,     Length}
                                            //   NtClose             : {Handle,      0,             0,            0}
    uint64_t retaddr;                       // caller RIP
    uint32_t str_len;                       // captured wchar count (0 = no string / capture failed)
    uint32_t reserved;                      // padding, keeps str_arg 8-byte aligned
    wchar_t  str_arg[API_TRACER_STR_CHARS]; // inline snapshot of the string arg — copied
                                            // AT HOOK ENTRY so the caller's buffer can't
                                            // race with our reader on stack/heap reuse
    uint32_t bytes_len;                     // captured byte count (0 = no buffer / not applicable)
    uint32_t reserved2;                     // padding, keeps bytes_arg 8-byte aligned
    uint8_t  bytes_arg[API_TRACER_BYTES_CAP]; // inline snapshot of a data buffer (pipe payload,
                                            // ioctl input, etc.) — same race-free rationale
                                            // as str_arg
    uint64_t ret_value;                     // return value of the API — captured post-call.
                                            // For open/create APIs (CreateFileW, NtOpenKey,
                                            // NtCreateFile, RegOpenKeyExW, …) this holds the
                                            // resolved handle (extracted from PHANDLE for the
                                            // Nt* flavours). The host uses this to build a
                                            // handle→path map so subsequent Read/Write/Query
                                            // events on the same handle can display "0xBD8
                                            // [upx.exe]" instead of just "0xBD8". 0 or
                                            // INVALID_HANDLE_VALUE means the call failed.
    uint32_t bytes2_len;                    // secondary payload count (0 = unused)
    uint32_t reserved3;                     // padding, keeps bytes2_arg 8-byte aligned
    uint8_t  bytes2_arg[API_TRACER_BYTES_CAP]; // second payload slot — currently used by
                                            // NtFsControlFile to snapshot OutputBuffer alongside
                                            // InputBuffer (previously we could only capture one).
} TraceEvent;                               // 456 + 8+4+4+128 = 600 bytes
                                            // MUST match ApiTracer.EventSize in the VB side.

typedef struct {
    volatile uint64_t writer_index;   // total events ever written
    volatile uint64_t reader_index;   // consumer's read watermark (informational)
    uint64_t          buffer_size;    // == API_TRACER_MAX_EVENTS
    uint64_t          dropped;        // events overwritten before the reader saw them
    TraceEvent        events[API_TRACER_MAX_EVENTS];
} TraceRing;
#pragma pack(pop)

// ── Minimal NT type declarations ────────────────────────────────────────────
// Not #including winternl.h / ntifs.h — self-contained is easier to reason
// about, and the surface we need is small.
typedef LONG NTSTATUS;
#define STATUS_SUCCESS   ((NTSTATUS)0x00000000L)
#define STATUS_PENDING   ((NTSTATUS)0x00000103L)

typedef struct _API_TRACER_IO_STATUS_BLOCK {
    union { NTSTATUS Status; PVOID Pointer; } DUMMYUNIONNAME;
    ULONG_PTR Information;
} API_TRACER_IO_STATUS_BLOCK, *PAPI_TRACER_IO_STATUS_BLOCK;

typedef struct _API_TRACER_UNICODE_STRING {
    USHORT Length;         // in bytes, not characters
    USHORT MaximumLength;  // in bytes
    PWSTR  Buffer;
} API_TRACER_UNICODE_STRING, *PAPI_TRACER_UNICODE_STRING;

typedef struct _API_TRACER_OBJECT_ATTRIBUTES {
    ULONG                       Length;
    HANDLE                      RootDirectory;
    PAPI_TRACER_UNICODE_STRING  ObjectName;
    ULONG                       Attributes;
    PVOID                       SecurityDescriptor;
    PVOID                       SecurityQualityOfService;
} API_TRACER_OBJECT_ATTRIBUTES, *PAPI_TRACER_OBJECT_ATTRIBUTES;

typedef VOID (NTAPI *PIO_APC_ROUTINE)(PVOID, PAPI_TRACER_IO_STATUS_BLOCK, ULONG);

typedef NTSTATUS (NTAPI *pfn_NtCreateFile)(
    PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes,
    PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
    ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions,
    PVOID EaBuffer, ULONG EaLength);

typedef NTSTATUS (NTAPI *pfn_NtReadFile)(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key);

typedef NTSTATUS (NTAPI *pfn_NtWriteFile)(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key);

typedef NTSTATUS (NTAPI *pfn_NtFsControlFile)(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock, ULONG FsControlCode,
    PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength);

// Nt* registry APIs — the choke point regedit and every other consumer of the
// Reg* family ultimately funnels through. KEY_VALUE_INFORMATION_CLASS and
// KEY_INFORMATION_CLASS are enums; typed as ULONG here since we only pass
// through, never inspect.
typedef NTSTATUS (NTAPI *pfn_NtOpenKey)(
    PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
    PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes);

typedef NTSTATUS (NTAPI *pfn_NtOpenKeyEx)(
    PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
    PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes, ULONG OpenOptions);

typedef NTSTATUS (NTAPI *pfn_NtCreateKey)(
    PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
    PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex,
    PAPI_TRACER_UNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition);

typedef NTSTATUS (NTAPI *pfn_NtQueryValueKey)(
    HANDLE KeyHandle, PAPI_TRACER_UNICODE_STRING ValueName,
    ULONG KeyValueInformationClass, PVOID KeyValueInformation,
    ULONG Length, PULONG ResultLength);

typedef NTSTATUS (NTAPI *pfn_NtSetValueKey)(
    HANDLE KeyHandle, PAPI_TRACER_UNICODE_STRING ValueName,
    ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize);

typedef NTSTATUS (NTAPI *pfn_NtEnumerateKey)(
    HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass,
    PVOID KeyInformation, ULONG Length, PULONG ResultLength);

typedef NTSTATUS (NTAPI *pfn_NtEnumerateValueKey)(
    HANDLE KeyHandle, ULONG Index, ULONG KeyValueInformationClass,
    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);

typedef NTSTATUS (NTAPI *pfn_NtDeleteKey)(HANDLE KeyHandle);

typedef NTSTATUS (NTAPI *pfn_NtDeleteValueKey)(
    HANDLE KeyHandle, PAPI_TRACER_UNICODE_STRING ValueName);

typedef NTSTATUS (NTAPI *pfn_NtQueryKey)(
    HANDLE KeyHandle, ULONG KeyInformationClass, PVOID KeyInformation,
    ULONG Length, PULONG ResultLength);

typedef NTSTATUS (NTAPI *pfn_NtClose)(HANDLE Handle);

// ── Global state (per DLL instance = per target process) ────────────────────
typedef struct {
    LPCSTR module_name;      // "kernel32.dll" / "ntdll.dll"
    LPCSTR func_name;        // "CreateFileW"
    void*  hook_fn;          // our replacement
    void*  original;         // resolved by us via GetProcAddress; for IAT hooks
                             // this is the real target; for inline hooks this
                             // is a pointer to the trampoline (equivalent for
                             // caller purposes — both are "call to invoke the
                             // original API")
    int    is_inline;        // 0 = IAT-patched, 1 = inline-patched
    inline_hook_t ih;        // only used when is_inline == 1
} HookEntry;

// Forward declarations of the hook stubs — defined below.
static HANDLE WINAPI Hook_CreateFileW(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static BOOL   WINAPI Hook_WriteFile(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
static BOOL   WINAPI Hook_ReadFile(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static LPVOID WINAPI Hook_VirtualAllocEx(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
static HMODULE WINAPI Hook_LoadLibraryW(LPCWSTR);
static LONG   WINAPI Hook_RegOpenKeyExW(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
static BOOL   WINAPI Hook_CreateProcessW(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                         BOOL, DWORD, LPVOID, LPCWSTR,
                                         LPSTARTUPINFOW, LPPROCESS_INFORMATION);
static FARPROC WINAPI Hook_GetProcAddress(HMODULE, LPCSTR);
static BOOL   WINAPI Hook_WriteProcessMemory(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
static BOOL   WINAPI Hook_VirtualProtectEx(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
static LONG   APIENTRY Hook_RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE*, DWORD);
static NTSTATUS NTAPI Hook_NtCreateFile(PHANDLE, ACCESS_MASK, PAPI_TRACER_OBJECT_ATTRIBUTES,
                                        PAPI_TRACER_IO_STATUS_BLOCK, PLARGE_INTEGER,
                                        ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
static NTSTATUS NTAPI Hook_NtReadFile(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                      PAPI_TRACER_IO_STATUS_BLOCK, PVOID, ULONG,
                                      PLARGE_INTEGER, PULONG);
static NTSTATUS NTAPI Hook_NtWriteFile(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                       PAPI_TRACER_IO_STATUS_BLOCK, PVOID, ULONG,
                                       PLARGE_INTEGER, PULONG);
static NTSTATUS NTAPI Hook_NtFsControlFile(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                           PAPI_TRACER_IO_STATUS_BLOCK, ULONG,
                                           PVOID, ULONG, PVOID, ULONG);
static NTSTATUS NTAPI Hook_NtOpenKey(PHANDLE, ACCESS_MASK, PAPI_TRACER_OBJECT_ATTRIBUTES);
static NTSTATUS NTAPI Hook_NtOpenKeyEx(PHANDLE, ACCESS_MASK, PAPI_TRACER_OBJECT_ATTRIBUTES, ULONG);
static NTSTATUS NTAPI Hook_NtCreateKey(PHANDLE, ACCESS_MASK, PAPI_TRACER_OBJECT_ATTRIBUTES,
                                       ULONG, PAPI_TRACER_UNICODE_STRING, ULONG, PULONG);
static NTSTATUS NTAPI Hook_NtQueryValueKey(HANDLE, PAPI_TRACER_UNICODE_STRING,
                                           ULONG, PVOID, ULONG, PULONG);
static NTSTATUS NTAPI Hook_NtSetValueKey(HANDLE, PAPI_TRACER_UNICODE_STRING,
                                         ULONG, ULONG, PVOID, ULONG);
static NTSTATUS NTAPI Hook_NtEnumerateKey(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
static NTSTATUS NTAPI Hook_NtEnumerateValueKey(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
static NTSTATUS NTAPI Hook_NtDeleteKey(HANDLE);
static NTSTATUS NTAPI Hook_NtDeleteValueKey(HANDLE, PAPI_TRACER_UNICODE_STRING);
static NTSTATUS NTAPI Hook_NtQueryKey(HANDLE, ULONG, PVOID, ULONG, PULONG);
static NTSTATUS NTAPI Hook_NtClose(HANDLE);

static HookEntry g_hooks[API_TRACER_NUM_APIS] = {
    { "kernel32.dll", "CreateFileW",         (void*)Hook_CreateFileW,         0, 0, {0} },
    { "kernel32.dll", "WriteFile",           (void*)Hook_WriteFile,           0, 0, {0} },
    { "kernel32.dll", "ReadFile",            (void*)Hook_ReadFile,            0, 0, {0} },
    { "kernel32.dll", "VirtualAllocEx",      (void*)Hook_VirtualAllocEx,      0, 0, {0} },
    { "kernel32.dll", "LoadLibraryW",        (void*)Hook_LoadLibraryW,        0, 0, {0} },
    { "advapi32.dll", "RegOpenKeyExW",       (void*)Hook_RegOpenKeyExW,       0, 0, {0} },
    { "kernel32.dll", "CreateProcessW",      (void*)Hook_CreateProcessW,      0, 0, {0} },
    { "kernel32.dll", "GetProcAddress",      (void*)Hook_GetProcAddress,      0, 0, {0} },
    { "kernel32.dll", "WriteProcessMemory",  (void*)Hook_WriteProcessMemory,  0, 0, {0} },
    { "kernel32.dll", "VirtualProtectEx",    (void*)Hook_VirtualProtectEx,    0, 0, {0} },
    { "advapi32.dll", "RegSetValueExW",      (void*)Hook_RegSetValueExW,      0, 0, {0} },
    { "ntdll.dll",    "NtCreateFile",        (void*)Hook_NtCreateFile,        0, 1, {0} },
    { "ntdll.dll",    "NtReadFile",          (void*)Hook_NtReadFile,          0, 1, {0} },
    { "ntdll.dll",    "NtWriteFile",         (void*)Hook_NtWriteFile,         0, 1, {0} },
    { "ntdll.dll",    "NtFsControlFile",     (void*)Hook_NtFsControlFile,     0, 1, {0} },
    { "ntdll.dll",    "NtOpenKey",           (void*)Hook_NtOpenKey,           0, 1, {0} },
    { "ntdll.dll",    "NtOpenKeyEx",         (void*)Hook_NtOpenKeyEx,         0, 1, {0} },
    { "ntdll.dll",    "NtCreateKey",         (void*)Hook_NtCreateKey,         0, 1, {0} },
    { "ntdll.dll",    "NtQueryValueKey",     (void*)Hook_NtQueryValueKey,     0, 1, {0} },
    { "ntdll.dll",    "NtSetValueKey",       (void*)Hook_NtSetValueKey,       0, 1, {0} },
    { "ntdll.dll",    "NtEnumerateKey",      (void*)Hook_NtEnumerateKey,      0, 1, {0} },
    { "ntdll.dll",    "NtEnumerateValueKey", (void*)Hook_NtEnumerateValueKey, 0, 1, {0} },
    { "ntdll.dll",    "NtDeleteKey",         (void*)Hook_NtDeleteKey,         0, 1, {0} },
    { "ntdll.dll",    "NtDeleteValueKey",    (void*)Hook_NtDeleteValueKey,    0, 1, {0} },
    { "ntdll.dll",    "NtQueryKey",          (void*)Hook_NtQueryKey,          0, 1, {0} },
    { "ntdll.dll",    "NtClose",             (void*)Hook_NtClose,             0, 1, {0} }
};

// Record of every IAT slot we patched, so Uninstall can restore each in place
// even though multiple modules may import the same API.  Sized for a typical
// Windows process (a few hundred modules * a few imports per module).
#define API_TRACER_MAX_PATCHES 8192
typedef struct { void** iat_slot; void* original_value; } PatchRecord;
static PatchRecord g_patches[API_TRACER_MAX_PATCHES];
static uint32_t    g_patch_count = 0;

static HANDLE      g_map = NULL;
static TraceRing*  g_ring = NULL;
static uint32_t    g_enabled_bitmap = 0;
static CRITICAL_SECTION g_patch_lock;
static BOOL        g_lock_inited = FALSE;

// TLS-based re-entrancy guard.  Set at Install, released at Uninstall.
// Value is a depth counter (as (LPVOID)(uintptr_t)n) so the same slot can
// distinguish "not inside a hook" from "already inside".
static DWORD g_tls_guard_idx = TLS_OUT_OF_INDEXES;

static __forceinline int hook_enter(void) {
    if (g_tls_guard_idx == TLS_OUT_OF_INDEXES) return 1;   // pre-Install: don't gate
    uintptr_t d = (uintptr_t)TlsGetValue(g_tls_guard_idx);
    if (d > 0) return 0;                                    // re-entrant
    TlsSetValue(g_tls_guard_idx, (LPVOID)(d + 1));
    return 1;
}
static __forceinline void hook_leave(void) {
    if (g_tls_guard_idx == TLS_OUT_OF_INDEXES) return;
    uintptr_t d = (uintptr_t)TlsGetValue(g_tls_guard_idx);
    if (d > 0) TlsSetValue(g_tls_guard_idx, (LPVOID)(d - 1));
}

// ── Ring buffer write ──────────────────────────────────────────────────────
// strW / strA / bytes+bytes_len, if non-NULL/non-zero, are snapshot into the
// event AT HOOK CALL SITE (either entry or completion, depending on the
// specific hook) so the reader can display them later without racing the
// caller's stack/heap reuse.  All snapshots are wrapped in __try/__except
// so a bad pointer only zeros the length field instead of crashing the
// target process.
//
// Pass strW for LPCWSTR args (CreateFileW, LoadLibraryW, RegOpenKeyExW,
// RegSetValueExW, CreateProcessW's cmdline, NtCreateFile's OBJECT_ATTRIBUTES
// name).  Pass strA for LPCSTR args (GetProcAddress's lpProcName is the
// canonical case — malware routinely resolves APIs via
// GetProcAddress(k32, "VirtualAlloc") to defeat IAT-hook detection, so
// capturing the ANSI name is high value).  ANSI bytes are widened one-for-
// one into the UTF-16 str_arg slot — same reader path.
// Pass NULL for both if the API has no string arg worth capturing.
//
// Pass bytes+bytes_len for payload buffers (pipe writes, ioctl inputs,
// completed pipe reads).  Length is capped at API_TRACER_BYTES_CAP.
static void write_event(uint32_t api_id,
                        uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                        void* retaddr,
                        const wchar_t* strW,
                        const char* strA,
                        const void* bytes,
                        uint32_t bytes_len,
                        uint64_t ret_value,
                        const void* bytes2,
                        uint32_t bytes2_len) {
    if (!g_ring) return;
    uint64_t idx = InterlockedIncrement64((LONG64*)&g_ring->writer_index) - 1;
    TraceEvent* ev = &g_ring->events[idx % API_TRACER_MAX_EVENTS];

    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ev->timestamp = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    ev->tid       = GetCurrentThreadId();
    ev->api_id    = api_id;
    ev->args[0]   = a0;
    ev->args[1]   = a1;
    ev->args[2]   = a2;
    ev->args[3]   = a3;
    ev->retaddr   = (uint64_t)retaddr;
    ev->str_len   = 0;
    ev->str_arg[0] = 0;
    ev->bytes_len = 0;
    ev->ret_value = ret_value;
    ev->bytes2_len = 0;

    if (strW) {
        __try {
            uint32_t n = 0;
            while (n < API_TRACER_STR_CHARS - 1 && strW[n] != 0) {
                ev->str_arg[n] = strW[n];
                n++;
            }
            ev->str_arg[n] = 0;
            ev->str_len    = n;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ev->str_len    = 0;
            ev->str_arg[0] = 0;
        }
    } else if (strA) {
        __try {
            uint32_t n = 0;
            while (n < API_TRACER_STR_CHARS - 1 && strA[n] != 0) {
                // Zero-extend each byte into a wchar_t.  Fine for ASCII;
                // Windows codepage-specific bytes above 0x7F will render
                // as their raw code point rather than the codepage glyph —
                // acceptable for tracer-log purposes.
                ev->str_arg[n] = (wchar_t)(unsigned char)strA[n];
                n++;
            }
            ev->str_arg[n] = 0;
            ev->str_len    = n;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ev->str_len    = 0;
            ev->str_arg[0] = 0;
        }
    }

    if (bytes && bytes_len) {
        __try {
            uint32_t n = (bytes_len > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : bytes_len;
            for (uint32_t i = 0; i < n; i++) ev->bytes_arg[i] = ((const uint8_t*)bytes)[i];
            ev->bytes_len = n;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ev->bytes_len = 0;
        }
    }

    if (bytes2 && bytes2_len) {
        __try {
            uint32_t n = (bytes2_len > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : bytes2_len;
            for (uint32_t i = 0; i < n; i++) ev->bytes2_arg[i] = ((const uint8_t*)bytes2)[i];
            ev->bytes2_len = n;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ev->bytes2_len = 0;
        }
    }
}

// _ReturnAddress is declared with C linkage by <intrin.h> (included above),
// so this compilation unit needs neither a local prototype nor #pragma
// intrinsic — both were causing warning C4162 / LNK2019 in C++ mode.

// ── Hook implementations (kernel32/advapi32 — IAT-hooked) ──────────────────
// Each hook logs the call then tail-calls the original.  Signatures match the
// real API exactly so calling conventions and stack alignment are correct.
// hook_enter/hook_leave gate the log path: nested calls (either recursive
// through our own helpers or triggered by other hooks) skip logging and
// tail-call the trampoline directly.
// Fires AFTER the call so we can log the returned handle in ret_value —
// the host maps handle → filename so subsequent ReadFile rows on the same
// handle can display "0xBD8 [foo.exe]" instead of a bare number.
// INVALID_HANDLE_VALUE (0xFFFFFFFFFFFFFFFF) on failure — host filters
// those out of the handle map.
static HANDLE WINAPI Hook_CreateFileW(LPCWSTR name, DWORD acc, DWORD sh, LPSECURITY_ATTRIBUTES sa,
                                     DWORD disp, DWORD flags, HANDLE tmpl) {
    typedef HANDLE (WINAPI *fn_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    fn_t orig = (fn_t)g_hooks[API_CreateFileW].original;
    if (hook_enter()) {
        void* ra = _ReturnAddress();
        HANDLE r = orig(name, acc, sh, sa, disp, flags, tmpl);
        write_event(API_CreateFileW, (uint64_t)name, acc, sh, disp,
                    ra, name, NULL, NULL, 0, (uint64_t)r, NULL, 0);
        hook_leave();
        return r;
    }
    return orig(name, acc, sh, sa, disp, flags, tmpl);
}

// Kernel32 WriteFile — pre-call payload snapshot. The Nt-layer WriteFile
// hook only fires when the caller went through kernelbase->ntdll AND our
// re-entrancy guard let the nested call through; with the guard active
// (default), Nt-layer capture is suppressed for kernel32 origins, so we
// capture at this layer too. Small dup risk when both layers fire, worth
// it for the visibility.
static BOOL WINAPI Hook_WriteFile(HANDLE h, LPCVOID buf, DWORD n, LPDWORD written, LPOVERLAPPED ov) {
    typedef BOOL (WINAPI *fn_t)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
    fn_t orig = (fn_t)g_hooks[API_WriteFile].original;
    if (hook_enter()) {
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        if (buf && n) {
            sample_len = (n > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : n;
            sample_ptr = buf;
        }
        write_event(API_WriteFile, (uint64_t)h, (uint64_t)buf, n, (uint64_t)ov,
                    _ReturnAddress(), NULL, NULL, sample_ptr, sample_len, 0, NULL, 0);
        BOOL r = orig(h, buf, n, written, ov);
        hook_leave();
        return r;
    }
    return orig(h, buf, n, written, ov);
}

// Kernel32 ReadFile — post-call payload snapshot on synchronous success.
// Buffer is populated by the callee, so snapshot after orig() returns.
// Skip on async (r == FALSE with GLE == ERROR_IO_PENDING) — buffer may
// still be filling on another thread. Use readN (bytes-actually-read) as
// the copy length; fall back to requested n if the caller didn't ask.
static BOOL WINAPI Hook_ReadFile(HANDLE h, LPVOID buf, DWORD n, LPDWORD readN, LPOVERLAPPED ov) {
    typedef BOOL (WINAPI *fn_t)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
    fn_t orig = (fn_t)g_hooks[API_ReadFile].original;
    void* ra = _ReturnAddress();
    BOOL r = orig(h, buf, n, readN, ov);
    if (hook_enter()) {
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        __try {
            if (r && buf) {
                DWORD actual = readN ? *readN : n;
                if (actual) {
                    sample_len = (actual > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : actual;
                    sample_ptr = buf;
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { sample_len = 0; sample_ptr = NULL; }
        write_event(API_ReadFile, (uint64_t)h, (uint64_t)buf, n, (uint64_t)ov,
                    ra, NULL, NULL, sample_ptr, sample_len, 0, NULL, 0);
        hook_leave();
    }
    return r;
}

// VirtualAllocEx — repacked args: {hProc, addr, sz, prot}. flAllocationType
// (MEM_COMMIT|MEM_RESERVE) is discarded because flProtect (PAGE_*) is the
// diagnostic signal — PAGE_EXECUTE_READWRITE on a cross-process allocation
// is the shellcode-injection primitive. If we ever need both, use bytes2
// or bump to a 5-arg event.
static LPVOID WINAPI Hook_VirtualAllocEx(HANDLE h, LPVOID addr, SIZE_T sz, DWORD type, DWORD prot) {
    typedef LPVOID (WINAPI *fn_t)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
    fn_t orig = (fn_t)g_hooks[API_VirtualAllocEx].original;
    if (hook_enter()) {
        write_event(API_VirtualAllocEx, (uint64_t)h, (uint64_t)addr, sz, prot,
                    _ReturnAddress(), NULL, NULL, NULL, 0, 0, NULL, 0);
        LPVOID r = orig(h, addr, sz, type, prot);
        hook_leave();
        return r;
    }
    return orig(h, addr, sz, type, prot);
}

static HMODULE WINAPI Hook_LoadLibraryW(LPCWSTR name) {
    typedef HMODULE (WINAPI *fn_t)(LPCWSTR);
    fn_t orig = (fn_t)g_hooks[API_LoadLibraryW].original;
    if (hook_enter()) {
        write_event(API_LoadLibraryW, (uint64_t)name, 0, 0, 0,
                    _ReturnAddress(), name, NULL, NULL, 0, 0, NULL, 0);
        HMODULE r = orig(name);
        hook_leave();
        return r;
    }
    return orig(name);
}

static LONG WINAPI Hook_RegOpenKeyExW(HKEY k, LPCWSTR sub, DWORD opts, REGSAM sam, PHKEY out) {
    typedef LONG (WINAPI *fn_t)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
    fn_t orig = (fn_t)g_hooks[API_RegOpenKeyExW].original;
    if (hook_enter()) {
        void* ra = _ReturnAddress();
        LONG r = orig(k, sub, opts, sam, out);
        uint64_t retHandle = 0;
        if (r == 0 && out) {
            __try { retHandle = (uint64_t)*out; } __except (EXCEPTION_EXECUTE_HANDLER) { retHandle = 0; }
        }
        write_event(API_RegOpenKeyExW, (uint64_t)k, (uint64_t)sub, opts, sam,
                    ra, sub, NULL, NULL, 0, retHandle, NULL, 0);
        hook_leave();
        return r;
    }
    return orig(k, sub, opts, sam, out);
}

// CreateProcessW — capture lpCommandLine (arg1) rather than lpApplicationName
// (arg0) because modern callers overwhelmingly pass NULL for lpApplicationName
// and put the entire command line — path + args — into lpCommandLine.
static BOOL WINAPI Hook_CreateProcessW(LPCWSTR appName, LPWSTR cmdLine,
                                       LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                       BOOL inherit, DWORD flags,
                                       LPVOID env, LPCWSTR curDir,
                                       LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    typedef BOOL (WINAPI *fn_t)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    fn_t orig = (fn_t)g_hooks[API_CreateProcessW].original;
    if (hook_enter()) {
        write_event(API_CreateProcessW, (uint64_t)appName, (uint64_t)cmdLine, flags, (uint64_t)pi,
                    _ReturnAddress(), cmdLine, NULL, NULL, 0, 0, NULL, 0);
        BOOL r = orig(appName, cmdLine, pa, ta, inherit, flags, env, curDir, si, pi);
        hook_leave();
        return r;
    }
    return orig(appName, cmdLine, pa, ta, inherit, flags, env, curDir, si, pi);
}

// GetProcAddress — the single-highest-value hook for defeating IAT-hook
// evasion.  lpProcName is ANSI (LPCSTR).  When the low 16 bits are used as
// an ORDINAL (name < 0x10000), the value is a small integer NOT a pointer;
// skip string capture and leave the caller to interpret the ordinal from
// Arg1's raw value.
static FARPROC WINAPI Hook_GetProcAddress(HMODULE hMod, LPCSTR name) {
    typedef FARPROC (WINAPI *fn_t)(HMODULE, LPCSTR);
    fn_t orig = (fn_t)g_hooks[API_GetProcAddress].original;
    if (hook_enter()) {
        LPCSTR capturePtr = ((uintptr_t)name >= 0x10000) ? name : NULL;
        write_event(API_GetProcAddress, (uint64_t)hMod, (uint64_t)name, 0, 0,
                    _ReturnAddress(), NULL, capturePtr, NULL, 0, 0, NULL, 0);
        FARPROC r = orig(hMod, name);
        hook_leave();
        return r;
    }
    return orig(hMod, name);
}

// WriteProcessMemory — the shellcode-injection primitive. Snapshot the source
// buffer pre-call (it's local to this process, so no cross-process read
// needed) so the trace shows *what* was injected, not just where. Guarded
// __try because a bogus buf pointer would otherwise crash the target.
static BOOL WINAPI Hook_WriteProcessMemory(HANDLE hProc, LPVOID base, LPCVOID buf,
                                           SIZE_T sz, SIZE_T* written) {
    typedef BOOL (WINAPI *fn_t)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
    fn_t orig = (fn_t)g_hooks[API_WriteProcessMemory].original;
    if (hook_enter()) {
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        if (buf && sz) {
            sample_len = (sz > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : (uint32_t)sz;
            sample_ptr = buf;
        }
        write_event(API_WriteProcessMemory, (uint64_t)hProc, (uint64_t)base, (uint64_t)buf, (uint64_t)sz,
                    _ReturnAddress(), NULL, NULL, sample_ptr, sample_len, 0, NULL, 0);
        BOOL r = orig(hProc, base, buf, sz, written);
        hook_leave();
        return r;
    }
    return orig(hProc, base, buf, sz, written);
}

static BOOL WINAPI Hook_VirtualProtectEx(HANDLE hProc, LPVOID addr, SIZE_T sz,
                                         DWORD newProt, PDWORD oldProt) {
    typedef BOOL (WINAPI *fn_t)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
    fn_t orig = (fn_t)g_hooks[API_VirtualProtectEx].original;
    if (hook_enter()) {
        write_event(API_VirtualProtectEx, (uint64_t)hProc, (uint64_t)addr, (uint64_t)sz, newProt,
                    _ReturnAddress(), NULL, NULL, NULL, 0, 0, NULL, 0);
        BOOL r = orig(hProc, addr, sz, newProt, oldProt);
        hook_leave();
        return r;
    }
    return orig(hProc, addr, sz, newProt, oldProt);
}

// Snapshot the value data pre-call (caller has it prepared, our reader-side
// buffer is safe from race). Kernel32 shim path — NtSetValueKey handles this
// too, but hooking both means we catch callers that ntdll-inline-hook AVs
// have monkey-patched underneath us.
static LONG APIENTRY Hook_RegSetValueExW(HKEY hKey, LPCWSTR valueName,
                                         DWORD reserved, DWORD type,
                                         const BYTE* data, DWORD cbData) {
    typedef LONG (APIENTRY *fn_t)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE*, DWORD);
    fn_t orig = (fn_t)g_hooks[API_RegSetValueExW].original;
    if (hook_enter()) {
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        if (data && cbData) {
            sample_len = (cbData > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : cbData;
            sample_ptr = data;
        }
        write_event(API_RegSetValueExW, (uint64_t)hKey, (uint64_t)valueName, type, cbData,
                    _ReturnAddress(), valueName, NULL, sample_ptr, sample_len, 0, NULL, 0);
        LONG r = orig(hKey, valueName, reserved, type, data, cbData);
        hook_leave();
        return r;
    }
    return orig(hKey, valueName, reserved, type, data, cbData);
}

// ── Hook implementations (ntdll — inline-hooked) ───────────────────────────
// The args[] slots stored in the event are REPACKED for these — see the
// comment on TraceEvent.args above.  args[i] does not correspond to the
// i-th positional parameter of the Nt API; instead we pick the four
// most-diagnostic values (buffer pointer, length, IOCTL code, name pointer,
// disposition flags, etc.) and put those in.  Rationale: the raw handles/
// event/APC context slots at parameters 0..3 of the Nt read/write signatures
// are almost never interesting on their own, and the interesting values
// (Buffer, Length) live at parameters 5 and 6.

// NtCreateFile — the pipe-name-carrying call.  ObjectName is a UNICODE_STRING
// inside OBJECT_ATTRIBUTES; not necessarily NUL-terminated, so we snapshot
// exactly Length/2 characters into a local buffer and pass that to
// write_event.  Anything that fails to dereference cleanly (bad OA pointer,
// bad Buffer pointer, weird length) leaves the string field empty.
static NTSTATUS NTAPI Hook_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                        PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes,
                                        PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock,
                                        PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
                                        ULONG ShareAccess, ULONG CreateDisposition,
                                        ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength) {
    pfn_NtCreateFile orig = (pfn_NtCreateFile)g_hooks[API_NtCreateFile].original;
    if (hook_enter()) {
        wchar_t local[API_TRACER_STR_CHARS];
        const wchar_t* namePtr = NULL;
        __try {
            if (ObjectAttributes && ObjectAttributes->ObjectName &&
                ObjectAttributes->ObjectName->Buffer &&
                ObjectAttributes->ObjectName->Length > 0) {
                USHORT bytes = ObjectAttributes->ObjectName->Length;
                uint32_t nchars = bytes / 2;
                if (nchars >= API_TRACER_STR_CHARS) nchars = API_TRACER_STR_CHARS - 1;
                for (uint32_t i = 0; i < nchars; i++) {
                    local[i] = ObjectAttributes->ObjectName->Buffer[i];
                }
                local[nchars] = 0;
                namePtr = local;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { namePtr = NULL; }
        void* ra = _ReturnAddress();
        NTSTATUS r = orig(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                          AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                          CreateOptions, EaBuffer, EaLength);
        // Extract resolved handle from PHANDLE on success so host can build
        // the handle→path map.
        uint64_t retHandle = 0;
        if (r == 0 && FileHandle) {
            __try { retHandle = (uint64_t)*FileHandle; } __except (EXCEPTION_EXECUTE_HANDLER) { retHandle = 0; }
        }
        // Repacked args: {FileHandle*, DesiredAccess, ObjectAttrs*, CreateDisp}
        write_event(API_NtCreateFile,
                    (uint64_t)FileHandle, (uint64_t)DesiredAccess,
                    (uint64_t)ObjectAttributes, (uint64_t)CreateDisposition,
                    ra, namePtr, NULL, NULL, 0, retHandle, NULL, 0);
        hook_leave();
        return r;
    }
    return orig(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                CreateOptions, EaBuffer, EaLength);
}

// NtReadFile — buffer isn't populated until after the call, so we snapshot
// AFTER the trampoline returns.  Only sample bytes if the call completed
// synchronously (STATUS_SUCCESS, not STATUS_PENDING) — otherwise Buffer may
// still be filling on another thread.  Actual bytes-read count comes from
// IoStatusBlock->Information; cap it at API_TRACER_BYTES_CAP.
static NTSTATUS NTAPI Hook_NtReadFile(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key) {
    pfn_NtReadFile orig = (pfn_NtReadFile)g_hooks[API_NtReadFile].original;
    void* retaddr = _ReturnAddress();
    NTSTATUS status = orig(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                           Buffer, Length, ByteOffset, Key);
    if (hook_enter()) {
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        __try {
            if (status == STATUS_SUCCESS && IoStatusBlock && Buffer) {
                ULONG_PTR info = IoStatusBlock->Information;
                uint32_t n = (info > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : (uint32_t)info;
                sample_len = n;
                sample_ptr = Buffer;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { sample_len = 0; sample_ptr = NULL; }
        // Repacked args: {FileHandle, Buffer, Length, ByteOffset*}
        write_event(API_NtReadFile,
                    (uint64_t)FileHandle, (uint64_t)Buffer, (uint64_t)Length, (uint64_t)ByteOffset,
                    retaddr, NULL, NULL, sample_ptr, sample_len, 0, NULL, 0);
        hook_leave();
    }
    return status;
}

// NtWriteFile — buffer IS populated on entry, so snapshot BEFORE calling
// the trampoline.  Length is the caller-supplied request size (not "bytes
// actually written", which we won't know until completion — but for writes
// the input buffer content is what we want anyway).
static NTSTATUS NTAPI Hook_NtWriteFile(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key) {
    pfn_NtWriteFile orig = (pfn_NtWriteFile)g_hooks[API_NtWriteFile].original;
    if (hook_enter()) {
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        if (Buffer && Length) {
            sample_len = (Length > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : Length;
            sample_ptr = Buffer;
        }
        // Repacked args: {FileHandle, Buffer, Length, ByteOffset*}
        write_event(API_NtWriteFile,
                    (uint64_t)FileHandle, (uint64_t)Buffer, (uint64_t)Length, (uint64_t)ByteOffset,
                    _ReturnAddress(), NULL, NULL, sample_ptr, sample_len, 0, NULL, 0);
        NTSTATUS r = orig(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                          Buffer, Length, ByteOffset, Key);
        hook_leave();
        return r;
    }
    return orig(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                Buffer, Length, ByteOffset, Key);
}

// NtFsControlFile — the IOCTL layer.  A lot of named-pipe operations
// (PEEK, TRANSCEIVE, WAIT_FOR, IMPERSONATE_CLIENT, ...) come through here
// rather than through NtRead/NtWrite.  We capture InputBuffer content
// pre-call (it's what carries the request payload); OutputBuffer is a
// v2 problem — one bytes slot per event and input is the more
// diagnostically-useful side.
static NTSTATUS NTAPI Hook_NtFsControlFile(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PAPI_TRACER_IO_STATUS_BLOCK IoStatusBlock, ULONG FsControlCode,
    PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength) {
    pfn_NtFsControlFile orig = (pfn_NtFsControlFile)g_hooks[API_NtFsControlFile].original;
    if (hook_enter()) {
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        if (InputBuffer && InputBufferLength) {
            sample_len = (InputBufferLength > API_TRACER_BYTES_CAP)
                       ? API_TRACER_BYTES_CAP : InputBufferLength;
            sample_ptr = InputBuffer;
        }
        void* ra = _ReturnAddress();
        NTSTATUS r = orig(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                          FsControlCode, InputBuffer, InputBufferLength,
                          OutputBuffer, OutputBufferLength);
        // Post-call: OutputBuffer is now populated (for sync completion).
        // Snapshot into the second payload slot so the reader can see e.g.
        // a TRANSCEIVE response alongside the request. Only sync completions
        // are safe to sample; STATUS_PENDING (0x103) still-filling buffers
        // are skipped.
        uint32_t out_len = 0;
        const void* out_ptr = NULL;
        __try {
            if (r == STATUS_SUCCESS && OutputBuffer && OutputBufferLength &&
                IoStatusBlock) {
                ULONG_PTR info = IoStatusBlock->Information;
                if (info) {
                    out_len = (info > API_TRACER_BYTES_CAP)
                              ? API_TRACER_BYTES_CAP : (uint32_t)info;
                    out_ptr = OutputBuffer;
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { out_len = 0; out_ptr = NULL; }
        // Repacked args: {FileHandle, FsControlCode, InputBuffer, InputBufferLength}
        write_event(API_NtFsControlFile,
                    (uint64_t)FileHandle, (uint64_t)FsControlCode,
                    (uint64_t)InputBuffer, (uint64_t)InputBufferLength,
                    ra, NULL, NULL, sample_ptr, sample_len, 0, out_ptr, out_len);
        hook_leave();
        return r;
    }
    return orig(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                FsControlCode, InputBuffer, InputBufferLength,
                OutputBuffer, OutputBufferLength);
}

// ── Nt registry hooks (ntdll — inline-hooked) ──────────────────────────────
// Regedit and every Reg* consumer end up here. The Reg* API family in
// advapi32/kernelbase are thin shims; the real work happens at this layer,
// so hooking here catches everything regardless of what code path a caller
// took to get to the registry.
//
// String capture strategy:
//   * Open/Create   → key path from ObjectAttributes->ObjectName (UNICODE_STRING,
//                     not necessarily NUL-terminated — snapshot exactly Length/2
//                     wchars into a local buffer).
//   * Query/Set/DeleteValue → value name from the ValueName UNICODE_STRING param.
//   * Enumerate/DeleteKey/QueryKey → no interesting string arg; index/class
//                     encoded in the repacked args instead.
//
// NtSetValueKey additionally snapshots the value payload (Data/DataSize) into
// bytes_arg so the UI can show what's actually being written.

// Snapshot a UNICODE_STRING into a caller-provided wchar_t buffer. Returns
// the buffer on success, NULL on any deref fault or empty string. Kept
// separate from the OA extraction so it can be reused for ValueName args
// where the UNICODE_STRING is passed directly (not wrapped in an OA).
static const wchar_t* snapshot_us(PAPI_TRACER_UNICODE_STRING us,
                                  wchar_t* buf, uint32_t bufchars) {
    if (bufchars == 0) return NULL;
    __try {
        if (us && us->Buffer && us->Length > 0) {
            USHORT bytes = us->Length;
            uint32_t nchars = bytes / 2;
            if (nchars >= bufchars) nchars = bufchars - 1;
            for (uint32_t i = 0; i < nchars; i++) buf[i] = us->Buffer[i];
            buf[nchars] = 0;
            return buf;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    return NULL;
}

static const wchar_t* snapshot_oa_name(PAPI_TRACER_OBJECT_ATTRIBUTES oa,
                                       wchar_t* buf, uint32_t bufchars) {
    __try {
        if (oa && oa->ObjectName) return snapshot_us(oa->ObjectName, buf, bufchars);
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    return NULL;
}

static NTSTATUS NTAPI Hook_NtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
                                     PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes) {
    pfn_NtOpenKey orig = (pfn_NtOpenKey)g_hooks[API_NtOpenKey].original;
    if (hook_enter()) {
        wchar_t local[API_TRACER_STR_CHARS];
        const wchar_t* namePtr = snapshot_oa_name(ObjectAttributes, local, API_TRACER_STR_CHARS);
        void* ra = _ReturnAddress();
        NTSTATUS r = orig(KeyHandle, DesiredAccess, ObjectAttributes);
        uint64_t retHandle = 0;
        if (r == 0 && KeyHandle) {
            __try { retHandle = (uint64_t)*KeyHandle; } __except (EXCEPTION_EXECUTE_HANDLER) { retHandle = 0; }
        }
        // Repacked args: {KeyHandle*, DesiredAccess, ObjectAttrs*, 0}
        write_event(API_NtOpenKey,
                    (uint64_t)KeyHandle, (uint64_t)DesiredAccess,
                    (uint64_t)ObjectAttributes, 0,
                    ra, namePtr, NULL, NULL, 0, retHandle, NULL, 0);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, DesiredAccess, ObjectAttributes);
}

static NTSTATUS NTAPI Hook_NtOpenKeyEx(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
                                       PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes,
                                       ULONG OpenOptions) {
    pfn_NtOpenKeyEx orig = (pfn_NtOpenKeyEx)g_hooks[API_NtOpenKeyEx].original;
    if (hook_enter()) {
        wchar_t local[API_TRACER_STR_CHARS];
        const wchar_t* namePtr = snapshot_oa_name(ObjectAttributes, local, API_TRACER_STR_CHARS);
        void* ra = _ReturnAddress();
        NTSTATUS r = orig(KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions);
        uint64_t retHandle = 0;
        if (r == 0 && KeyHandle) {
            __try { retHandle = (uint64_t)*KeyHandle; } __except (EXCEPTION_EXECUTE_HANDLER) { retHandle = 0; }
        }
        // Repacked args: {KeyHandle*, DesiredAccess, ObjectAttrs*, OpenOptions}
        write_event(API_NtOpenKeyEx,
                    (uint64_t)KeyHandle, (uint64_t)DesiredAccess,
                    (uint64_t)ObjectAttributes, (uint64_t)OpenOptions,
                    ra, namePtr, NULL, NULL, 0, retHandle, NULL, 0);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions);
}

static NTSTATUS NTAPI Hook_NtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
                                       PAPI_TRACER_OBJECT_ATTRIBUTES ObjectAttributes,
                                       ULONG TitleIndex, PAPI_TRACER_UNICODE_STRING Class,
                                       ULONG CreateOptions, PULONG Disposition) {
    pfn_NtCreateKey orig = (pfn_NtCreateKey)g_hooks[API_NtCreateKey].original;
    if (hook_enter()) {
        wchar_t local[API_TRACER_STR_CHARS];
        const wchar_t* namePtr = snapshot_oa_name(ObjectAttributes, local, API_TRACER_STR_CHARS);
        void* ra = _ReturnAddress();
        NTSTATUS r = orig(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex,
                          Class, CreateOptions, Disposition);
        uint64_t retHandle = 0;
        if (r == 0 && KeyHandle) {
            __try { retHandle = (uint64_t)*KeyHandle; } __except (EXCEPTION_EXECUTE_HANDLER) { retHandle = 0; }
        }
        // Repacked args: {KeyHandle*, DesiredAccess, ObjectAttrs*, CreateOptions}
        write_event(API_NtCreateKey,
                    (uint64_t)KeyHandle, (uint64_t)DesiredAccess,
                    (uint64_t)ObjectAttributes, (uint64_t)CreateOptions,
                    ra, namePtr, NULL, NULL, 0, retHandle, NULL, 0);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex,
                Class, CreateOptions, Disposition);
}

static NTSTATUS NTAPI Hook_NtQueryValueKey(HANDLE KeyHandle,
                                           PAPI_TRACER_UNICODE_STRING ValueName,
                                           ULONG KeyValueInformationClass,
                                           PVOID KeyValueInformation,
                                           ULONG Length, PULONG ResultLength) {
    pfn_NtQueryValueKey orig = (pfn_NtQueryValueKey)g_hooks[API_NtQueryValueKey].original;
    if (hook_enter()) {
        wchar_t local[API_TRACER_STR_CHARS];
        const wchar_t* namePtr = snapshot_us(ValueName, local, API_TRACER_STR_CHARS);
        // Repacked args: {KeyHandle, ValueName*, InfoClass, Length}
        write_event(API_NtQueryValueKey,
                    (uint64_t)KeyHandle, (uint64_t)ValueName,
                    (uint64_t)KeyValueInformationClass, (uint64_t)Length,
                    _ReturnAddress(), namePtr, NULL, NULL, 0, 0, NULL, 0);
        NTSTATUS r = orig(KeyHandle, ValueName, KeyValueInformationClass,
                          KeyValueInformation, Length, ResultLength);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, ValueName, KeyValueInformationClass,
                KeyValueInformation, Length, ResultLength);
}

// NtSetValueKey — snapshot both the value name AND the payload. Data is
// populated on entry (it's what the caller wants written), so snapshot pre-call.
static NTSTATUS NTAPI Hook_NtSetValueKey(HANDLE KeyHandle,
                                         PAPI_TRACER_UNICODE_STRING ValueName,
                                         ULONG TitleIndex, ULONG Type,
                                         PVOID Data, ULONG DataSize) {
    pfn_NtSetValueKey orig = (pfn_NtSetValueKey)g_hooks[API_NtSetValueKey].original;
    if (hook_enter()) {
        wchar_t local[API_TRACER_STR_CHARS];
        const wchar_t* namePtr = snapshot_us(ValueName, local, API_TRACER_STR_CHARS);
        uint32_t sample_len = 0;
        const void* sample_ptr = NULL;
        if (Data && DataSize) {
            sample_len = (DataSize > API_TRACER_BYTES_CAP) ? API_TRACER_BYTES_CAP : DataSize;
            sample_ptr = Data;
        }
        // Repacked args: {KeyHandle, ValueName*, Type, DataSize}
        write_event(API_NtSetValueKey,
                    (uint64_t)KeyHandle, (uint64_t)ValueName,
                    (uint64_t)Type, (uint64_t)DataSize,
                    _ReturnAddress(), namePtr, NULL, sample_ptr, sample_len, 0, NULL, 0);
        NTSTATUS r = orig(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize);
}

static NTSTATUS NTAPI Hook_NtEnumerateKey(HANDLE KeyHandle, ULONG Index,
                                          ULONG KeyInformationClass,
                                          PVOID KeyInformation, ULONG Length,
                                          PULONG ResultLength) {
    pfn_NtEnumerateKey orig = (pfn_NtEnumerateKey)g_hooks[API_NtEnumerateKey].original;
    if (hook_enter()) {
        // Repacked args: {KeyHandle, Index, InfoClass, Length}
        write_event(API_NtEnumerateKey,
                    (uint64_t)KeyHandle, (uint64_t)Index,
                    (uint64_t)KeyInformationClass, (uint64_t)Length,
                    _ReturnAddress(), NULL, NULL, NULL, 0, 0, NULL, 0);
        NTSTATUS r = orig(KeyHandle, Index, KeyInformationClass,
                          KeyInformation, Length, ResultLength);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, Index, KeyInformationClass,
                KeyInformation, Length, ResultLength);
}

static NTSTATUS NTAPI Hook_NtEnumerateValueKey(HANDLE KeyHandle, ULONG Index,
                                               ULONG KeyValueInformationClass,
                                               PVOID KeyValueInformation, ULONG Length,
                                               PULONG ResultLength) {
    pfn_NtEnumerateValueKey orig = (pfn_NtEnumerateValueKey)g_hooks[API_NtEnumerateValueKey].original;
    if (hook_enter()) {
        // Repacked args: {KeyHandle, Index, InfoClass, Length}
        write_event(API_NtEnumerateValueKey,
                    (uint64_t)KeyHandle, (uint64_t)Index,
                    (uint64_t)KeyValueInformationClass, (uint64_t)Length,
                    _ReturnAddress(), NULL, NULL, NULL, 0, 0, NULL, 0);
        NTSTATUS r = orig(KeyHandle, Index, KeyValueInformationClass,
                          KeyValueInformation, Length, ResultLength);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, Index, KeyValueInformationClass,
                KeyValueInformation, Length, ResultLength);
}

static NTSTATUS NTAPI Hook_NtDeleteKey(HANDLE KeyHandle) {
    pfn_NtDeleteKey orig = (pfn_NtDeleteKey)g_hooks[API_NtDeleteKey].original;
    if (hook_enter()) {
        write_event(API_NtDeleteKey,
                    (uint64_t)KeyHandle, 0, 0, 0,
                    _ReturnAddress(), NULL, NULL, NULL, 0, 0, NULL, 0);
        NTSTATUS r = orig(KeyHandle);
        hook_leave();
        return r;
    }
    return orig(KeyHandle);
}

static NTSTATUS NTAPI Hook_NtDeleteValueKey(HANDLE KeyHandle,
                                            PAPI_TRACER_UNICODE_STRING ValueName) {
    pfn_NtDeleteValueKey orig = (pfn_NtDeleteValueKey)g_hooks[API_NtDeleteValueKey].original;
    if (hook_enter()) {
        wchar_t local[API_TRACER_STR_CHARS];
        const wchar_t* namePtr = snapshot_us(ValueName, local, API_TRACER_STR_CHARS);
        // Repacked args: {KeyHandle, ValueName*, 0, 0}
        write_event(API_NtDeleteValueKey,
                    (uint64_t)KeyHandle, (uint64_t)ValueName, 0, 0,
                    _ReturnAddress(), namePtr, NULL, NULL, 0, 0, NULL, 0);
        NTSTATUS r = orig(KeyHandle, ValueName);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, ValueName);
}

static NTSTATUS NTAPI Hook_NtQueryKey(HANDLE KeyHandle, ULONG KeyInformationClass,
                                      PVOID KeyInformation, ULONG Length,
                                      PULONG ResultLength) {
    pfn_NtQueryKey orig = (pfn_NtQueryKey)g_hooks[API_NtQueryKey].original;
    if (hook_enter()) {
        // Repacked args: {KeyHandle, InfoClass, KeyInformation*, Length}
        write_event(API_NtQueryKey,
                    (uint64_t)KeyHandle, (uint64_t)KeyInformationClass,
                    (uint64_t)KeyInformation, (uint64_t)Length,
                    _ReturnAddress(), NULL, NULL, NULL, 0, 0, NULL, 0);
        NTSTATUS r = orig(KeyHandle, KeyInformationClass, KeyInformation,
                          Length, ResultLength);
        hook_leave();
        return r;
    }
    return orig(KeyHandle, KeyInformationClass, KeyInformation,
                Length, ResultLength);
}

// NtClose — universal handle close (kernel32's CloseHandle and advapi32's
// RegCloseKey both funnel through here), so one hook catches the full
// handle lifecycle for everything we open via the Create/Open hooks above.
// We don't capture the return status; the host side treats every NtClose
// event as "evict this handle from the handle→name map", which is what
// keeps the map bounded on long traces without needing periodic wipes.
static NTSTATUS NTAPI Hook_NtClose(HANDLE Handle) {
    pfn_NtClose orig = (pfn_NtClose)g_hooks[API_NtClose].original;
    if (hook_enter()) {
        // Repacked args: {Handle, 0, 0, 0}.  Captured pre-call so the arg
        // shows the handle that's about to be closed even if the call
        // itself fails with STATUS_INVALID_HANDLE.
        write_event(API_NtClose,
                    (uint64_t)Handle, 0, 0, 0,
                    _ReturnAddress(), NULL, NULL, NULL, 0, 0, NULL, 0);
        NTSTATUS r = orig(Handle);
        hook_leave();
        return r;
    }
    return orig(Handle);
}

// ── IAT walk / patch (kernel32/advapi32 hooks only) ────────────────────────
static int module_name_matches(LPCSTR dll_name_in_iat, LPCSTR target) {
    // Case-insensitive ASCII compare, ignoring extension differences (some
    // modules import via "KERNEL32.DLL" vs "kernel32", etc.).
    if (!dll_name_in_iat || !target) return 0;
    LPCSTR a = dll_name_in_iat, b = target;
    while (*a && *b) {
        char ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return (*a == 0 || *a == '.') && (*b == 0 || *b == '.');
}

static void patch_module(HMODULE hMod) {
    BYTE* base = (BYTE*)hMod;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!impRva) return;

    IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + impRva);
    for (; imp->Name; imp++) {
        LPCSTR dllName = (LPCSTR)(base + imp->Name);
        IMAGE_THUNK_DATA* origThunk = (IMAGE_THUNK_DATA*)(base + imp->OriginalFirstThunk);
        IMAGE_THUNK_DATA* iatThunk  = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
        if (!imp->OriginalFirstThunk) origThunk = iatThunk;

        for (; origThunk->u1.AddressOfData; origThunk++, iatThunk++) {
            if (origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG) continue;   // ordinal import — skip

            IMAGE_IMPORT_BY_NAME* imn = (IMAGE_IMPORT_BY_NAME*)(base + origThunk->u1.AddressOfData);
            LPCSTR funcName = (LPCSTR)imn->Name;

            for (uint32_t i = 0; i < API_TRACER_NUM_APIS; i++) {
                if (g_hooks[i].is_inline) continue;                     // inline hooks aren't IAT-patched
                if (!(g_enabled_bitmap & (1u << i))) continue;
                if (!module_name_matches(dllName, g_hooks[i].module_name)) continue;
                if (lstrcmpA(funcName, g_hooks[i].func_name) != 0) continue;

                void** slot = (void**)&iatThunk->u1.Function;
                void* current = *slot;
                if (current == g_hooks[i].hook_fn) break;   // already hooked

                // Skip if we can't record the reversal — otherwise the
                // patch would leak past Uninstall (which only walks
                // g_patches[0..g_patch_count]) and leave a live hook
                // pointer in the module's IAT after teardown.
                if (g_patch_count >= API_TRACER_MAX_PATCHES) break;

                DWORD oldProt;
                if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt)) {
                    g_patches[g_patch_count].iat_slot        = slot;
                    g_patches[g_patch_count].original_value  = current;
                    g_patch_count++;
                    *slot = g_hooks[i].hook_fn;
                    VirtualProtect(slot, sizeof(void*), oldProt, &oldProt);
                }
                break;
            }
        }
    }
}

// ── Ring buffer create ─────────────────────────────────────────────────────
static void ensure_ring(void) {
    if (g_ring) return;

    WCHAR name[128];
    DWORD pid = GetCurrentProcessId();
    // "Global\ProcAnalyzer_ApiTrace_<pid>_Buf"
    StringCbPrintfW(name, sizeof(name), L"Global\\ProcAnalyzer_ApiTrace_%u_Buf", pid);

    g_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                               0, sizeof(TraceRing), name);
    if (!g_map) {
        // Fall back to session-local namespace if we don't have SeCreateGlobalPrivilege.
        StringCbPrintfW(name, sizeof(name), L"Local\\ProcAnalyzer_ApiTrace_%u_Buf", pid);
        g_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                   0, sizeof(TraceRing), name);
    }
    if (!g_map) return;
    g_ring = (TraceRing*)MapViewOfFile(g_map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(TraceRing));
    if (g_ring) g_ring->buffer_size = API_TRACER_MAX_EVENTS;
}

// ── Exports ────────────────────────────────────────────────────────────────
// Install / Uninstall are called by ApiTracer.vb through
// CallRemoteFunctionMultiArg.  Both return an NTSTATUS-shaped ULONG: 0 = ok,
// nonzero = failure detail.

SNIPPET_EXPORT ULONG Install(uint32_t api_bitmap) {
    if (!g_lock_inited) { InitializeCriticalSection(&g_patch_lock); g_lock_inited = TRUE; }
    EnterCriticalSection(&g_patch_lock);

    ensure_ring();
    if (!g_ring) { LeaveCriticalSection(&g_patch_lock); return 1; }

    if (g_tls_guard_idx == TLS_OUT_OF_INDEXES) {
        g_tls_guard_idx = TlsAlloc();
        // If TlsAlloc fails, hook_enter/hook_leave will short-circuit to a
        // no-op guard (always allow, no recursion protection) rather than
        // fail the whole Install — traces still work, just without the
        // re-entry safety net.
    }

    // Resolve originals up-front so hooks can tail-call them without doing
    // a GetProcAddress on every hit.  A missing resolve — export renamed
    // by a Windows update, unavailable on this SKU, misspelled entry in
    // g_hooks — leaves .original = NULL, and the enabled bit is stripped
    // so neither IAT patching nor inline install will fire the hook stub.
    // (The stub would tail-call a NULL orig() and crash the target.)
    for (uint32_t i = 0; i < API_TRACER_NUM_APIS; i++) {
        if (!g_hooks[i].original) {
            HMODULE m = GetModuleHandleA(g_hooks[i].module_name);
            if (!m) m = LoadLibraryA(g_hooks[i].module_name);
            if (m) g_hooks[i].original = (void*)GetProcAddress(m, g_hooks[i].func_name);
        }
        if (!g_hooks[i].original) api_bitmap &= ~(1u << i);
    }

    g_enabled_bitmap = api_bitmap;

    // Install inline hooks first — they need to resolve the target function
    // itself (not go through an IAT), and their trampoline replaces
    // g_hooks[i].original with the callable "original" (which is really the
    // trampoline that ends in a JMP back to target+16).
    //
    // Pass &g_hooks[i].original directly as the out-parameter rather than a
    // local, so inline_hook_install publishes the trampoline pointer into
    // the slot that Hook_Nt* stubs read — BEFORE it resumes the suspended
    // threads. If we let a local catch it and assigned after return, there
    // would be a window in which threads run against a patched target while
    // orig() still points at the raw (now-patched) function, which infinite-
    // recurses. NtClose turned that window into a guarantee because
    // inline_hook__resume_all's own CloseHandle tail calls NtClose before
    // the caller's next instruction even executes.
    for (uint32_t i = 0; i < API_TRACER_NUM_APIS; i++) {
        if (!g_hooks[i].is_inline) continue;
        if (!(g_enabled_bitmap & (1u << i))) continue;
        void* target = g_hooks[i].original;   // raw address from GetProcAddress
        if (!target) continue;
        int rc = inline_hook_install(&g_hooks[i].ih, target, g_hooks[i].hook_fn,
                                     &g_hooks[i].original);
        // On INLINE_HOOK_OK, g_hooks[i].original now holds the trampoline.
        // On failure, it's left untouched (still the raw target) and the
        // hook simply isn't active — the API still works, we just don't
        // see its calls.
        (void)rc;
    }

    // Enumerate every loaded module and patch its IAT (kernel32/advapi32 hooks).
    // Two-call idiom on EnumProcessModules: probe for needed byte size, then
    // allocate exactly that so heavy plugin-hosting processes (Chromium,
    // Office) don't get their tail modules silently skipped from a fixed cap.
    HANDLE self = GetCurrentProcess();
    HANDLE heap = GetProcessHeap();
    DWORD  probe = 0;
    if (EnumProcessModules(self, NULL, 0, &probe) && probe > 0) {
        HMODULE* mods = (HMODULE*)HeapAlloc(heap, 0, probe);
        if (mods) {
            DWORD got = 0;
            if (EnumProcessModules(self, mods, probe, &got)) {
                DWORD count = got / sizeof(HMODULE);
                for (DWORD i = 0; i < count; i++) patch_module(mods[i]);
            }
            HeapFree(heap, 0, mods);
        }
    }

    LeaveCriticalSection(&g_patch_lock);
    return 0;
}

SNIPPET_EXPORT ULONG Uninstall(void) {
    if (!g_lock_inited) return 0;
    EnterCriticalSection(&g_patch_lock);

    // Restore IAT patches.
    for (uint32_t i = 0; i < g_patch_count; i++) {
        void** slot = g_patches[i].iat_slot;
        DWORD oldProt;
        if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt)) {
            *slot = g_patches[i].original_value;
            VirtualProtect(slot, sizeof(void*), oldProt, &oldProt);
        }
    }
    g_patch_count = 0;

    // Uninstall inline hooks.  This may leak trampoline pages if any thread
    // is mid-way through a hooked call at teardown time — see inline_hook.h.
    for (uint32_t i = 0; i < API_TRACER_NUM_APIS; i++) {
        if (g_hooks[i].is_inline && g_hooks[i].ih.installed) {
            inline_hook_uninstall(&g_hooks[i].ih);
        }
    }

    g_enabled_bitmap = 0;

    if (g_ring) { UnmapViewOfFile(g_ring); g_ring = NULL; }
    if (g_map)  { CloseHandle(g_map); g_map = NULL; }

    // Don't TlsFree — we can't reliably know that no other thread will
    // execute a stale hook stub (already-detoured code paths mid-flight)
    // and hit TlsGetValue on a freed index.  Leaking one TLS slot per
    // start/stop cycle is fine; there are 1088 of them.

    LeaveCriticalSection(&g_patch_lock);
    return 0;
}

// Required by the snippet contract — never actually called for this DLL, but
// SnippetContract.h expects every snippet to define one.
SNIPPET_EXPORT void Run(void* outBuf) {
    (void)outBuf;
}

// psapi.lib link — psapi.h declared the import at the top of this file, so
// only the linker directive is needed here.  user32.lib is needed for
// wsprintfW (used to build the shared-memory name).
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "user32.lib")
