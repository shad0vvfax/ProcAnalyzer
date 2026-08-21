// msg_capture.cpp — WH_CALLWNDPROC + WH_GETMESSAGE message-queue capture
// DLL for ProcAnalyzer.
//
// Compiled through CompileAndRun.CompileSnippet like every other snippet.
// Injected into the target process by MsgCaptureSession (which mirrors
// ApiTracer's start/stop/poll shape), then Install(target_thread_id) is
// called from ProcAnalyzer via CallRemoteFunctionMultiArg.  The DLL sets
// two thread-scoped hooks from INSIDE the target — user32 requires the
// hook proc to live in the hooked thread's own address space, so the
// hooks have to be installed from within the target rather than from
// the host process.
//
// Thread scope:
//   * target_thread_id == 0  → hook every thread in the current process
//     (enumerated via CreateToolhelp32Snapshot).  This is the default;
//     modern UI frameworks (WinUI 3, WPF, Electron, XAML islands) run
//     message pumps on threads that don't own the top-level HWND, so
//     hooking a single window-owner TID often catches nothing.  Belt
//     and suspenders is the only reliable posture.
//   * target_thread_id != 0  → hook only that thread.
//
// Two hook types, because either one alone misses half the traffic:
//   * WH_CALLWNDPROC fires immediately before the window procedure is
//     invoked for messages the target receives — SendMessage traffic
//     plus a subset of DispatchMessage.
//   * WH_GETMESSAGE fires when the target's own pump pulls a posted
//     message off its queue.  Gated on wParam == PM_REMOVE so peek-
//     then-remove pairs don't count twice.
//
// The ring header carries dedicated hook-fire counters plus install
// counts so the host can tell "hook never called" from "hook called
// but nothing to display" from "hook install itself failed on the
// target thread" — the difference matters when triaging a silent
// capture.
//
// The ring layout mirrors api_tracer.cpp's header (writer_index /
// reader_index / buffer_size / dropped) so the VB reader shape is a
// smaller clone of ApiTracer.PollEvents — see MsgCaptureSession.vb.

#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>

#ifdef __cplusplus
  #define SNIPPET_EXPORT extern "C" __declspec(dllexport)
#else
  #define SNIPPET_EXPORT __declspec(dllexport)
#endif

#define MSG_CAPTURE_MAX_EVENTS 4096
#define MAX_HOOKS_PER_TYPE     256   // hard cap: real processes have <100 UI threads

#pragma pack(push, 8)
typedef struct {
    uint64_t timestamp;
    uint64_t hwnd;
    uint64_t wparam;
    uint64_t lparam;
    uint32_t msg;
    uint32_t tid;         // thread the hook proc ran on (== hooked thread)
    uint32_t source;      // 0 = WH_CALLWNDPROC (sent), 1 = WH_GETMESSAGE (posted)
    uint32_t sent_by_self;// WH_CALLWNDPROC: 1 if sender was same thread as receiver
} MsgEvent;

typedef struct {
    volatile uint64_t writer_index;
    volatile uint64_t reader_index;
    uint64_t          buffer_size;
    uint64_t          dropped;

    // Fire counters — bumped every time the hook proc runs, regardless
    // of whether an event was written.  Zero-and-not-climbing = the
    // hooked threads aren't dispatching messages.
    volatile uint64_t callwnd_fires;
    volatile uint64_t getmsg_fires;

    // Install counters populated by Install() so the host can display
    // "hooks on N threads" without having to guess whether the target
    // had any real pumps.  Static after Install returns.
    uint32_t          callwnd_hooks_installed;
    uint32_t          getmsg_hooks_installed;
    uint32_t          threads_seen;
    uint32_t          reserved32;
    // Header total = 64 bytes.
    MsgEvent          events[MSG_CAPTURE_MAX_EVENTS];
} MsgRing;
#pragma pack(pop)

// ── Global state ────────────────────────────────────────────────────────────
static HANDLE   g_map = NULL;
static MsgRing* g_ring = NULL;
static HHOOK    g_callwnd_hooks[MAX_HOOKS_PER_TYPE];
static HHOOK    g_getmsg_hooks[MAX_HOOKS_PER_TYPE];
static uint32_t g_callwnd_count = 0;
static uint32_t g_getmsg_count = 0;

static void ensure_ring(void) {
    if (g_ring) return;
    WCHAR name[128];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(name, L"Global\\ProcAnalyzer_MsgCapture_%u_Buf", pid);
    g_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                               0, sizeof(MsgRing), name);
    if (!g_map) {
        wsprintfW(name, L"Local\\ProcAnalyzer_MsgCapture_%u_Buf", pid);
        g_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                   0, sizeof(MsgRing), name);
    }
    if (!g_map) return;
    g_ring = (MsgRing*)MapViewOfFile(g_map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(MsgRing));
    if (g_ring) g_ring->buffer_size = MSG_CAPTURE_MAX_EVENTS;
}

static __forceinline void write_msg(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp,
                                    uint32_t source, uint32_t sent_by_self) {
    if (!g_ring) return;
    uint64_t idx = InterlockedIncrement64((LONG64*)&g_ring->writer_index) - 1;
    MsgEvent* ev = &g_ring->events[idx % MSG_CAPTURE_MAX_EVENTS];
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ev->timestamp    = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    ev->hwnd         = (uint64_t)hwnd;
    ev->msg          = (uint32_t)msg;
    ev->wparam       = (uint64_t)wp;
    ev->lparam       = (uint64_t)lp;
    ev->tid          = GetCurrentThreadId();
    ev->source       = source;
    ev->sent_by_self = sent_by_self;
}

static LRESULT CALLBACK MsgHook_CallWndProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (g_ring) InterlockedIncrement64((LONG64*)&g_ring->callwnd_fires);
    if (nCode >= 0 && g_ring) {
        CWPSTRUCT* cwp = (CWPSTRUCT*)lParam;
        if (cwp) write_msg(cwp->hwnd, cwp->message, cwp->wParam, cwp->lParam,
                           /*source*/ 0u, /*sent_by_self*/ (wParam != 0) ? 1u : 0u);
    }
    return CallNextHookEx(NULL, nCode, wParam, lParam);
}

static LRESULT CALLBACK MsgHook_GetMessage(int nCode, WPARAM wParam, LPARAM lParam) {
    if (g_ring) InterlockedIncrement64((LONG64*)&g_ring->getmsg_fires);
    if (nCode >= 0 && g_ring && wParam == PM_REMOVE) {
        MSG* msg = (MSG*)lParam;
        if (msg) write_msg(msg->hwnd, msg->message, msg->wParam, msg->lParam,
                           /*source*/ 1u, /*sent_by_self*/ 0u);
    }
    return CallNextHookEx(NULL, nCode, wParam, lParam);
}

// Installs both hooks against one thread; slot-fills the arrays.  Returns
// a bitmask of which hook types SUCCEEDED (bit 0 = CALLWNDPROC, bit 1 =
// GETMESSAGE).  Caller aggregates across all hooked threads.
//
// hMod is intentionally NULL — we're calling from a thread in the same
// process as the hook proc (our injected DLL runs inside the target),
// which is the exact case MSDN's SetWindowsHookExW docs specify NULL is
// required.  Passing a valid HINSTANCE here routes user32 through the
// cross-process DLL-relay path and the hook installs but never fires.
static uint32_t install_hooks_on_thread(uint32_t tid) {
    uint32_t ok_mask = 0;
    if (g_callwnd_count < MAX_HOOKS_PER_TYPE) {
        HHOOK h = SetWindowsHookExW(WH_CALLWNDPROC, MsgHook_CallWndProc,
                                     NULL, tid);
        if (h) { g_callwnd_hooks[g_callwnd_count++] = h; ok_mask |= 0x1u; }
    }
    if (g_getmsg_count < MAX_HOOKS_PER_TYPE) {
        HHOOK h = SetWindowsHookExW(WH_GETMESSAGE, MsgHook_GetMessage,
                                     NULL, tid);
        if (h) { g_getmsg_hooks[g_getmsg_count++] = h; ok_mask |= 0x2u; }
    }
    return ok_mask;
}

// ── Exports ─────────────────────────────────────────────────────────────────
// Install(target_thread_id):
//   target_thread_id != 0 → hook only that thread
//   target_thread_id == 0 → enumerate every thread in the target process
//                           and hook each one
//
// Return value is a bit flag:
//   0x00 = at least one hook of each type installed successfully
//   0x01 = ring buffer allocation failed (fatal)
//   0x02 = every WH_CALLWNDPROC hook attempt failed
//   0x04 = every WH_GETMESSAGE  hook attempt failed
//   0x08 = thread enumeration failed (all-threads mode only)
//
// Actual per-type install counts land in the ring header (see MsgRing above)
// so the host can display "hooks on N/M threads".
SNIPPET_EXPORT ULONG Install(uint32_t target_thread_id) {
    if (g_callwnd_count != 0 || g_getmsg_count != 0) return 0;   // already installed
    ensure_ring();
    if (!g_ring) return 0x01;

    ULONG status = 0;

    if (target_thread_id != 0) {
        g_ring->threads_seen = 1;
        uint32_t ok = install_hooks_on_thread(target_thread_id);
        if (!(ok & 0x1u)) status |= 0x02;
        if (!(ok & 0x2u)) status |= 0x04;
    } else {
        // All-threads mode.
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return status | 0x08;

        DWORD self_pid = GetCurrentProcessId();
        THREADENTRY32 te; te.dwSize = sizeof(te);
        uint32_t threads_seen = 0;
        BOOL ok = Thread32First(snap, &te);
        while (ok) {
            if (te.th32OwnerProcessID == self_pid) {
                threads_seen++;
                install_hooks_on_thread(te.th32ThreadID);
            }
            ok = Thread32Next(snap, &te);
        }
        CloseHandle(snap);

        g_ring->threads_seen = threads_seen;
        if (g_callwnd_count == 0 && threads_seen > 0) status |= 0x02;
        if (g_getmsg_count == 0 && threads_seen > 0) status |= 0x04;
    }

    g_ring->callwnd_hooks_installed = g_callwnd_count;
    g_ring->getmsg_hooks_installed  = g_getmsg_count;
    return status;
}

SNIPPET_EXPORT ULONG Uninstall(void) {
    for (uint32_t i = 0; i < g_callwnd_count; i++) {
        if (g_callwnd_hooks[i]) UnhookWindowsHookEx(g_callwnd_hooks[i]);
        g_callwnd_hooks[i] = NULL;
    }
    for (uint32_t i = 0; i < g_getmsg_count; i++) {
        if (g_getmsg_hooks[i]) UnhookWindowsHookEx(g_getmsg_hooks[i]);
        g_getmsg_hooks[i] = NULL;
    }
    g_callwnd_count = 0;
    g_getmsg_count = 0;
    if (g_ring) { UnmapViewOfFile(g_ring); g_ring = NULL; }
    if (g_map)  { CloseHandle(g_map); g_map = NULL; }
    return 0;
}

SNIPPET_EXPORT void Run(void* outBuf) {
    (void)outBuf;
}

#pragma comment(lib, "user32.lib")
