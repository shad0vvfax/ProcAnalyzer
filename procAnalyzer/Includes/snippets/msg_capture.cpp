// msg_capture.cpp — WH_CALLWNDPROC + WH_GETMESSAGE message-queue capture
// DLL for ProcAnalyzer.
//
// Compiled through CompileAndRun.CompileSnippet like every other snippet.
// Injected into the target process by MsgCaptureSession (which mirrors
// ApiTracer's start/stop/poll shape), then Install(target_thread_id) is
// called from ProcAnalyzer via CallRemoteFunctionMultiArg.
//
// ── Hook-owner-thread design ────────────────────────────────────────────────
// Thread-scoped WH_* hooks in Win32 are owned by the thread that called
// SetWindowsHookEx.  When that thread exits, win32k's per-thread cleanup
// (xxxDestroyThreadInfo) walks its owned-hook list and unregisters each
// one.  ProcAnalyzer's injection path creates a short-lived remote thread
// that runs Install() and then exits — which used to take our hooks down
// with it, so the very first user interaction after Install returned
// found no hooks to fire against.  Symptom: one WH_GETMESSAGE fire from
// the self-test WM_NULL (processed in the tiny window while the remote
// thread was still alive), then zero fires forever after.
//
// Fix: Install() spawns a persistent worker thread inside the DLL, the
// worker calls SetWindowsHookExW (so the hooks are owned by IT), and the
// worker parks on a Wait-for-stop event until Uninstall() signals it.
// Because the worker never exits until Uninstall says so, win32k has no
// reason to reap the hook records mid-capture.
//
// Two hook types, because either alone misses half the traffic:
//   * WH_CALLWNDPROC — pre-wndproc for messages the target receives
//     (SendMessage from other threads, plus DispatchMessage dispatches).
//   * WH_GETMESSAGE  — the target's pump pulling posted messages off its
//     queue.  Gated on wParam == PM_REMOVE so peek-then-remove pairs
//     don't count twice.
//
// hMod is intentionally NULL on every SetWindowsHookExW call — we're
// in the same process as the hooked threads, and MSDN's docs say NULL
// is required in that case.  A valid HINSTANCE routes user32 through
// its cross-process DLL-relay path and the hook installs but never fires.
//
// Ring layout mirrors api_tracer.cpp's header — see MsgCaptureSession.vb.

#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <strsafe.h>      // StringCbPrintfW — length-checked replacement for wsprintfW

#ifdef __cplusplus
  #define SNIPPET_EXPORT extern "C" __declspec(dllexport)
#else
  #define SNIPPET_EXPORT __declspec(dllexport)
#endif

#define MSG_CAPTURE_MAX_EVENTS 4096
#define MAX_HOOKS_PER_TYPE     256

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

    // Install counters populated by the owner thread so the host can
    // display "hooks on N threads" without guessing.
    uint32_t          callwnd_hooks_installed;
    uint32_t          getmsg_hooks_installed;
    uint32_t          threads_seen;
    // Self-test: owner thread posts WM_NULL to every hooked thread
    // right after registering its hooks.  Each accepted PostThreadMessage
    // increments selftest_posted; every one processed by the target's
    // pump bumps getmsg_fires.  Baselines "does the hook mechanism work
    // at all" against "is the target dispatching real traffic".
    uint32_t          selftest_posted;
    MsgEvent          events[MSG_CAPTURE_MAX_EVENTS];
} MsgRing;
#pragma pack(pop)

// ── Global state ────────────────────────────────────────────────────────────
static HANDLE   g_map           = NULL;
static MsgRing* g_ring          = NULL;
static HHOOK    g_callwnd_hooks[MAX_HOOKS_PER_TYPE];
static HHOOK    g_getmsg_hooks[MAX_HOOKS_PER_TYPE];
static uint32_t g_callwnd_count = 0;
static uint32_t g_getmsg_count = 0;

// Owner-thread plumbing.  All access to these is serialized between
// Install (main injection thread) and the owner thread via CreateEvent
// signaling, so no explicit lock is needed on the pointers themselves.
static HANDLE   g_owner_thread     = NULL;
static HANDLE   g_owner_ready_evt  = NULL;   // owner → Install: "hooks installed"
static HANDLE   g_owner_stop_evt   = NULL;   // Uninstall → owner: "exit now"
static uint32_t g_owner_target_tid = 0;      // Install → owner: what to hook

static void ensure_ring(void) {
    if (g_ring) return;
    WCHAR name[128];
    DWORD pid = GetCurrentProcessId();
    StringCbPrintfW(name, sizeof(name), L"Global\\ProcAnalyzer_MsgCapture_%u_Buf", pid);
    g_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                               0, sizeof(MsgRing), name);
    if (!g_map) {
        StringCbPrintfW(name, sizeof(name), L"Local\\ProcAnalyzer_MsgCapture_%u_Buf", pid);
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

// Installs both hooks against one thread, slot-fills the arrays, and
// posts a WM_NULL self-test to that thread.  Called ONLY from the owner
// thread, which is why we don't need to serialize access to g_*_count.
static void install_hooks_on_thread(uint32_t tid) {
    if (g_callwnd_count < MAX_HOOKS_PER_TYPE) {
        HHOOK h = SetWindowsHookExW(WH_CALLWNDPROC, MsgHook_CallWndProc, NULL, tid);
        if (h) g_callwnd_hooks[g_callwnd_count++] = h;
    }
    if (g_getmsg_count < MAX_HOOKS_PER_TYPE) {
        HHOOK h = SetWindowsHookExW(WH_GETMESSAGE, MsgHook_GetMessage, NULL, tid);
        if (h) {
            g_getmsg_hooks[g_getmsg_count++] = h;
            PostThreadMessageW(tid, WM_NULL, 0, 0);
            if (g_ring) g_ring->selftest_posted++;
        }
    }
}

// The persistent hook-owner.  Installs every requested hook, signals
// Install() that setup is done, then parks on g_owner_stop_evt.  While
// this thread is alive, win32k's per-thread hook-cleanup path leaves our
// hook records alone — that's the whole point of running the install
// from a persistent thread rather than the ephemeral injection thread.
static DWORD WINAPI HookOwnerThread(LPVOID param) {
    (void)param;

    if (g_owner_target_tid != 0) {
        if (g_ring) g_ring->threads_seen = 1;
        install_hooks_on_thread(g_owner_target_tid);
    } else {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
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
            if (g_ring) g_ring->threads_seen = threads_seen;
        }
    }

    if (g_ring) {
        g_ring->callwnd_hooks_installed = g_callwnd_count;
        g_ring->getmsg_hooks_installed  = g_getmsg_count;
    }

    // Announce readiness to Install() so it can return to the host with
    // a fully-populated ring header, then park until Uninstall says stop.
    if (g_owner_ready_evt) SetEvent(g_owner_ready_evt);

    if (g_owner_stop_evt) WaitForSingleObject(g_owner_stop_evt, INFINITE);

    // Unhook everything BEFORE the owner thread exits.  Doing it here
    // (rather than in Uninstall's main-thread context) keeps the hook
    // record's OwnerTid == our TID, which matches the tid that installed
    // — Windows can't refuse UnhookWindowsHookEx just because a different
    // thread is doing the tear-down, but this way we're consistent.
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
    return 0;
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
//   0x10 = event / thread creation failed (fatal — capture cannot start)
//   0x20 = owner thread didn't signal ready inside the timeout
SNIPPET_EXPORT ULONG Install(uint32_t target_thread_id) {
    if (g_owner_thread) return 0;   // already installed
    ensure_ring();
    if (!g_ring) return 0x01;

    g_owner_target_tid = target_thread_id;
    g_owner_ready_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_owner_stop_evt  = CreateEventW(NULL, TRUE, FALSE, NULL);
    // Clean up whichever succeeded if the other failed — otherwise the
    // survivor leaks and a subsequent Install can't reset state (the
    // "already installed" gate would still trip on a re-entry, but the
    // ring mapping stays wired to a stale event pair).
    if (!g_owner_ready_evt || !g_owner_stop_evt) {
        if (g_owner_ready_evt) { CloseHandle(g_owner_ready_evt); g_owner_ready_evt = NULL; }
        if (g_owner_stop_evt)  { CloseHandle(g_owner_stop_evt);  g_owner_stop_evt  = NULL; }
        return 0x10;
    }

    g_owner_thread = CreateThread(NULL, 0, HookOwnerThread, NULL, 0, NULL);
    if (!g_owner_thread) {
        CloseHandle(g_owner_ready_evt); g_owner_ready_evt = NULL;
        CloseHandle(g_owner_stop_evt);  g_owner_stop_evt  = NULL;
        return 0x10;
    }

    // Block until the owner has installed everything and populated the
    // ring header — otherwise Install returns to the host with counts
    // still at zero, which would produce a bogus "installed 0" log line
    // right before the counters actually get their real values.
    if (WaitForSingleObject(g_owner_ready_evt, 5000) != WAIT_OBJECT_0) {
        return 0x20;
    }

    ULONG status = 0;
    if (g_callwnd_count == 0 && g_ring->threads_seen > 0) status |= 0x02;
    if (g_getmsg_count == 0 && g_ring->threads_seen > 0) status |= 0x04;
    return status;
}

SNIPPET_EXPORT ULONG Uninstall(void) {
    if (g_owner_thread) {
        if (g_owner_stop_evt) SetEvent(g_owner_stop_evt);
        WaitForSingleObject(g_owner_thread, 5000);
        CloseHandle(g_owner_thread);
        g_owner_thread = NULL;
    }
    if (g_owner_ready_evt) { CloseHandle(g_owner_ready_evt); g_owner_ready_evt = NULL; }
    if (g_owner_stop_evt)  { CloseHandle(g_owner_stop_evt);  g_owner_stop_evt = NULL; }

    if (g_ring) { UnmapViewOfFile(g_ring); g_ring = NULL; }
    if (g_map)  { CloseHandle(g_map); g_map = NULL; }
    return 0;
}

SNIPPET_EXPORT void Run(void* outBuf) {
    (void)outBuf;
}

#pragma comment(lib, "user32.lib")
