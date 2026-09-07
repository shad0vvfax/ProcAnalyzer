#include "SnippetContract.h"
#include "ssn_ntdll.h"
#include <phnt_windows.h>
#include <phnt.h>

// Result-struct output so success (STATUS_SUCCESS = 0x00000000) is visually
// distinguishable from "Run() never wrote to outBuf".  Without this, a
// successful direct-syscall NtOpenProcess just writes four zero bytes into
// an already-zero-filled outBuf and the host's hex viewer skips displaying
// it (looks the same as no write at all).
typedef struct {
    NTSTATUS status;                   // 0 = STATUS_SUCCESS
    ULONG    _pad;                     // 8-byte alignment for hProc on x64
    ULONG_PTR hProc;                   // returned HANDLE (4 bytes on x86, 8 on x64)
} Result;
SNIPPET_ASSERT_FITS(Result);

SNIPPET_EXPORT void Run(void* outBuf) {
    Result* r = (Result*)outBuf;

    HANDLE hProc = NULL;
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), 0 };
    r->status = DirectSyscall(NtOpenProcess_SSN,
                              &hProc,
                              PROCESS_QUERY_LIMITED_INFORMATION,
                              &oa,
                              &cid);
    r->hProc = (ULONG_PTR)hProc;

    // Close through the same syscall path we opened with, so the close
    // also bypasses IAT/inline hooks on Nt/ZwClose.  A conventional
    // `NtClose(hProc)` here would go through the caller-visible ntdll
    // stub — which is exactly the hook path this snippet exists to skip.
    // The returned NTSTATUS is discarded; the analyst has all they need
    // from r->status and r->hProc.
    if (hProc) DirectSyscall(NtClose_SSN, hProc);
}
