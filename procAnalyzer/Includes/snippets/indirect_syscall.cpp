#include "SnippetContract.h"
#include "ssn_ntdll.h"          // has NtOpenProcess_SSN and NTDLL_SYSCALL_GADGET_RVA
#include <phnt_windows.h>
#include <phnt.h>

// See direct_syscall.cpp for the Result-struct rationale — makes STATUS_SUCCESS
// obviously distinct from "Run() never wrote to outBuf" in the hex viewer.
typedef struct {
    NTSTATUS status;
    ULONG    _pad;
    ULONG_PTR hProc;
} Result;
SNIPPET_ASSERT_FITS(Result);

SNIPPET_EXPORT void Run(void* outBuf) {
    Result* r = (Result*)outBuf;

    IndirectSyscallInit(NTDLL_SYSCALL_GADGET_RVA);

    HANDLE hProc = NULL;
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), 0 };
    r->status = IndirectSyscall(NtOpenProcess_SSN,
                                &hProc,
                                PROCESS_QUERY_LIMITED_INFORMATION,
                                &oa,
                                &cid);
    r->hProc = (ULONG_PTR)hProc;

    // Close through the same indirect path we opened with — the close
    // itself shouldn't be visible to Nt/ZwClose hooks either.  Return
    // NTSTATUS discarded (analyst has what they need in r->status).
    if (hProc) IndirectSyscall(NtClose_SSN, hProc);
}
