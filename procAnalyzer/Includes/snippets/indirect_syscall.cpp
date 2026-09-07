#include "SnippetContract.h"
#include "ssn_ntdll.h"          // has NtOpenProcess_SSN and NTDLL_SYSCALL_GADGET_RVA
#include <phnt_windows.h>
#include <phnt.h>

SNIPPET_EXPORT void Run(void* outBuf) {
    IndirectSyscallInit(NTDLL_SYSCALL_GADGET_RVA);
    HANDLE hProc = NULL;
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), 0 };
    NTSTATUS s = IndirectSyscall(NtOpenProcess_SSN, &hProc, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
    *(NTSTATUS*)outBuf = s;
}