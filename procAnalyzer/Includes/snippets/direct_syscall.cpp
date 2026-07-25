#include "SnippetContract.h"
#include "ssn_ntdll.h"
#include <phnt_windows.h>
#include <phnt.h>

SNIPPET_EXPORT void Run(void* outBuf) {
    HANDLE hProc = NULL;
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), 0 };
    NTSTATUS s = DirectSyscall(NtOpenProcess_SSN, &hProc, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
    *(NTSTATUS*)outBuf = s;
}