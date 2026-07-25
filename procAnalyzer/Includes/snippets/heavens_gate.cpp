#include "SnippetContract.h"
#include "ssn_ntdll.h"           // regenerate with the Syscall Viewer's
                                 // "ntdll.dll (x64)" selection so the SSNs
                                 // match the 64-bit ntdll's table, not the
                                 // 32-bit one the target uses natively
#include <phnt_windows.h>
#include <phnt.h>

// Requires the target to be a WoW64 (32-bit) process — the gate is a
// mode switch from x86 to x64, so this snippet MUST be compiled as x86.
// From a native x64 target, use direct_syscall.cpp instead.
SNIPPET_EXPORT void Run(void* outBuf) {
    HANDLE hProc = NULL;
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    CLIENT_ID cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), 0 };
    NTSTATUS s = HeavensGateSyscall(NtOpenProcess_SSN, &hProc, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
    *(NTSTATUS*)outBuf = s;
}
