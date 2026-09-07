/*
 * Enumerates all handles open in the target process.
 * Uses NtQueryInformationProcess(ProcessHandleInformation) which is accessible
 * without any special privileges from within the process itself.
 *
 * Output layout:
 *   [NTSTATUS status]  (4 bytes) -- non-zero = query failed
 *   [ULONG    count]   (4 bytes) -- number of HandleEntry records that follow
 *   [HandleEntry * count]
 *     HandleEntry (16 bytes each):
 *       ULONGLONG handle      -- handle value (e.g. 0x4, 0x8, ...)
 *       ULONG     access      -- GrantedAccess mask (access rights the handle was opened with)
 *       ULONG     attributes  -- handle attributes (OBJ_INHERIT=2, OBJ_PROTECT_CLOSE=4)
 *
 * To identify what each handle points to, pass it to NtQueryObject in a follow-up snippet.
 * Common access masks: FILE = 0x120089, KEY = 0x20019, PROCESS = 0x1FFFFF, EVENT = 0x1F0003
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef struct {
    ULONGLONG handle;
    ULONG     access;
    ULONG     attributes;
} HandleEntry;  // 16 bytes

SNIPPET_EXPORT void Run(void* outBuf) {
    NTSTATUS*    pStatus  = (NTSTATUS*)outBuf;
    ULONG*       pCount   = (ULONG*)((BYTE*)outBuf + 4);
    HandleEntry* pEntries = (HandleEntry*)((BYTE*)outBuf + 8);
    ULONG        maxEntries = (SNIPPET_OUTBUF_SIZE - 8) / (ULONG)sizeof(HandleEntry);

    PVOID heap    = NtCurrentPeb()->ProcessHeap;
    ULONG bufSize = 64 * 1024;
    PVOID buf     = RtlAllocateHeap(heap, 0, bufSize);
    if (!buf) { *pStatus = STATUS_NO_MEMORY; return; }

    ULONG retLen;
    while ((*pStatus = NtQueryInformationProcess(NtCurrentProcess(),
                                                 ProcessHandleInformation,
                                                 buf, bufSize, &retLen))
           == STATUS_INFO_LENGTH_MISMATCH) {
        RtlFreeHeap(heap, 0, buf);
        bufSize = retLen + 1024;
        buf = RtlAllocateHeap(heap, 0, bufSize);
        if (!buf) { *pStatus = STATUS_NO_MEMORY; return; }
    }

    if (NT_SUCCESS(*pStatus)) {
        PROCESS_HANDLE_SNAPSHOT_INFORMATION* snap =
            (PROCESS_HANDLE_SNAPSHOT_INFORMATION*)buf;
        // Clamp BEFORE casting so a huge NumberOfHandles (ULONG_PTR is 64-bit
        // on x64) can't wrap to a small ULONG and silently truncate the loop.
        ULONG n = (snap->NumberOfHandles > (ULONG_PTR)maxEntries)
                  ? maxEntries : (ULONG)snap->NumberOfHandles;
        for (ULONG i = 0; i < n; i++) {
            pEntries[i].handle     = (ULONGLONG)(ULONG_PTR)snap->Handles[i].HandleValue;
            pEntries[i].access     = snap->Handles[i].GrantedAccess;
            pEntries[i].attributes = snap->Handles[i].HandleAttributes;
        }
        *pCount = n;
    }

    RtlFreeHeap(heap, 0, buf);
}
