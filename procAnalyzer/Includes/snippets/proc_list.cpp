/*
 * Lists all running processes system-wide: PID, parent PID, thread count, image name.
 * No parameters to change -- works from any process without special privileges.
 *
 * Output layout:
 *   [NTSTATUS status]  (4 bytes) -- non-zero = NtQuerySystemInformation failed
 *   [ULONG    count]   (4 bytes) -- number of ProcEntry records that follow
 *   [ProcEntry * count]
 *     ProcEntry (144 bytes each):
 *       ULONG  pid          -- process ID (0 = System Idle Process)
 *       ULONG  parentPid    -- parent process ID at creation time (may be stale)
 *       ULONG  threadCount  -- number of threads currently in the process
 *       ULONG  _pad
 *       WCHAR  name[64]    -- image name (e.g. "notepad.exe"), truncated at 63 chars
 *                             empty string for PID 0 (Idle)
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef struct {
    ULONG pid;
    ULONG parentPid;
    ULONG threadCount;
    ULONG _pad;
    WCHAR name[64];
} ProcEntry;  // 144 bytes

SNIPPET_EXPORT void Run(void* outBuf) {
    NTSTATUS*  pStatus  = (NTSTATUS*)outBuf;
    ULONG*     pCount   = (ULONG*)((BYTE*)outBuf + 4);
    ProcEntry* pEntries = (ProcEntry*)((BYTE*)outBuf + 8);
    ULONG      maxEntries = (SNIPPET_OUTBUF_SIZE - 8) / (ULONG)sizeof(ProcEntry);

    // Use the process heap -- always present, no CRT dependency
    PVOID heap = NtCurrentPeb()->ProcessHeap;
    ULONG bufSize = 256 * 1024;
    PVOID sysBuf = RtlAllocateHeap(heap, 0, bufSize);
    if (!sysBuf) { *pStatus = STATUS_NO_MEMORY; return; }

    ULONG retLen;
    while ((*pStatus = NtQuerySystemInformation(SystemProcessInformation,
                                                sysBuf, bufSize, &retLen))
           == STATUS_INFO_LENGTH_MISMATCH) {
        RtlFreeHeap(heap, 0, sysBuf);
        bufSize = retLen + 4096;
        sysBuf = RtlAllocateHeap(heap, 0, bufSize);
        if (!sysBuf) { *pStatus = STATUS_NO_MEMORY; return; }
    }

    if (!NT_SUCCESS(*pStatus)) { RtlFreeHeap(heap, 0, sysBuf); return; }

    // Walk the API-supplied linked list under __try so a corrupt
    // NextEntryOffset — or an ImageName.Buffer that points to an unmapped
    // page in an exiting process — can't crash the walker.  Bounded per-
    // step advance keeps us inside sysBuf even if the offset is legal-
    // looking but stitches a cycle.
    __try {
        SYSTEM_PROCESS_INFORMATION* spi = (SYSTEM_PROCESS_INFORMATION*)sysBuf;
        BYTE* spiEnd = (BYTE*)sysBuf + bufSize;
        for (;;) {
            if (*pCount >= maxEntries) break;
            ProcEntry* e = &pEntries[*pCount];
            e->pid         = (ULONG)(ULONG_PTR)spi->UniqueProcessId;
            e->parentPid   = (ULONG)(ULONG_PTR)spi->InheritedFromUniqueProcessId;
            e->threadCount = spi->NumberOfThreads;
            e->_pad        = 0;
            if (spi->ImageName.Buffer && spi->ImageName.Length > 0) {
                ULONG nameChars = spi->ImageName.Length / sizeof(WCHAR);
                if (nameChars > 63) nameChars = 63;
                memcpy(e->name, spi->ImageName.Buffer, nameChars * sizeof(WCHAR));
                e->name[nameChars] = L'\0';
            } else {
                e->name[0] = L'\0';
            }
            (*pCount)++;
            if (spi->NextEntryOffset == 0) break;
            BYTE* next = (BYTE*)spi + spi->NextEntryOffset;
            if (next <= (BYTE*)spi || next >= spiEnd) break;
            spi = (SYSTEM_PROCESS_INFORMATION*)next;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *pStatus = STATUS_ACCESS_VIOLATION;
    }

    RtlFreeHeap(heap, 0, sysBuf);
}
