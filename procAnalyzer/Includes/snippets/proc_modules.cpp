/*
 * Lists all DLLs loaded in the target process.
 * Walks PEB.Ldr.InLoadOrderModuleList -- no system calls required.
 *
 * Output layout:
 *   [ULONG     count]   (4 bytes, at offset 0)
 *   [ULONG     _pad]    (4 bytes, at offset 4)
 *   [ModEntry * count]  (starting at offset 8)
 *     ModEntry (144 bytes each):
 *       ULONGLONG baseAddr    -- module base address (where it's mapped in the target process)
 *       ULONG     imageSize   -- size of the mapped image in bytes
 *       ULONG     _pad
 *       WCHAR     name[64]   -- BaseDllName (e.g. "ntdll.dll"), truncated at 63 chars
 *
 * The first entry is always the main exe. ntdll.dll is typically the second.
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef struct {
    ULONGLONG baseAddr;
    ULONG     imageSize;
    ULONG     _pad;
    WCHAR     name[64];
} ModEntry;  // 144 bytes

SNIPPET_EXPORT void Run(void* outBuf) {
    ULONG*    pCount   = (ULONG*)outBuf;
    ULONG*    pPad     = (ULONG*)((BYTE*)outBuf + 4);
    ModEntry* pEntries = (ModEntry*)((BYTE*)outBuf + 8);
    ULONG     maxEntries = (SNIPPET_OUTBUF_SIZE - 8) / (ULONG)sizeof(ModEntry);
    *pPad = 0;

    // Walk PEB.Ldr under __try — an unloaded module tearing down mid-walk,
    // or a hostile Ldr edit (unlink-from-list evasion), can leave a stale
    // Flink pointing at freed memory.  A step counter caps a hypothetical
    // cycle at 4096 iterations regardless.
    PEB* peb = NtCurrentPeb();
    PEB_LDR_DATA* ldr = peb->Ldr;
    if (!ldr) return;
    LIST_ENTRY* head = &ldr->InLoadOrderModuleList;
    __try {
        LIST_ENTRY* cur = head->Flink;
        ULONG steps = 0;
        while (cur != head && *pCount < maxEntries && steps++ < 4096) {
            LDR_DATA_TABLE_ENTRY* entry =
                CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

            ModEntry* e = &pEntries[*pCount];
            e->baseAddr  = (ULONGLONG)(ULONG_PTR)entry->DllBase;
            e->imageSize = entry->SizeOfImage;
            e->_pad      = 0;

            ULONG nameChars = entry->BaseDllName.Length / sizeof(WCHAR);
            if (nameChars > 63) nameChars = 63;
            if (nameChars > 0 && entry->BaseDllName.Buffer) {
                memcpy(e->name, entry->BaseDllName.Buffer, nameChars * sizeof(WCHAR));
            }
            e->name[nameChars] = L'\0';

            (*pCount)++;
            cur = cur->Flink;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        /* stop the walk; whatever we captured before the fault stays valid */
    }
}
