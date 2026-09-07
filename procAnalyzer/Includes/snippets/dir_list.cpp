/*
 * Lists files and subdirectories inside a directory.
 * Change the path in RtlInitUnicodeString below.
 *
 * Output layout (raw bytes):
 *   [NTSTATUS openStatus]   -- 4 bytes; non-zero means the directory could not be opened
 *   [ULONG    count]        -- 4 bytes; number of entries that follow
 *   [Entry * count]         -- each entry is 144 bytes:
 *     LARGE_INTEGER fileSize    (8) -- zero for directories
 *     ULONG         attribs     (4) -- FILE_ATTRIBUTE_* (DIRECTORY=0x10, HIDDEN=2, etc.)
 *     ULONG         _pad        (4)
 *     WCHAR         name[64]  (128) -- null-terminated, truncated at 63 chars
 *
 * Entries include "." and ".." which you can filter by name.
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef struct {
    LARGE_INTEGER fileSize;
    ULONG         attribs;
    ULONG         _pad;
    WCHAR         name[64];
} Entry;  // 144 bytes

SNIPPET_EXPORT void Run(void* outBuf) {
    NTSTATUS* pStatus  = (NTSTATUS*)outBuf;
    ULONG*    pCount   = (ULONG*)((BYTE*)outBuf + 4);
    Entry*    pEntries = (Entry*)((BYTE*)outBuf + 8);
    ULONG     maxEntries = (SNIPPET_OUTBUF_SIZE - 8) / (ULONG)sizeof(Entry);

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\??\\C:\\Windows\\System32");

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);

    IO_STATUS_BLOCK iosb;
    HANDLE hDir;
    *pStatus = NtOpenFile(&hDir,
                          FILE_LIST_DIRECTORY | SYNCHRONIZE,
                          &oa, &iosb,
                          FILE_SHARE_READ | FILE_SHARE_WRITE,
                          FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(*pStatus)) return;

    BYTE dirBuf[4096];
    BOOLEAN restart = TRUE;

    while (*pCount < maxEntries) {
        *pStatus = NtQueryDirectoryFile(hDir, NULL, NULL, NULL, &iosb,
                                        dirBuf, sizeof(dirBuf),
                                        FileDirectoryInformation,
                                        FALSE, NULL, restart);
        restart = FALSE;
        if (*pStatus == STATUS_NO_MORE_FILES) { *pStatus = STATUS_SUCCESS; break; }
        if (!NT_SUCCESS(*pStatus)) break;

        // Walk the API-supplied linked list under __try so a corrupt
        // NextEntryOffset can't loop us into unmapped memory.  A cap on
        // per-step advance keeps the walker inside dirBuf even when the
        // offset is legal-looking but stitches a cycle.
        __try {
            FILE_DIRECTORY_INFORMATION* info = (FILE_DIRECTORY_INFORMATION*)dirBuf;
            for (;;) {
                if (*pCount >= maxEntries) break;
                Entry* e = &pEntries[*pCount];
                ULONG nameChars = info->FileNameLength / sizeof(WCHAR);
                if (nameChars > 63) nameChars = 63;
                e->fileSize.QuadPart = info->EndOfFile.QuadPart;
                e->attribs           = info->FileAttributes;
                e->_pad              = 0;
                memcpy(e->name, info->FileName, nameChars * sizeof(WCHAR));
                e->name[nameChars]   = L'\0';
                (*pCount)++;
                if (info->NextEntryOffset == 0) break;
                BYTE* next = (BYTE*)info + info->NextEntryOffset;
                if (next <= (BYTE*)info || next >= dirBuf + sizeof(dirBuf)) break;
                info = (FILE_DIRECTORY_INFORMATION*)next;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            *pStatus = STATUS_ACCESS_VIOLATION;
            break;
        }
    }

    NtClose(hDir);
}
