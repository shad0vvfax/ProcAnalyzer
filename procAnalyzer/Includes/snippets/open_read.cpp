#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef struct {
    NTSTATUS openStatus;
    NTSTATUS readStatus;
    ULONG    bytesRead;
    BYTE     data[512];
} Result;
SNIPPET_ASSERT_FITS(Result);

SNIPPET_EXPORT void Run(void* outBuf) {
    Result* r = (Result*)outBuf;

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\??\\C:\\Windows\\System32\\drivers\\etc\\hosts");
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE hFile;
    IO_STATUS_BLOCK iosb;
    r->openStatus = NtOpenFile(&hFile, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
                               FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(r->openStatus)) return;

    r->readStatus = NtReadFile(hFile, NULL, NULL, NULL, &iosb,
                               r->data, sizeof(r->data), NULL, NULL);
    // iosb.Information is only defined on success (incl. STATUS_END_OF_FILE);
    // reading it on failure would surface stack garbage as "bytes read".
    if (NT_SUCCESS(r->readStatus)) {
        r->bytesRead = (ULONG)iosb.Information;
    }
    NtClose(hFile);
}