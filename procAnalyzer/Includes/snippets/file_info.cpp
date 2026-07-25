/*
 * File metadata: size, timestamps, and attributes for a single file.
 * Change the path in RtlInitUnicodeString below.
 *
 * Output struct:
 *   status         -- NTSTATUS; non-zero means the file could not be opened
 *   endOfFile      -- file size in bytes
 *   allocationSize -- size of disk space reserved (>= endOfFile)
 *   fileAttributes -- FILE_ATTRIBUTE_* flags (READONLY=1, HIDDEN=2, SYSTEM=4,
 *                     DIRECTORY=0x10, ARCHIVE=0x20, ENCRYPTED=0x4000, etc.)
 *   creationTime, lastWriteTime, lastAccessTime, changeTime
 *                  -- LARGE_INTEGER: 100-nanosecond intervals since 1601-01-01 UTC
 *                     Divide by 10000000 for seconds, or feed into FileTimeToSystemTime.
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef struct {
    NTSTATUS      status;
    ULONG         fileAttributes;
    LARGE_INTEGER creationTime;
    LARGE_INTEGER lastAccessTime;
    LARGE_INTEGER lastWriteTime;
    LARGE_INTEGER changeTime;
    LARGE_INTEGER endOfFile;
    LARGE_INTEGER allocationSize;
} Result;
SNIPPET_ASSERT_FITS(Result);

SNIPPET_EXPORT void Run(void* outBuf) {
    Result* r = (Result*)outBuf;

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\??\\C:\\Windows\\notepad.exe");

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);

    IO_STATUS_BLOCK iosb;
    HANDLE hFile;
    r->status = NtOpenFile(&hFile,
                           FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                           &oa, &iosb,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(r->status)) return;

    FILE_BASIC_INFORMATION basic;
    r->status = NtQueryInformationFile(hFile, &iosb, &basic, sizeof(basic), FileBasicInformation);
    if (NT_SUCCESS(r->status)) {
        r->fileAttributes = basic.FileAttributes;
        r->creationTime   = basic.CreationTime;
        r->lastAccessTime = basic.LastAccessTime;
        r->lastWriteTime  = basic.LastWriteTime;
        r->changeTime     = basic.ChangeTime;
    }

    FILE_STANDARD_INFORMATION standard;
    NTSTATUS s2 = NtQueryInformationFile(hFile, &iosb, &standard, sizeof(standard), FileStandardInformation);
    if (NT_SUCCESS(s2)) {
        r->endOfFile      = standard.EndOfFile;
        r->allocationSize = standard.AllocationSize;
    }

    NtClose(hFile);
}
