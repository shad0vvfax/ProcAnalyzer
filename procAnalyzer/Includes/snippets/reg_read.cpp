/*
 * Reads one registry value of any type (REG_SZ, REG_DWORD, REG_BINARY, etc.)
 * Change keyPath and valueName in the RtlInitUnicodeString calls below.
 *
 * Key path format: \Registry\Machine\... for HKLM, \Registry\User\<SID>\... for HKCU.
 *
 * Output struct:
 *   status    -- NTSTATUS; non-zero = key/value not found or access denied
 *   valueType -- REG_SZ=1, REG_EXPAND_SZ=2, REG_BINARY=3, REG_DWORD=4,
 *                REG_MULTI_SZ=7, REG_QWORD=11
 *   dataLen   -- number of valid bytes in data[]
 *   data[]    -- raw bytes: strings are UTF-16LE, DWORDs are 4-byte little-endian,
 *                REG_MULTI_SZ is a sequence of null-terminated UTF-16 strings + final null
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef struct {
    NTSTATUS status;
    ULONG    valueType;
    ULONG    dataLen;
    BYTE     data[512];
} Result;
SNIPPET_ASSERT_FITS(Result);

SNIPPET_EXPORT void Run(void* outBuf) {
    Result* r = (Result*)outBuf;

    UNICODE_STRING keyPath;
    RtlInitUnicodeString(&keyPath,
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");

    UNICODE_STRING valueName;
    RtlInitUnicodeString(&valueName, L"ProductName");

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE hKey;
    r->status = NtOpenKey(&hKey, KEY_QUERY_VALUE, &oa);
    if (!NT_SUCCESS(r->status)) return;

    BYTE kviBuf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 512];
    KEY_VALUE_PARTIAL_INFORMATION* kvi = (KEY_VALUE_PARTIAL_INFORMATION*)kviBuf;
    ULONG resultLen;
    r->status = NtQueryValueKey(hKey, &valueName,
                                KeyValuePartialInformation,
                                kvi, sizeof(kviBuf), &resultLen);
    if (NT_SUCCESS(r->status)) {
        r->valueType = kvi->Type;
        r->dataLen   = kvi->DataLength < sizeof(r->data) ? kvi->DataLength : sizeof(r->data);
        memcpy(r->data, kvi->Data, r->dataLen);
    }

    NtClose(hKey);
}
