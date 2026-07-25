/*
 * Enumerates the direct subkeys of a registry key.
 * Change keyPath in RtlInitUnicodeString below.
 * To enumerate values instead of subkeys, swap NtEnumerateKey + KeyBasicInformation
 * for NtEnumerateValueKey + KeyValueBasicInformation and read kvi->Name/NameLength.
 *
 * Key path format: \Registry\Machine\... for HKLM, \Registry\User\<SID>\... for HKCU.
 *
 * Output layout:
 *   [NTSTATUS openStatus] (4 bytes) -- non-zero = could not open key
 *   [ULONG    count]      (4 bytes) -- number of subkey names that follow
 *   then: null-terminated UTF-16 subkey names packed back-to-back
 *         (each string is the relative subkey name, not a full path)
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

SNIPPET_EXPORT void Run(void* outBuf) {
    NTSTATUS* pStatus = (NTSTATUS*)outBuf;
    ULONG*    pCount  = (ULONG*)((BYTE*)outBuf + 4);
    WCHAR*    pNames  = (WCHAR*)((BYTE*)outBuf + 8);
    ULONG     remaining = SNIPPET_OUTBUF_SIZE - 8;

    UNICODE_STRING keyPath;
    RtlInitUnicodeString(&keyPath,
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall");

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE hKey;
    *pStatus = NtOpenKey(&hKey, KEY_ENUMERATE_SUB_KEYS, &oa);
    if (!NT_SUCCESS(*pStatus)) return;

    BYTE kiBuf[sizeof(KEY_BASIC_INFORMATION) + 256 * sizeof(WCHAR)];
    KEY_BASIC_INFORMATION* ki = (KEY_BASIC_INFORMATION*)kiBuf;
    WCHAR* dst = pNames;

    for (ULONG index = 0; ; index++) {
        ULONG resultLen;
        NTSTATUS s = NtEnumerateKey(hKey, index, KeyBasicInformation,
                                    ki, sizeof(kiBuf), &resultLen);
        if (s == STATUS_NO_MORE_ENTRIES) { *pStatus = STATUS_SUCCESS; break; }
        if (!NT_SUCCESS(s)) { *pStatus = s; break; }

        ULONG nameChars = ki->NameLength / sizeof(WCHAR);
        ULONG needed = (nameChars + 1) * (ULONG)sizeof(WCHAR);
        if (needed > remaining) break;

        memcpy(dst, ki->Name, nameChars * sizeof(WCHAR));
        dst[nameChars] = L'\0';
        dst      += nameChars + 1;
        remaining -= needed;
        (*pCount)++;
    }

    NtClose(hKey);
}
