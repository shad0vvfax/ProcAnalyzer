/*
 * Dumps the environment variables of the target process.
 * The raw environment block is a sequence of null-terminated UTF-16 strings in
 * "NAME=VALUE\0" format, terminated by an extra null (double-null at the end).
 *
 * Output layout:
 *   [NTSTATUS status]     (4 bytes) -- non-zero = parameters block was not found
 *   [ULONG    bytesCopied](4 bytes) -- number of valid bytes that follow
 *   [raw UTF-16 env block](bytesCopied bytes)
 *
 * To parse: split on L'\0', stop at empty string (the double-null terminator).
 * Each non-empty string splits on the first '=' into name and value.
 * Max env data returned: SNIPPET_OUTBUF_SIZE - 8 = 65528 bytes (~32764 UTF-16 chars).
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

SNIPPET_EXPORT void Run(void* outBuf) {
    NTSTATUS* pStatus = (NTSTATUS*)outBuf;
    ULONG*    pBytes  = (ULONG*)((BYTE*)outBuf + 4);
    BYTE*     pBlock  = (BYTE*)outBuf + 8;
    ULONG     maxOut  = SNIPPET_OUTBUF_SIZE - 8;

    RTL_USER_PROCESS_PARAMETERS* params = NtCurrentPeb()->ProcessParameters;
    if (!params || !params->Environment) {
        *pStatus = STATUS_NOT_FOUND;
        return;
    }

    // Walk to the double-null terminator to find the block's byte length.
    // Wrapped in __try so a corrupted or truncated environment block (rare
    // but observed in processes touched by unpackers/protectors) fails the
    // snippet cleanly instead of crashing the target on a #PF past the end.
    // params->EnvironmentSize is not always populated by older loaders, so
    // we still walk — the guard just contains the damage.
    WCHAR* env = (WCHAR*)params->Environment;
    __try {
        WCHAR* p = env;
        while (*p) { while (*p) p++; p++; }  // skip each "NAME=VALUE\0"
        ULONG envBytes = (ULONG)((BYTE*)(p + 1) - (BYTE*)env);  // include final null

        ULONG copyLen = envBytes < maxOut ? envBytes : maxOut;
        memcpy(pBlock, env, copyLen);
        *pBytes  = copyLen;
        *pStatus = STATUS_SUCCESS;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *pBytes  = 0;
        *pStatus = STATUS_ACCESS_VIOLATION;
    }
}
