/*
 * Reads raw bytes from a specific address in the target process's virtual memory.
 * Change READ_ADDR to any virtual address you want to inspect.
 * Change READ_SIZE to the number of bytes to read (max: SNIPPET_OUTBUF_SIZE - 24).
 *
 * Uses NtReadVirtualMemory instead of a plain memcpy so that an invalid or
 * inaccessible address returns a non-zero status rather than crashing.
 *
 * Default: reads 256 bytes of KUSER_SHARED_DATA at 0x7FFE0000 -- this region
 * is always mapped read-only in every process and is a safe test address.
 * Other useful addresses: NtCurrentPeb() for the PEB, any pointer you resolved
 * from proc_modules.cpp base addresses, etc.
 *
 * Output layout:
 *   [NTSTATUS  status]      (4 bytes at offset 0)  -- STATUS_ACCESS_VIOLATION if unreadable
 *   [ULONG     _pad]        (4 bytes at offset 4)
 *   [ULONGLONG address]     (8 bytes at offset 8)  -- the address that was read
 *   [ULONG     bytesCopied] (4 bytes at offset 16) -- actual bytes read
 *   [ULONG     _pad2]       (4 bytes at offset 20)
 *   [raw bytes]             (bytesCopied bytes at offset 24)
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

#define READ_ADDR  ((PVOID)(ULONG_PTR)0x7FFE0000)  // KUSER_SHARED_DATA -- change me
#define READ_SIZE  256                               // bytes to read    -- change me

SNIPPET_EXPORT void Run(void* outBuf) {
    NTSTATUS*  pStatus  = (NTSTATUS*)outBuf;
    ULONG*     pPad     = (ULONG*)((BYTE*)outBuf + 4);
    ULONGLONG* pAddr    = (ULONGLONG*)((BYTE*)outBuf + 8);
    ULONG*     pBytes   = (ULONG*)((BYTE*)outBuf + 16);
    ULONG*     pPad2    = (ULONG*)((BYTE*)outBuf + 20);
    BYTE*      pData    = (BYTE*)outBuf + 24;
    ULONG      maxRead  = SNIPPET_OUTBUF_SIZE - 24;

    *pPad  = 0;
    *pPad2 = 0;
    *pAddr = (ULONGLONG)(ULONG_PTR)READ_ADDR;

    ULONG readSize = READ_SIZE < maxRead ? READ_SIZE : maxRead;
    SIZE_T bytesRead = 0;
    *pStatus = NtReadVirtualMemory(NtCurrentProcess(), READ_ADDR,
                                   pData, readSize, &bytesRead);
    *pBytes = (ULONG)bytesRead;
}
