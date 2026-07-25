/*
 * DllMsgBox!ShowMessageW — void ShowMessageW(const wchar_t* message)
 * Resolves the export at runtime from the already-loaded DllMsgBox.dll.
 * Inject the DLL first, then run this snippet.
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef void (*ShowMessageW_t)(const wchar_t*);

SNIPPET_EXPORT void Run(void* outBuf) {
    (void)outBuf;

    ShowMessageW_t fn = (ShowMessageW_t)GetProcAddress(
        GetModuleHandleA("DllMsgBox.dll"), "ShowMessageW");

    if (!fn) return;

    fn(L"Hello from ProcAnalyzer snippet!");
}