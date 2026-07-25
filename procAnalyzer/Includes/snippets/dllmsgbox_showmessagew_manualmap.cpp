/*
 * DllMsgBox!ShowMessageW — manual-mapped variant.
 *
 * Companion to dllmsgbox_showmessagew.cpp: same DLL, same export, but the DLL
 * was injected via manual mapping and is NOT in the target's
 * loader module list.  GetModuleHandleA("DllMsgBox.dll") returns NULL and
 * GetProcAddress can never find the export — the loader has no record of it.
 *
 * The host solves this for you: pick the manual-mapped row (red text) in the
 * module list, "View Exported Functions", right-click your export, "Build
 * Call Snippet".  The build pipeline resolves the export's remote VA
 * (remoteBase + exportRva) and passes it as this snippet's second argument;
 * we cast that pointer to a typed function pointer and invoke it directly.
 *
 * The export is void (no return value, no output params), so the Result
 * struct and outBuf are unused — Run() has an outBuf too, this just doesn't
 * write to it.
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>

typedef void (*ShowMessageW_t)(const wchar_t*);

SNIPPET_EXPORT void RunTargetPtr(void* outBuf, void* targetAddr) {
    (void)outBuf;

    ShowMessageW_t fn = (ShowMessageW_t)targetAddr;
    fn(L"Hello from ProcAnalyzer manual-mapped snippet!");
}
