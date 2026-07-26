/*
 * DllMsgBox!ShowMessageW — manually-mapped variant, fully self-contained.
 *
 * The DLL was placed by XExeAndXDll.InjectDllManualMap, so it has no PEB.Ldr
 * entry — GetModuleHandleA("DllMsgBox.dll") would return NULL and there's no
 * import lib to link against.  SnippetResolveManualExport walks the target's
 * own memory, finds the MEM_PRIVATE MZ region whose export directory Name is
 * "DllMsgBox.dll", then walks its export table for "ShowMessageW".
 *
 * Nothing about this snippet depends on which export is highlighted in the
 * functions list at run time — module name and export name are baked into
 * the source, so loading and calling always does the same thing.
 */
#include "SnippetContract.h"
#include <phnt_windows.h>
#include <phnt.h>
#include "SnippetManualMap.h"   /* resolves manually-mapped exports; needs windows.h */

typedef void (*ShowMessageW_t)(const wchar_t*);

SNIPPET_EXPORT void Run(void* outBuf) {
    (void)outBuf;

    ShowMessageW_t fn = (ShowMessageW_t)SnippetResolveManualExport(
        "DllMsgBox.dll", "ShowMessageW");
    if (!fn) return;   /* module not mapped, or export not found */

    fn(L"Hello from ProcAnalyzer manual-mapped snippet!");
}
