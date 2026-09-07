/*
 * Dumps the target process's active mitigation policies via
 * GetProcessMitigationPolicy.  The snippet runs INSIDE the injected target,
 * so GetCurrentProcess() (pseudo-handle -1) queries the target's own
 * mitigations without needing to reopen with PROCESS_QUERY_INFORMATION —
 * the pseudo-handle carries full rights unconditionally.
 *
 * Use case: when snippet injection fails ("LoadLibraryW returned NULL" or
 * similar), run this on a target that DOES accept injection but has similar
 * mitigations turned on, or on the specific target once you've gotten a
 * snippet in through some other path (manual map, thread hijack).  The
 * output identifies which mitigation is likely responsible:
 *   - ProcessSignaturePolicy.MicrosoftSignedOnly (bit 0)   → CIG blocks unsigned DLLs
 *   - ProcessDynamicCodePolicy.ProhibitDynamicCode (bit 0) → ACG blocks non-image RWX
 *   - ProcessImageLoadPolicy.NoRemoteImages (bit 0)        → blocks DLLs on non-local paths
 *   - ProcessImageLoadPolicy.NoLowMandatoryLabelImages     → blocks DLLs from low-IL paths
 *
 * Note the inherent chicken-and-egg: if the target has MicrosoftSignedOnly
 * set, THIS snippet won't load either, since it isn't Microsoft-signed.
 * That itself is the diagnostic — a failed load on a target whose sibling
 * (same product, same policies) reports MicrosoftSignedOnly = 1 tells you
 * the answer without ever needing to reach the snippet.
 *
 * Output layout — Result:
 *   count       : number of policies queried (fixed = ARRAYSIZE(kPolicies))
 *   _pad        : alignment padding (ignored)
 *   entries[]   : one MitigationEntry per policy, indexed 0..count-1
 *     policyId  : PROCESS_MITIGATION_POLICY enum value (see winnt.h)
 *     queryOk   : 1 = GetProcessMitigationPolicy succeeded, 0 = failed
 *     lastError : Win32 error captured when queryOk = 0, else 0
 *     flags     : raw Flags DWORD from the policy struct (bit meanings
 *                 depend on policyId — see PROCESS_MITIGATION_*_POLICY
 *                 unions in winnt.h)
 */
#include "SnippetContract.h"
#include <phnt_windows.h>

typedef struct {
    ULONG policyId;
    ULONG queryOk;
    ULONG lastError;
    ULONG flags;
} MitigationEntry;

/* Per-policy struct sizes.  Most policies are a single DWORD Flags field
 * (size 4).  DEP has an additional BOOLEAN Permanent (size 8 with padding).
 * PayloadRestriction carries three extra DWORDs (size 16).  Passing the
 * exact per-policy size keeps the API from returning ERROR_INSUFFICIENT_BUFFER
 * while still letting us capture only the first Flags DWORD into the entry
 * (which is what every "is this mitigation on?" question actually needs).
 */
typedef struct {
    ULONG id;
    ULONG size;
} PolicyDef;

/* File-scope so the Result struct's entries[] can be sized from it —
 * adding or removing a policy only requires editing this one array. */
static const PolicyDef kPolicies[] = {
    { 0,  8  },  /* ProcessDEPPolicy                     */
    { 1,  4  },  /* ProcessASLRPolicy                    */
    { 2,  4  },  /* ProcessDynamicCodePolicy       (ACG) */
    { 3,  4  },  /* ProcessStrictHandleCheckPolicy       */
    { 4,  4  },  /* ProcessSystemCallDisablePolicy       */
    { 6,  4  },  /* ProcessExtensionPointDisablePolicy   */
    { 7,  4  },  /* ProcessControlFlowGuardPolicy  (CFG) */
    { 8,  4  },  /* ProcessSignaturePolicy         (CIG) */
    { 9,  4  },  /* ProcessFontDisablePolicy             */
    { 10, 4  },  /* ProcessImageLoadPolicy               */
    { 11, 4  },  /* ProcessSystemCallFilterPolicy        */
    { 12, 16 },  /* ProcessPayloadRestrictionPolicy      */
    { 13, 4  },  /* ProcessChildProcessPolicy            */
    { 14, 4  },  /* ProcessSideChannelIsolationPolicy    */
    { 15, 4  },  /* ProcessUserShadowStackPolicy   (CET) */
    { 16, 4  },  /* ProcessRedirectionTrustPolicy        */
};
#define POLICY_COUNT (sizeof(kPolicies) / sizeof(kPolicies[0]))

typedef struct {
    ULONG           count;
    ULONG           _pad;
    MitigationEntry entries[POLICY_COUNT];   /* auto-sized from kPolicies */
} Result;
SNIPPET_ASSERT_FITS(Result);

typedef BOOL (WINAPI *pfnGetProcessMitigationPolicy)(
    HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);

SNIPPET_EXPORT void Run(void* outBuf) {
    Result* r = (Result*)outBuf;
    r->count = 0;

    HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
    if (!hk32) return;

    pfnGetProcessMitigationPolicy pGetPMP =
        (pfnGetProcessMitigationPolicy)GetProcAddress(hk32, "GetProcessMitigationPolicy");
    if (!pGetPMP) return;

    const ULONG nPolicies = (ULONG)POLICY_COUNT;

    HANDLE hProc = GetCurrentProcess();

    for (ULONG i = 0; i < nPolicies; ++i) {
        MitigationEntry* e = &r->entries[i];
        e->policyId  = kPolicies[i].id;
        e->queryOk   = 0;
        e->lastError = 0;
        e->flags     = 0;

        /* 16 bytes is the largest struct we query (PayloadRestriction);
         * passing per-policy .size lets smaller policies succeed while the
         * bigger ones don't overflow the API's own bounds check. */
        BYTE buf[16] = { 0 };
        SetLastError(0);
        BOOL ok = pGetPMP(hProc,
                          (PROCESS_MITIGATION_POLICY)kPolicies[i].id,
                          buf, kPolicies[i].size);
        if (ok) {
            e->queryOk = 1;
            e->flags   = *(DWORD*)buf;
        } else {
            e->lastError = GetLastError();
        }
    }
    r->count = nPolicies;
}
