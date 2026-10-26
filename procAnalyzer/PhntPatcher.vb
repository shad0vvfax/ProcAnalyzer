Option Strict On
Option Infer On

Imports System.IO
Imports System.Text

' Keeps the bundled PHNT headers compilable on current Windows SDKs.
'
' Upstream phnt (processhacker/phnt) still asserts the pre-SDK-10.0.28000.0
' layout of KUSER_SHARED_DATA inside ntexapi.h.  Starting with that SDK,
' XSTATE_CONFIGURATION gained a DWORD64 Spare field (and 0x8 alignment
' padding before UserPointerAuthMask), which shifts every KUSER_SHARED_DATA
' field after XState by 0x10 bytes and grows the struct from 0xa80 to 0xa90.
'
' ProcAnalyzer carries a tiny patch that adds a parallel NTDDI_WIN11_BR
' branch to those static_asserts so compilation keeps working against the
' newer SDK.  If an end user restores the bundled PHNT from an upstream
' snapshot (either by hand or via an update script we may add later), the
' patch disappears.  The startup check below detects that and re-applies it
' in place, logging through AppUtils.Log so the operator can see what
' happened in the main debug log.
Public Module PhntPatcher

    Public Enum PatchOutcome
        AlreadyPatched
        Patched
        FileMissing
        AnchorNotFound
        [Error]
    End Enum

    Private Const LogSrc As String = "PhntPatch"

    ' Relative to Application.StartupPath (same convention as the rest of
    ' the Includes tree).
    Private Const PhntRelativePath As String = "Includes\phnt\ntexapi.h"

    ' Marker that tells us the patch has already been applied.  Chosen so
    ' it cannot plausibly show up anywhere else in ntexapi.h.
    Private ReadOnly PatchMarker As String = "KUSER_SHARED_DATA size is incorrect (expected 0xa90)"

    ' Exact anchor as shipped upstream.  The bare #if line appears twice
    ' in ntexapi.h (once for an unrelated typedef at ~L6205, once for the
    ' KUSER_SHARED_DATA asserts at ~L8966), so we pin it with the
    ' preceding XState static_assert line to pick the right one.
    Private ReadOnly Anchor As String =
        "static_assert(FIELD_OFFSET(KUSER_SHARED_DATA, XState)                               == 0x3d8, ""KUSER_SHARED_DATA.XState offset is incorrect"");" & vbCrLf &
        "#if !defined(NTDDI_WIN10_FE) || (NTDDI_VERSION < NTDDI_WIN10_FE)"

    ' Replacement block.  The original anchor's #if becomes the final
    ' #elif, so every pre-existing branch below it keeps working
    ' untouched.  The XState static_assert from the anchor is preserved
    ' verbatim at the top.
    Private ReadOnly PatchBlock As String = String.Join(vbCrLf, New String() {
        "static_assert(FIELD_OFFSET(KUSER_SHARED_DATA, XState)                               == 0x3d8, ""KUSER_SHARED_DATA.XState offset is incorrect"");",
        "#if defined(NTDDI_WIN11_BR)",
        "// SDK 10.0.28000.0+ added DWORD64 Spare to XSTATE_CONFIGURATION, growing it from 0x348 to 0x358",
        "// bytes. That shifts every subsequent KUSER_SHARED_DATA field by 0x10 (0x8 raw + 0x8 alignment",
        "// padding before UserPointerAuthMask). These offsets were verified analytically against the",
        "// SDK 10.0.28000.0 winnt.h XSTATE_CONFIGURATION definition; the NTDDI_WIN11_BR macro is used",
        "// as a compile-time proxy for ""compiled against SDK 10.0.28000.0 or later.""",
        "static_assert(FIELD_OFFSET(KUSER_SHARED_DATA, FeatureConfigurationChangeStamp)      == 0x730, ""KUSER_SHARED_DATA.FeatureConfigurationChangeStamp offset is incorrect"");",
        "static_assert(FIELD_OFFSET(KUSER_SHARED_DATA, UserPointerAuthMask)                  == 0x740, ""KUSER_SHARED_DATA.UserPointerAuthMask offset is incorrect"");",
        "#if defined(_ARM64_)",
        "static_assert(FIELD_OFFSET(KUSER_SHARED_DATA, XStateArm64)                          == 0x748, ""KUSER_SHARED_DATA.XStateArm64 offset is incorrect"");",
        "#else",
        "static_assert(FIELD_OFFSET(KUSER_SHARED_DATA, Reserved10)                           == 0x748, ""KUSER_SHARED_DATA.Reserved10 offset is incorrect"");",
        "#endif",
        "#if !defined(WINDOWS_IGNORE_PACKING_MISMATCH)",
        "static_assert(sizeof(KUSER_SHARED_DATA)                                             == 0xa90, ""KUSER_SHARED_DATA size is incorrect (expected 0xa90)"");",
        "#endif",
        "#elif !defined(NTDDI_WIN10_FE) || (NTDDI_VERSION < NTDDI_WIN10_FE)"
    })

    ' Startup entry point.  Safe to call from Form_Load — never throws,
    ' every failure path just logs and returns so the app still comes up
    ' if the file is missing, read-only, or has been reshaped by upstream
    ' in a way we no longer recognise.
    Public Function EnsurePatched() As PatchOutcome
        Try
            Dim targetPath = Path.Combine(Application.StartupPath, PhntRelativePath)

            If Not File.Exists(targetPath) Then
                AppUtils.Log(LogSrc, "ntexapi.h not found at " & targetPath & " — skipping.")
                Return PatchOutcome.FileMissing
            End If

            Dim original As String = File.ReadAllText(targetPath, Encoding.UTF8)

            If original.Contains(PatchMarker) Then
                AppUtils.Log(LogSrc, "ntexapi.h already patched (NTDDI_WIN11_BR branch present).")
                Return PatchOutcome.AlreadyPatched
            End If

            Dim anchorIndex = original.IndexOf(Anchor, StringComparison.Ordinal)
            If anchorIndex < 0 Then
                AppUtils.Log(LogSrc,
                             "Anchor line not found in ntexapi.h — upstream may have reshaped the " &
                             "KUSER_SHARED_DATA static_asserts.  Patch not applied; please update " &
                             "PhntPatcher.vb.")
                Return PatchOutcome.AnchorNotFound
            End If

            ' One-shot replace of the original anchor with the full patch
            ' block (which ends with the anchor rewritten as #elif).
            Dim patched = original.Substring(0, anchorIndex) &
                          PatchBlock &
                          original.Substring(anchorIndex + Anchor.Length)

            ' Save a one-time backup next to the file so the user can
            ' diff / revert if they want to.  We never overwrite an
            ' existing backup — the first one is always the pristine
            ' upstream copy.
            Dim backup = targetPath & ".orig"
            If Not File.Exists(backup) Then
                Try
                    File.Copy(targetPath, backup)
                    AppUtils.Log(LogSrc, "Saved original to " & backup)
                Catch exBackup As Exception
                    AppUtils.Log(LogSrc, "Could not write backup: " & exBackup.Message)
                End Try
            End If

            File.WriteAllText(targetPath, patched, New UTF8Encoding(False))
            AppUtils.Log(LogSrc,
                         "Applied NTDDI_WIN11_BR patch to ntexapi.h (" &
                         (patched.Length - original.Length).ToString() & " bytes added).")
            Return PatchOutcome.Patched

        Catch ex As Exception
            AppUtils.Log(LogSrc, "Patch check failed: " & ex.Message)
            Return PatchOutcome.Error
        End Try
    End Function

End Module
