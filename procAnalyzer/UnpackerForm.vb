Option Strict On
Option Infer On

Imports System.Drawing
Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Windows.Forms
Imports ScintillaNET

' UnpackerForm — driver UI for Unpacker.vb.
'
' Recommended workflow (one-click path):
'   1. Attach & Enumerate → pick module → click Auto-Unpack.
'      Auto-Unpack combines Arm + Auto-catch OEP + auto-dump, so a single
'      click covers the whole flow.  OEP catch auto-populates the RVA field
'      and (with Auto-dump on) writes the memory-aligned PE + rebuilds
'      imports the moment the target hits OEP.
'
' Manual workflow (individual buttons, order-dependent):
'   1. Attach & Enumerate — mandatory first step (opens the process handle
'      and subscribes to the DebugSession so target-exit / debugger-detach
'      auto-clear this form's state).
'   2. Pick a module in the loaded-modules list — required for every button
'      below.  Section list refreshes to show entropy per section; the
'      highest-entropy row is auto-selected as the packer-source guess.
'   3. Arm section-jump watcher (needs step 1+2).  Puts PAGE_GUARD on the
'      picked section or its inverse.  Requires a debugger already attached
'      to the target — the form checks this before arming, since without a
'      debugger the first guard-page hit kills the target.
'   4. Auto-catch OEP (needs step 1+2, layers cleanly on top of step 3).
'      Hooks NtProtectVirtualMemory; both mechanisms feed the same OEP
'      callback, so whichever converges first wins.
'   5. Re-arm range (needs step 3, only useful while armed).  Re-applies
'      PAGE_GUARD to pages the packer's decompression pass stripped off;
'      click once the target has gone quiet.
'   6. HW BP at OEP RVA (needs step 1+2 + typed RVA).  Advanced override
'      when the analyst already knows the OEP from prior analysis.
'   7. Dump (needs step 1+2 + output path).  Reads mapped memory into a
'      PE file.  If Auto-catch OEP or the section-jump watcher already
'      fired, _txtOepRva is pre-populated with the caught RVA.
'   8. Disarm (needs step 3).  Clears PAGE_GUARD and restores the
'      debugger's default guard-page behavior.
'
' Detach detection: on target-exit / debugger-detach the form auto-clears
' its state (Arm, HW BPs, handle) and logs [SESSION-END].  Buttons check
' target liveness via GetExitCodeProcess before operating, so a stale
' zombie handle produces a clear error rather than a silent no-op.
'
' Built as pure code — no Designer / .resx — matching StolenHandlesForm's
' pattern.  The rest of the app can stay in Designer-driven forms; this one
' is small enough that the extra files aren't worth the noise.
Public Class UnpackerForm
    Inherits Form

    ' Handle we OpenProcess ourselves.  Kept for the lifetime of the form
    ' so arm/dump/disarm all operate on the same session; closed on form
    ' close so we don't leak.  Nothing means "no target attached".
    Private _hProcess As IntPtr = IntPtr.Zero
    Private _pid As UInteger = 0UI
    Private _modules As New List(Of Unpacker.LoadedModule)()
    Private _activeArm As Unpacker.SectionJumpArm = Nothing

    ' UI (allocated in New)
    Private ReadOnly _txtPid As TextBox
    Private ReadOnly _btnAttach As Button
    Private ReadOnly _lstModules As ListBox
    Private ReadOnly _lstSections As ListBox
    Private ReadOnly _txtOepRva As TextBox
    Private ReadOnly _chkRebuildImports As CheckBox
    Private ReadOnly _chkZeroImportDirs As CheckBox
    Private ReadOnly _txtOutputPath As TextBox
    Private ReadOnly _btnBrowse As Button
    Private ReadOnly _btnDump As Button
    Private ReadOnly _btnArm As Button
    Private ReadOnly _btnDisarm As Button
    Private ReadOnly _cmbArmScope As ComboBox
    Private ReadOnly _chkExecuteOnly As CheckBox
    Private ReadOnly _btnReArm As Button
    Private ReadOnly _btnAutoOep As Button
    Private ReadOnly _btnHwBpOep As Button
    Private ReadOnly _btnAutoUnpack As Button
    Private ReadOnly _chkAutoDumpOnOep As CheckBox
    Private ReadOnly _hitCountTimer As Timer
    Private ReadOnly _btnRebuildOnly As Button
    Private _autoOepArm As Unpacker.AutoOepArm = Nothing
    ' Latched by whichever OEP-detection mechanism fires first; guards
    ' auto-dump against re-firing (execute BPs can hit again if the OS
    ' schedules the same thread through the entry a second time).
    Private _oepCaught As Boolean = False
    ' Set when the caller kicked off Auto-Unpack — controls whether an
    ' OEP catch triggers the dump automatically.
    Private _autoDumpArmed As Boolean = False
    ' DebugSession we're currently subscribed to for guard-page OEP catches
    ' from the section-jump watcher path.  Tracked so we can unhook cleanly.
    Private _subscribedSession As DebugSession = Nothing
    ' True while _txtOutputPath still holds a value this form filled in.
    ' Flipped to False the moment the user types or Browses, so their choice
    ' is preserved across module re-picks; flipped back to True whenever we
    ' auto-fill from a module selection.
    Private _outputPathIsAutoFilled As Boolean = False
    ' Set while we're writing to _txtOutputPath from code, so the
    ' TextChanged handler doesn't mistake our own auto-fill for a
    ' user edit.
    Private _suppressPathChange As Boolean = False
    Private ReadOnly _txtLog As Scintilla
    Private ReadOnly _lblStatus As Label

    Public Sub New(Optional presetPid As UInteger = 0UI)
        Me.Text = "Unpacker"
        Me.StartPosition = FormStartPosition.CenterParent
        Me.MinimumSize = New Size(900, 660)
        Me.Size = New Size(980, 720)

        Const P As Integer = 10
        Const RowH As Integer = 28
        Dim y As Integer = P

        Dim lblPid = MakeLabel("Target PID:", P, y + 4)
        _txtPid = New TextBox() With {.Left = P + 110, .Top = y, .Width = 100}
        _btnAttach = New Button() With {.Text = "Attach && Enumerate", .Left = _txtPid.Right + 10, .Top = y - 2, .Width = 190}
        AddHandler _btnAttach.Click, AddressOf OnAttachClick
        Me.Controls.AddRange({lblPid, _txtPid, _btnAttach})
        If presetPid <> 0UI Then
            _txtPid.Text = presetPid.ToString()
            ' Auto-attach: when opened from the debugger's Unpacker button
            ' the PID is already known and re-typing it is friction.  Fire
            ' after Shown so the form is fully painted before the (fast but
            ' non-trivial) module enumeration runs.
            AddHandler Me.Shown, Sub(sender, e) OnAttachClick(Nothing, Nothing)
        End If

        y += RowH + P

        Dim lblMods = MakeLabel("Loaded modules (pick the one to dump):", P, y)
        Me.Controls.Add(lblMods)
        y += 20
        _lstModules = New ListBox() With {
            .Left = P, .Top = y, .Width = 420, .Height = 180,
            .Font = New Font("Consolas", 9F)
        }
        AddHandler _lstModules.SelectedIndexChanged, AddressOf OnModuleSelected
        Me.Controls.Add(_lstModules)

        Dim lblSecs = MakeLabel("Sections (highest-entropy row is the packer-source guess):",
                                _lstModules.Right + P, y - 20)
        Me.Controls.Add(lblSecs)
        _lstSections = New ListBox() With {
            .Left = _lstModules.Right + P, .Top = y,
            .Width = Me.ClientSize.Width - _lstModules.Right - 2 * P, .Height = 180,
            .Font = New Font("Consolas", 9F),
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        Me.Controls.Add(_lstSections)

        y += 190

        Dim lblOep = MakeLabel("OEP RVA (hex, empty = keep header EP):", P, y + 4)
        _txtOepRva = New TextBox() With {.Left = P + 300, .Top = y, .Width = 120}
        Me.Controls.AddRange({lblOep, _txtOepRva})

        y += RowH + P

        Dim lblScope = MakeLabel("Arm scope:", P, y + 4)
        Me.Controls.Add(lblScope)

        ' Buttons are right-anchored so they never clip regardless of form
        ' width; positioned from the right edge inward.  The scope combo
        ' fills whatever horizontal space is left in the middle and also
        ' right-anchors so it grows with the form.  Re-arm button is wider
        ' than its base text to accommodate the live " (N R/W hits so far)"
        ' suffix the timer appends while a watcher is armed.
        Const BtnArmW As Integer = 210
        Const BtnDisW As Integer = 80
        Const BtnRearmW As Integer = 260
        Const BtnGap As Integer = 6

        ' Uniform button height across every OEP action row + the terminal
        ' Dump/Rebuild row, so the layout doesn't look scattered.
        Const BtnH As Integer = 28

        _btnReArm = New Button() With {
            .Text = "Re-arm range", .Top = y - 2, .Width = BtnRearmW, .Height = BtnH,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }
        _btnReArm.Left = Me.ClientSize.Width - P - BtnRearmW
        AddHandler _btnReArm.Click, AddressOf OnReArmClick

        _btnDisarm = New Button() With {
            .Text = "Disarm", .Top = y - 2, .Width = BtnDisW, .Height = BtnH,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }
        _btnDisarm.Left = _btnReArm.Left - BtnGap - BtnDisW
        AddHandler _btnDisarm.Click, AddressOf OnDisarmClick

        _btnArm = New Button() With {
            .Text = "Arm section-jump watcher", .Top = y - 2, .Width = BtnArmW, .Height = BtnH,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }
        _btnArm.Left = _btnDisarm.Left - BtnGap - BtnArmW
        AddHandler _btnArm.Click, AddressOf OnArmClick

        _cmbArmScope = New ComboBox() With {
            .Left = P + 90, .Top = y,
            .Width = _btnArm.Left - (P + 90) - 12,
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        _cmbArmScope.Items.Add("Only the selected section (recommended)")
        _cmbArmScope.Items.Add("All sections except packer-source (noisy)")
        _cmbArmScope.SelectedIndex = 0
        Me.Controls.AddRange({_cmbArmScope, _btnArm, _btnDisarm, _btnReArm})

        y += RowH + P

        ' HW-BP-based OEP catchers, sitting directly under the section-jump
        ' watcher row so all the OEP-related actions read as one visual
        ' cluster.  Auto = hook NtProtectVirtualMemory and watch for code-
        ' friendly protect calls; HW BP on RVA = set an execute BP on a
        ' specific address the analyst already suspects.  Both use the same
        ' underlying HardwareBreakpointManager (max 4 slots — clearing on
        ' disarm keeps that budget tidy).
        _btnAutoOep = New Button() With {
            .Text = "Auto-catch OEP (VirtualProtect hook)",
            .Left = P, .Top = y, .Width = 320, .Height = BtnH
        }
        AddHandler _btnAutoOep.Click, AddressOf OnAutoOepClick
        _btnHwBpOep = New Button() With {
            .Text = "HW BP at OEP RVA",
            .Left = _btnAutoOep.Right + 6, .Top = y, .Width = 180, .Height = BtnH
        }
        AddHandler _btnHwBpOep.Click, AddressOf OnHwBpOepClick
        Me.Controls.AddRange({_btnAutoOep, _btnHwBpOep})

        y += RowH + P

        ' One-click "do everything": arm section-jump watcher on the selected
        ' section, arm the NtProtectVM auto-catch, and turn on Auto-dump so
        ' the first OEP catch triggers Dump + Rebuild automatically.  Both
        ' detection paths auto-populate the OEP RVA field regardless of
        ' whether the user reached them via this button or the individual
        ' arms — the wiring lives in the callback, not here.
        _btnAutoUnpack = New Button() With {
            .Text = "Auto-Unpack (arm + wait + dump)",
            .Left = P, .Top = y, .Width = 300, .Height = BtnH,
            .BackColor = Color.FromArgb(220, 245, 220)
        }
        AddHandler _btnAutoUnpack.Click, AddressOf OnAutoUnpackClick

        _chkAutoDumpOnOep = New CheckBox() With {
            .Text = "Auto-dump && rebuild when OEP is caught",
            .Left = _btnAutoUnpack.Right + 10, .Top = y + 5, .Width = 320, .Checked = True
        }
        Me.Controls.AddRange({_btnAutoUnpack, _chkAutoDumpOnOep})

        y += RowH + P

        _chkRebuildImports = New CheckBox() With {
            .Text = "Rebuild imports after dump (recommended)",
            .Left = P, .Top = y, .Width = 380, .Checked = True
        }
        _chkZeroImportDirs = New CheckBox() With {
            .Text = "Zero IMPORT/IAT directories in dump header",
            .Left = _chkRebuildImports.Right + 10, .Top = y, .Width = 340, .Checked = True
        }
        Me.Controls.AddRange({_chkRebuildImports, _chkZeroImportDirs})

        y += RowH

        _chkExecuteOnly = New CheckBox() With {
            .Text = "Filter guard-page hits: only stop on execute (silences packer decompression noise)",
            .Left = P, .Top = y, .Width = Me.ClientSize.Width - 2 * P, .Checked = True,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        AddHandler _chkExecuteOnly.CheckedChanged, AddressOf OnExecuteOnlyChanged
        Me.Controls.Add(_chkExecuteOnly)

        y += RowH + P

        Dim lblOut = MakeLabel("Output file:", P, y + 4)
        _txtOutputPath = New TextBox() With {
            .Left = P + 90, .Top = y, .Width = Me.ClientSize.Width - P - 90 - 100 - P,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        _btnBrowse = New Button() With {.Text = "Browse...", .Left = Me.ClientSize.Width - P - 90, .Top = y - 2, .Width = 90, .Height = BtnH, .Anchor = AnchorStyles.Top Or AnchorStyles.Right}
        AddHandler _btnBrowse.Click, AddressOf OnBrowseClick
        ' Any user-driven change to the path counts as "they meant it" — stop
        ' auto-overwriting on module re-picks after that.  Handler is not
        ' wired for auto-fills; we suppress it there via _suppressPathChange.
        AddHandler _txtOutputPath.TextChanged, AddressOf OnOutputPathChanged
        Me.Controls.AddRange({lblOut, _txtOutputPath, _btnBrowse})

        y += RowH + P

        _btnDump = New Button() With {.Text = "Dump", .Left = P, .Top = y, .Width = 140, .Height = BtnH}
        AddHandler _btnDump.Click, AddressOf OnDumpClick
        _btnRebuildOnly = New Button() With {.Text = "Rebuild imports only", .Left = _btnDump.Right + 8, .Top = y, .Width = 180, .Height = BtnH}
        AddHandler _btnRebuildOnly.Click, AddressOf OnRebuildOnlyClick
        Me.Controls.AddRange({_btnDump, _btnRebuildOnly})

        y += 40

        ' AutoSize on both axes so long multi-line status text doesn't get
        ' clipped by the label's default single-line height.  MaximumSize
        ' caps width so it wraps within the form; MinimumSize keeps the log
        ' pane below it from creeping up when the status is short.
        _lblStatus = New Label() With {
            .Left = P, .Top = y,
            .AutoSize = True,
            .MaximumSize = New Size(Me.ClientSize.Width - 2 * P, 0),
            .MinimumSize = New Size(0, 40),
            .Text = "Idle.",
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        Me.Controls.Add(_lblStatus)
        y += 50

        _txtLog = CodeEditor.CreateLogView()
        _txtLog.Dock = DockStyle.None
        _txtLog.Left = P
        _txtLog.Top = y
        _txtLog.Width = Me.ClientSize.Width - 2 * P
        _txtLog.Height = Me.ClientSize.Height - y - P
        _txtLog.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        Me.Controls.Add(_txtLog)

        ' Poll the DebugSession's filtered-hit counter so the user sees a
        ' live "N R/W hits absorbed" number and can tell whether the target
        ' is still churning through decompression vs. gone quiet (the cue
        ' for when it's time to click Re-arm range).  Only runs while a
        ' watcher is armed — started in OnArmClick, stopped in OnDisarmClick.
        _hitCountTimer = New Timer() With {.Interval = 500}
        AddHandler _hitCountTimer.Tick, AddressOf OnHitCountTick

        ' Track the form width so the status label's wrap width grows when
        ' the user resizes larger (MaximumSize is set once at construction).
        AddHandler Me.Resize, AddressOf OnFormResizeSyncStatusWrap

        AddHandler Me.FormClosed, Sub(sender, e)
                                      _hitCountTimer.Stop()
                                      _hitCountTimer.Dispose()
                                      DetachTarget()
                                  End Sub
    End Sub

    Private Function MakeLabel(text As String, left As Integer, top As Integer) As Label
        Return New Label() With {.Text = text, .Left = left, .Top = top, .AutoSize = True}
    End Function

    ' ── Handle-management ────────────────────────────────────────────────────

    ' Only the rights the unpacker actually exercises:
    '   VM_READ         → ReadProcessMemory (dump + IAT scan)
    '   QUERY_INFORMATION → VirtualQueryEx (page protection lookups)
    '   VM_OPERATION    → VirtualProtectEx (arm/disarm/re-arm PAGE_GUARD)
    ' Asking for PROCESS_ALL_ACCESS previously blocked non-admin sessions
    ' against targets we could otherwise legitimately open.
    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
    Private Const PROCESS_VM_OPERATION As UInteger = &H8UI
    Private Const PROCESS_UNPACK_ACCESS As UInteger =
        PROCESS_VM_READ Or PROCESS_QUERY_INFORMATION Or PROCESS_VM_OPERATION

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function OpenProcess(dwDesiredAccess As UInteger,
                                          bInheritHandle As Boolean,
                                          dwProcessId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function CloseHandle(hObject As IntPtr) As Boolean
    End Function

    ' Used to gate the Arm button.  Without a debugger attached to the target,
    ' the first guard-page hit falls through to the target's SEH and kills
    ' the process.  Better to catch the misconfiguration up-front than to
    ' crash the analyst's target on the first click.
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function CheckRemoteDebuggerPresent(hProcess As IntPtr,
                                                        ByRef pbDebuggerPresent As Boolean) As Boolean
    End Function

    ' Verifies the target is still alive.  Windows keeps the handle valid
    ' after the process exits, so `_hProcess != Zero` alone doesn't prove
    ' liveness — GetExitCodeProcess returning STILL_ACTIVE (259) is the
    ' real check.  If the API itself fails, we assume the worst (dead).
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function GetExitCodeProcess(hProcess As IntPtr,
                                                 ByRef lpExitCode As UInteger) As Boolean
    End Function
    Private Const STILL_ACTIVE As UInteger = 259UI

    Private Function IsTargetAlive() As Boolean
        If _hProcess = IntPtr.Zero Then Return False
        Dim code As UInteger = 0UI
        If Not GetExitCodeProcess(_hProcess, code) Then Return False
        Return code = STILL_ACTIVE
    End Function

    Private Sub DetachTarget()
        If _activeArm IsNot Nothing AndAlso _hProcess <> IntPtr.Zero Then
            Try
                Unpacker.DisarmSectionJumpWatcher(_hProcess, _activeArm)
            Catch
            End Try
            _activeArm = Nothing
        End If
        UnsubscribeFromDebugSession()
        _autoDumpArmed = False
        _oepCaught = False
        ' Timer only runs during an active arm — stop it here so a subsequent
        ' Attach starts cold (OnArmClick restarts it when needed).
        If _hitCountTimer IsNot Nothing AndAlso _hitCountTimer.Enabled Then
            _hitCountTimer.Stop()
        End If
        If _btnReArm IsNot Nothing Then _btnReArm.Text = "Re-arm range"
        ' Always restore the debugger's default guard-page behavior on the
        ' way out — if this form set it to ExecuteOnly while armed, leaving
        ' it that way would silently swallow legitimate guard-page stops
        ' after the form closes.
        ApplyGuardFilter(DebugSession.GuardPageFilterMode.SurfaceAll)
        SetReArmRange(IntPtr.Zero, IntPtr.Zero)
        ' Clear any HW BPs we placed via Auto-OEP or the manual HW-BP-at-OEP
        ' button — the 4-slot budget is shared with the rest of the debugger,
        ' and leaking stale BPs would eat into that on the next unpack.
        If _pid <> 0UI Then
            Dim s = DebugSession.TryGetForPid(_pid)
            If s IsNot Nothing AndAlso s.HwBreakpoints IsNot Nothing Then
                Try
                    If _autoOepArm IsNot Nothing Then
                        If _autoOepArm.NtProtectAddr <> IntPtr.Zero Then s.HwBreakpoints.Clear(_autoOepArm.NtProtectAddr)
                        If _autoOepArm.CurrentCandidate <> IntPtr.Zero Then s.HwBreakpoints.Clear(_autoOepArm.CurrentCandidate)
                    End If
                    ' User HW BPs use the "unpacker:user-oep" label — walk the
                    ' active list and clear anything we labelled.  Leaves BPs
                    ' set by other subsystems (Set BP… on hw path, etc.) alone.
                    For Each bp In s.HwBreakpoints.Breakpoints.ToList()
                        If bp.Label = "unpacker:user-oep" OrElse
                           bp.Label = "unpacker:ntprotect" OrElse
                           bp.Label = "unpacker:oep-candidate" Then
                            s.HwBreakpoints.Clear(bp.Address)
                        End If
                    Next
                Catch
                End Try
            End If
        End If
        _autoOepArm = Nothing
        If _hProcess <> IntPtr.Zero Then
            CloseHandle(_hProcess)
            _hProcess = IntPtr.Zero
        End If
    End Sub

    ' Push the requested filter mode onto whichever live DebugSession is
    ' driving our PID (there may be none — the user might have attached via
    ' some other mechanism or not at all).  Returns True if a session was
    ' found and updated so callers can surface a friendly warning when it
    ' can't be applied.
    Private Function ApplyGuardFilter(mode As DebugSession.GuardPageFilterMode) As Boolean
        If _pid = 0UI Then Return False
        Dim s = DebugSession.TryGetForPid(_pid)
        If s Is Nothing Then Return False
        s.GuardPageFilter = mode
        Return True
    End Function

    ' Declare (or clear, if base=Zero) the address range in which the
    ' DebugSession should re-arm PAGE_GUARD on filtered R/W hits.  Scope is
    ' the target module — anything outside (stack, heap, other modules)
    ' is left to Windows's own guard-page semantics.
    Private Sub SetReArmRange(base_ As IntPtr, endAddrExclusive As IntPtr)
        If _pid = 0UI Then Return
        Dim s = DebugSession.TryGetForPid(_pid)
        If s Is Nothing Then Return
        If base_ = IntPtr.Zero Then
            s.ClearGuardPageReArmRange()
        Else
            s.SetGuardPageReArmRange(base_, endAddrExclusive)
        End If
    End Sub

    Private Sub OnExecuteOnlyChanged(sender As Object, e As EventArgs)
        ' Only push the change if a watcher is currently armed — otherwise
        ' toggling the filter would surprise-mutate the debugger's behavior
        ' when nothing this form did put it in a filtered state to begin with.
        If _activeArm Is Nothing Then Return
        Dim mode = If(_chkExecuteOnly.Checked,
                       DebugSession.GuardPageFilterMode.SurfaceExecuteOnly,
                       DebugSession.GuardPageFilterMode.SurfaceAll)
        If Not ApplyGuardFilter(mode) Then
            SetStatus("Filter change ignored — no active debug session for this PID.")
        Else
            SetStatus($"Guard-page filter: {mode}")
        End If
    End Sub

    ' ── Handlers ─────────────────────────────────────────────────────────────

    Private Sub OnAttachClick(sender As Object, e As EventArgs)
        DetachTarget()
        Dim pidText = _txtPid.Text.Trim()
        Dim pid As UInteger = 0UI
        If Not UInteger.TryParse(pidText, pid) OrElse pid = 0UI Then
            SetStatus("Enter a valid PID first.")
            Return
        End If
        _hProcess = OpenProcess(PROCESS_UNPACK_ACCESS, False, pid)
        If _hProcess = IntPtr.Zero Then
            SetStatus($"OpenProcess({pid}) failed (err {Marshal.GetLastWin32Error()}) — try Run as Administrator.")
            Return
        End If
        _pid = pid
        _modules = Unpacker.EnumerateLoadedModules(pid)
        _lstModules.Items.Clear()
        For Each m In _modules
            _lstModules.Items.Add($"0x{m.BaseAddress.ToInt64():X16}  {m.Size,10:X}  {m.ShortName}")
        Next
        If _lstModules.Items.Count > 0 Then _lstModules.SelectedIndex = 0
        ' Subscribe now (not only on Arm) so we hear Detached / ExitedByTarget
        ' as soon as they happen — no more silent zombie-handle behavior.
        SubscribeToDebugSession()
        SetStatus($"Attached to PID {pid}, enumerated {_modules.Count} module(s).")
        Log($"Attached to PID {pid}, {_modules.Count} loaded module(s).")
    End Sub

    Private Sub OnModuleSelected(sender As Object, e As EventArgs)
        _lstSections.Items.Clear()
        If _lstModules.SelectedIndex < 0 OrElse _lstModules.SelectedIndex >= _modules.Count Then Return
        Dim m = _modules(_lstModules.SelectedIndex)
        ' Parse the on-disk PE to enumerate sections + entropy so we can
        ' highlight the packer-source guess.  If the on-disk file no longer
        ' matches what's mapped (patched executable, etc.) the entropy
        ' numbers won't line up with reality, but the section names/sizes
        ' still guide the user.
        If String.IsNullOrEmpty(m.FullPath) OrElse Not File.Exists(m.FullPath) Then
            _lstSections.Items.Add($"(no on-disk file at {m.FullPath})")
            Return
        End If
        Dim pe = PeInspector.ParsePe(m.FullPath)
        If pe Is Nothing OrElse Not pe.IsValidPe Then
            _lstSections.Items.Add("(PE parse failed)")
            Return
        End If
        ' Find highest-entropy section — that's the packer source guess.
        Dim maxEnt As Double = -1
        Dim maxIdx As Integer = -1
        For i = 0 To pe.Sections.Count - 1
            If pe.Sections(i).Entropy > maxEnt Then
                maxEnt = pe.Sections(i).Entropy
                maxIdx = i
            End If
        Next
        For i = 0 To pe.Sections.Count - 1
            Dim s = pe.Sections(i)
            Dim tag = If(i = maxIdx, " <-- packer source guess", "")
            _lstSections.Items.Add($"{s.Name,-10}  RVA=0x{s.VirtualAddress:X8}  VSize=0x{s.VirtualSize:X8}  entropy={s.Entropy:F3}{tag}")
        Next
        If maxIdx >= 0 Then _lstSections.SelectedIndex = maxIdx
        Log($"Module {m.ShortName}: {pe.Sections.Count} sections, packer-source guess = " &
            If(maxIdx >= 0, $"{pe.Sections(maxIdx).Name} (entropy {maxEnt:F3})", "n/a"))
        ' Pre-fill an output path so Auto-Unpack works without the user
        ' having to Browse.  Only overwrite when the box is empty or still
        ' holds a value we auto-filled ourselves — never clobber a path
        ' the user typed or picked via the Save dialog.
        If String.IsNullOrWhiteSpace(_txtOutputPath.Text) OrElse _outputPathIsAutoFilled Then
            SetAutoFilledOutputPath(BuildDefaultOutputPath(m))
        End If
    End Sub

    ' Build a sensible default output path for the given module.  Try the
    ' source module's own directory first (Scylla convention) — that's where
    ' the analyst usually keeps the packed EXE and the dump side-by-side.
    ' If that dir is unwritable or unavailable (System32-hosted DLL, no
    ' on-disk file), fall back to the user's Desktop, which is universally
    ' writable and easy to find.
    Private Shared Function BuildDefaultOutputPath(m As Unpacker.LoadedModule) As String
        Dim baseName As String
        If Not String.IsNullOrEmpty(m.ShortName) Then
            baseName = Path.GetFileNameWithoutExtension(m.ShortName)
            If String.IsNullOrEmpty(baseName) Then baseName = m.ShortName
        Else
            baseName = "module_" & m.BaseAddress.ToInt64().ToString("X")
        End If
        Dim ext = ".exe"
        If Not String.IsNullOrEmpty(m.ShortName) Then
            Dim srcExt = Path.GetExtension(m.ShortName)
            If Not String.IsNullOrEmpty(srcExt) Then ext = srcExt
        End If
        Dim fileName = baseName & "_unpacked" & ext

        ' Prefer the source module's directory if we can write to it.
        If Not String.IsNullOrEmpty(m.FullPath) Then
            Dim dir = Path.GetDirectoryName(m.FullPath)
            If Not String.IsNullOrEmpty(dir) AndAlso Directory.Exists(dir) AndAlso IsDirWritable(dir) Then
                Return Path.Combine(dir, fileName)
            End If
        End If

        ' Fall back to Desktop.
        Dim desktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop)
        If Not String.IsNullOrEmpty(desktop) AndAlso Directory.Exists(desktop) Then
            Return Path.Combine(desktop, fileName)
        End If

        ' Last resort: temp.
        Return Path.Combine(Path.GetTempPath(), fileName)
    End Function

    ' Cheap write-permission probe: try to create+delete a zero-byte file.
    ' Cheaper than a full ACL walk and matches what File.WriteAllBytes will
    ' actually do at dump time.
    Private Shared Function IsDirWritable(dir As String) As Boolean
        Dim probe = Path.Combine(dir, "._pa_write_probe_" & Guid.NewGuid().ToString("N") & ".tmp")
        Try
            File.WriteAllBytes(probe, Array.Empty(Of Byte)())
            File.Delete(probe)
            Return True
        Catch
            Return False
        End Try
    End Function

    ' Sets _txtOutputPath from code and flags it as auto-filled.  The
    ' _suppressPathChange guard keeps OnOutputPathChanged from flipping the
    ' auto-filled flag back off when we're the ones writing.
    Private Sub SetAutoFilledOutputPath(path As String)
        _suppressPathChange = True
        Try
            _txtOutputPath.Text = path
        Finally
            _suppressPathChange = False
        End Try
        _outputPathIsAutoFilled = True
    End Sub

    Private Sub OnOutputPathChanged(sender As Object, e As EventArgs)
        If _suppressPathChange Then Return
        _outputPathIsAutoFilled = False
    End Sub

    Private Sub OnArmClick(sender As Object, e As EventArgs)
        If Not CheckAttached() Then Return
        Dim m = SelectedModule()
        If m Is Nothing Then Return
        Dim pe = TryParseSelectedModulePe(m)
        If pe Is Nothing Then Return
        Dim secIdx = _lstSections.SelectedIndex
        If secIdx < 0 OrElse secIdx >= pe.Sections.Count Then
            SetStatus("Pick a section first (in the AllExcept mode it's the packer source; in SpecificSection mode it's the section to guard).")
            Return
        End If

        ' Guard-page faults are delivered as first-chance exceptions; if no
        ' debugger is attached to the target they fall through to target
        ' SEH and crash the process.  Check up-front — the previous crash
        ' you saw was exactly this happening silently.
        Dim isDebugged As Boolean = False
        If Not CheckRemoteDebuggerPresent(_hProcess, isDebugged) OrElse Not isDebugged Then
            SetStatus("Target has no debugger attached — arming would kill it. Attach the app's debugger to this PID first (Debug button on the main window), then try again.")
            Return
        End If

        Dim pickedSec = pe.Sections(secIdx)
        Dim scope_ As Unpacker.ArmScope =
            If(_cmbArmScope.SelectedIndex = 0, Unpacker.ArmScope.SpecificSection, Unpacker.ArmScope.AllExceptPackerSource)

        If _activeArm IsNot Nothing Then
            Unpacker.DisarmSectionJumpWatcher(_hProcess, _activeArm)
            _activeArm = Nothing
        End If
        ' Fresh arm — reset the button label so a stale "(N R/W hits so far)"
        ' from the previous arm session doesn't linger until the timer's next
        ' non-zero tick.
        _btnReArm.Text = "Re-arm range"
        ' Reset one-shot OEP-catch latch — a new arm is a new hunt.
        _oepCaught = False
        _activeArm = Unpacker.ArmSectionJumpWatcher(_hProcess, m.BaseAddress,
                                                     pickedSec.VirtualAddress,
                                                     pickedSec.VirtualSize,
                                                     scope_)
        ' Subscribe to the debugger's stop events so an EXECUTE guard-page
        ' hit inside an armed range auto-populates the OEP field without
        ' the user having to type it in by hand.
        SubscribeToDebugSession()
        ' Timer only runs while there's an armed watcher to poll for.
        If Not _hitCountTimer.Enabled Then _hitCountTimer.Start()
        If _activeArm.Warnings.Count > 0 Then
            For Each w In _activeArm.Warnings : Log("arm: " & w) : Next
        End If

        Dim scopeDesc = If(scope_ = Unpacker.ArmScope.SpecificSection,
                            $"only section {pickedSec.Name}",
                            $"all sections except {pickedSec.Name}")

        ' Apply the guard-page filter to the DebugSession driving this PID.
        ' If the checkbox is on but no matching session is found, the target
        ' must have been attached by something other than this app's debugger;
        ' the arm itself still worked, but the filter can't take effect.
        Dim filterMode = If(_chkExecuteOnly.Checked,
                             DebugSession.GuardPageFilterMode.SurfaceExecuteOnly,
                             DebugSession.GuardPageFilterMode.SurfaceAll)
        Dim filterApplied = ApplyGuardFilter(filterMode)

        ' Declare the re-arm range so silently-swallowed R/W hits still get
        ' their page re-guarded — otherwise the packer's decompression pass
        ' would strip guards from every page it touches and the eventual OEP
        ' execute would slip through silently.  Scoped to just this module
        ' so stack-expansion guard pages elsewhere are left alone.
        If filterMode = DebugSession.GuardPageFilterMode.SurfaceExecuteOnly Then
            Dim modBase = m.BaseAddress
            Dim modEnd = New IntPtr(m.BaseAddress.ToInt64() + CLng(m.Size))
            SetReArmRange(modBase, modEnd)
        Else
            SetReArmRange(IntPtr.Zero, IntPtr.Zero)
        End If
        Dim filterNote = ""
        If _chkExecuteOnly.Checked Then
            filterNote = If(filterApplied,
                             " Guard-page filter: execute-only.",
                             " (WARN: could not apply execute-only filter — no matching debug session found for this PID.)")
        End If

        SetStatus($"Armed {_activeArm.PagesArmed} page(s) across {_activeArm.ArmedRanges.Count} range(s) ({scopeDesc}). Continue the target in the debugger; first stop with EXCEPTION_GUARD_PAGE inside an armed range is your OEP candidate.{filterNote}")
        Log($"Armed section-jump watcher: scope={scope_}, pages={_activeArm.PagesArmed}, picked section={pickedSec.Name} @ RVA=0x{pickedSec.VirtualAddress:X}, filter={filterMode}")
    End Sub

    ' Feature 1: hook ntdll!NtProtectVirtualMemory with a HW execute BP that
    ' has a silent handler.  Handler reads the call's arguments; when the
    ' packer flips a page inside this module to a code-friendly protection
    ' (PAGE_EXECUTE / PAGE_EXECUTE_READ — NOT PAGE_EXECUTE_READWRITE, which
    ' packers set DURING decompression), we arm a follow-up execute BP on
    ' that page's base.  When THAT fires, the debugger surfaces a normal
    ' stop — that RIP is the OEP.
    Private Sub OnAutoOepClick(sender As Object, e As EventArgs)
        If Not CheckAttached() Then Return
        Dim m = SelectedModule()
        If m Is Nothing Then Return
        Dim s = DebugSession.TryGetForPid(_pid)
        If s Is Nothing Then
            SetStatus("No active debug session for this PID.")
            Return
        End If

        ' Refresh module list — the ntdll we need may not have been loaded
        ' at Attach time on a very-early stop.
        _modules = Unpacker.EnumerateLoadedModules(_pid)

        Dim is32 As Boolean = False
        Try
            is32 = XExeAndXDll.IsRemoteProcess32Bit(CInt(_pid))
        Catch
        End Try

        Dim resolveErr As String = ""
        Dim ntProtectAddr = Unpacker.ResolveNtProtectVirtualMemory(_modules, is32, resolveErr)
        If ntProtectAddr = IntPtr.Zero Then
            SetStatus("Auto-OEP setup failed: " & resolveErr)
            Return
        End If

        _autoOepArm = New Unpacker.AutoOepArm() With {
            .NtProtectAddr = ntProtectAddr,
            .ModuleBase = m.BaseAddress,
            .ModuleSize = m.Size,
            .Is32Bit = is32
        }

        Dim logger As Unpacker.AsyncLogger =
            Sub(msg As String)
                Try
                    If Me.IsHandleCreated Then Me.BeginInvoke(Sub() Log(msg))
                Catch
                End Try
            End Sub

        Dim onOepCaught As Unpacker.OepCaughtCallback = AddressOf OnOepCaughtFromDebugThread
        Dim handler = Unpacker.MakeNtProtectHandler(s.HwBreakpoints, _autoOepArm, logger, onOepCaught)
        Dim setErr = s.HwBreakpoints.Set(ntProtectAddr,
                                           HardwareBreakpointManager.HwBpType.Execute,
                                           HardwareBreakpointManager.HwBpLen.Byte1,
                                           "unpacker:ntprotect", handler)
        If setErr <> "" Then
            _autoOepArm = Nothing
            SetStatus("Auto-OEP HW BP set failed: " & setErr)
            Return
        End If
        SetStatus($"Auto-OEP armed. NtProtectVirtualMemory ({If(is32, "wow64", "x64")}) hooked at 0x{ntProtectAddr.ToInt64():X}. Continue the target; code-friendly VirtualProtect on this module will arm an OEP candidate BP and surface on execute.")
        Log($"Auto-OEP: hooked ntdll!NtProtectVirtualMemory @ 0x{ntProtectAddr.ToInt64():X} (target is {If(is32, "32-bit", "64-bit")}); watching module {m.ShortName} " &
            $"@ 0x{m.BaseAddress.ToInt64():X}..0x{m.BaseAddress.ToInt64() + CLng(m.Size):X}.")
    End Sub

    ' Feature 2: plain execute HW BP at a caller-specified RVA.  No silent
    ' handler — the hit surfaces normally in the debugger.  Useful when the
    ' analyst already suspects an OEP location (from disassembly, prior
    ' stops, or Auto-OEP's log output).
    Private Sub OnHwBpOepClick(sender As Object, e As EventArgs)
        If Not CheckAttached() Then Return
        Dim m = SelectedModule()
        If m Is Nothing Then Return
        Dim s = DebugSession.TryGetForPid(_pid)
        If s Is Nothing Then
            SetStatus("No active debug session for this PID.")
            Return
        End If
        Dim oepText = StripHexPrefix(_txtOepRva.Text.Trim())
        If String.IsNullOrEmpty(oepText) Then
            SetStatus("Enter an OEP RVA (hex) first.")
            Return
        End If
        Dim oepRva As UInteger = 0UI
        If Not UInteger.TryParse(oepText, Globalization.NumberStyles.HexNumber,
                                 Globalization.CultureInfo.InvariantCulture, oepRva) Then
            SetStatus("OEP RVA isn't valid hex.")
            Return
        End If
        Dim absAddr = New IntPtr(m.BaseAddress.ToInt64() + CLng(oepRva))
        Dim setErr = s.HwBreakpoints.Set(absAddr,
                                           HardwareBreakpointManager.HwBpType.Execute,
                                           HardwareBreakpointManager.HwBpLen.Byte1,
                                           "unpacker:user-oep")
        If setErr <> "" Then
            SetStatus("HW BP set failed: " & setErr)
            Return
        End If
        SetStatus($"HW execute BP armed @ 0x{absAddr.ToInt64():X} (RVA 0x{oepRva:X}). Continue the target; next execute here surfaces as a stop.")
        Log($"HW BP: execute @ 0x{absAddr.ToInt64():X} (module RVA 0x{oepRva:X}).")
    End Sub

    ' Re-apply PAGE_GUARD to every page in the declared range that lost it
    ' to the packer's decompression pass.  Intended workflow: continue the
    ' target after arming, let the filtered-hit counter tick up as the
    ' packer decompresses, then click this once the counter goes quiet
    ' (target idle / GPU-Z window painted).  Any subsequent EXECUTE on a
    ' re-armed page (in particular, code running post-OEP) will surface
    ' as exactly one guard-page stop.  If nothing fires, decompression
    ' likely touched every OEP-adjacent page and the dump is still usable
    ' with a blank OEP for analysis.
    Private Sub OnReArmClick(sender As Object, e As EventArgs)
        If _activeArm Is Nothing Then
            SetStatus("Arm the watcher first.")
            Return
        End If
        If _pid = 0UI Then Return
        Dim s = DebugSession.TryGetForPid(_pid)
        If s Is Nothing Then
            SetStatus("No active debug session for this PID — can't re-arm from here.")
            Return
        End If
        Dim count = s.ReArmDeclaredRange()
        Dim modBase = _activeArm.ModuleBase.ToInt64()
        ' Pull the module size straight from the picker without SelectedModule()'s
        ' side-effect (it SetStatus's when nothing is selected — noise here).
        Dim modSize As Long = 0L
        Dim i = _lstModules.SelectedIndex
        If i >= 0 AndAlso i < _modules.Count Then modSize = CLng(_modules(i).Size)
        SetStatus($"Re-armed {count} page(s) in module range. Continue the target; first execute on a re-armed page surfaces as your OEP candidate.")
        Log($"Re-armed {count} page(s) via VirtualProtectEx across module range 0x{modBase:X}..0x{modBase + modSize:X}.")
    End Sub

    Private Sub OnHitCountTick(sender As Object, e As EventArgs)
        If _activeArm Is Nothing OrElse _pid = 0UI Then Return
        Dim s = DebugSession.TryGetForPid(_pid)
        If s Is Nothing Then Return
        Dim n = s.FilteredHitCount
        If n = 0 Then Return
        ' Overwrite the button text with a live counter — cheapest place to
        ' put a real-time cue without adding another label to the layout.
        _btnReArm.Text = $"Re-arm range ({n:N0} R/W hits so far)"
    End Sub

    Private Sub OnDisarmClick(sender As Object, e As EventArgs)
        If _activeArm Is Nothing OrElse _hProcess = IntPtr.Zero Then
            SetStatus("Nothing to disarm.")
            Return
        End If
        Dim pagesBefore = _activeArm.PagesArmed
        Dim ranges = _activeArm.ArmedRanges.Count
        Dim modBase = _activeArm.ModuleBase.ToInt64()
        Unpacker.DisarmSectionJumpWatcher(_hProcess, _activeArm)
        Log($"Disarmed section-jump watcher: cleared PAGE_GUARD across {ranges} range(s), " &
            $"{pagesBefore} originally-armed page(s), module base 0x{modBase:X}.")
        _activeArm = Nothing
        UnsubscribeFromDebugSession()
        ' Restore the debugger's normal guard-page behavior so an unrelated
        ' guard-page hit later (unlikely, but not impossible) surfaces
        ' normally instead of being silently swallowed by a stale filter.
        ApplyGuardFilter(DebugSession.GuardPageFilterMode.SurfaceAll)
        SetReArmRange(IntPtr.Zero, IntPtr.Zero)
        _btnReArm.Text = "Re-arm range"
        _hitCountTimer.Stop()
        SetStatus("Disarmed.")
    End Sub

    Private Sub OnFormResizeSyncStatusWrap(sender As Object, e As EventArgs)
        If _lblStatus Is Nothing Then Return
        Dim wrap = Math.Max(200, Me.ClientSize.Width - 20)
        _lblStatus.MaximumSize = New Size(wrap, 0)
    End Sub

    Private Sub OnBrowseClick(sender As Object, e As EventArgs)
        Using sfd As New SaveFileDialog() With {
            .Title = "Choose output path for dumped PE",
            .Filter = "Portable Executable (*.exe;*.dll)|*.exe;*.dll|All files (*.*)|*.*"
        }
            If Not String.IsNullOrEmpty(_txtOutputPath.Text) Then
                sfd.FileName = Path.GetFileName(_txtOutputPath.Text)
                Dim dir = Path.GetDirectoryName(_txtOutputPath.Text)
                If Not String.IsNullOrEmpty(dir) AndAlso Directory.Exists(dir) Then sfd.InitialDirectory = dir
            End If
            If sfd.ShowDialog(Me) = DialogResult.OK Then _txtOutputPath.Text = sfd.FileName
        End Using
    End Sub

    Private Sub OnDumpClick(sender As Object, e As EventArgs)
        If Not CheckAttached() Then Return
        Dim m = SelectedModule()
        If m Is Nothing Then Return
        If String.IsNullOrWhiteSpace(_txtOutputPath.Text) Then
            SetStatus("Set an output path first (Browse...).")
            Return
        End If

        Dim oepRva As UInteger = 0UI
        Dim oepText = StripHexPrefix(_txtOepRva.Text.Trim())
        If Not String.IsNullOrEmpty(oepText) Then
            If Not UInteger.TryParse(oepText, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, oepRva) Then
                SetStatus("OEP RVA is not valid hex.")
                Return
            End If
        End If

        Dim target As New Unpacker.UnpackTarget() With {
            .ProcessHandle = _hProcess,
            .Pid = _pid,
            .ModuleBase = m.BaseAddress,
            .ModuleShortName = m.ShortName
        }
        Dim opts As New Unpacker.DumpOptions() With {
            .OutputPath = _txtOutputPath.Text,
            .OepRva = oepRva,
            .ZeroImportDirectories = _chkZeroImportDirs.Checked
        }
        Dim r = Unpacker.DumpModule(target, opts)
        For Each l In r.Log : Log(l) : Next
        For Each w In r.Warnings : Log("WARN: " & w) : Next
        If Not r.Success Then
            SetStatus("Dump failed: " & r.ErrorMessage)
            Return
        End If
        SetStatus($"Dumped {r.BytesWritten:N0} bytes → {r.OutputPath}")

        If _chkRebuildImports.Checked Then
            Dim rebuildOpts As New Unpacker.RebuildImportsOptions() With {
                .OutputPath = r.OutputPath   ' overwrite in place
            }
            ' Refresh the module list at dump time — the list captured at
            ' Attach only contained the handful of DLLs loaded that early
            ' (ntdll + wow64 stubs + the target itself).  Everything the
            ' unpacked code actually imports (kernel32, user32, ole32, …)
            ' loaded later, and the IAT rebuilder needs their exports in
            ' its index to resolve the pointer values in the dump.
            _modules = Unpacker.EnumerateLoadedModules(_pid)
            Log($"Refreshed module list before rebuild: {_modules.Count} loaded module(s).")
            Dim rr = Unpacker.RebuildImports(r.OutputPath, _modules, rebuildOpts)
            For Each l In rr.Log : Log(l) : Next
            For Each w In rr.Warnings : Log("WARN: " & w) : Next
            If Not rr.Success Then
                SetStatus("Dump OK but import rebuild failed: " & rr.ErrorMessage)
                Return
            End If
            SetStatus($"Dump + import rebuild OK: {rr.DllsResolved} DLL(s), {rr.FunctionsResolved} function(s) → {rr.OutputPath}")
        End If
    End Sub

    Private Sub OnRebuildOnlyClick(sender As Object, e As EventArgs)
        If Not CheckAttached() Then Return
        If Not File.Exists(_txtOutputPath.Text) Then
            SetStatus("Output path must be an existing dump file for rebuild-only.")
            Return
        End If
        Dim rebuildOpts As New Unpacker.RebuildImportsOptions() With {
            .OutputPath = _txtOutputPath.Text
        }
        ' Same rationale as in OnDumpClick: refresh so we get every DLL
        ' the target has loaded now, not just the handful loaded at Attach.
        _modules = Unpacker.EnumerateLoadedModules(_pid)
        Log($"Refreshed module list before rebuild: {_modules.Count} loaded module(s).")
        Dim rr = Unpacker.RebuildImports(_txtOutputPath.Text, _modules, rebuildOpts)
        For Each l In rr.Log : Log(l) : Next
        For Each w In rr.Warnings : Log("WARN: " & w) : Next
        If Not rr.Success Then
            SetStatus("Rebuild failed: " & rr.ErrorMessage)
        Else
            SetStatus($"Rebuild OK: {rr.DllsResolved} DLL(s), {rr.FunctionsResolved} function(s).")
        End If
    End Sub

    ' ── Helpers ──────────────────────────────────────────────────────────────

    Private Function CheckAttached() As Boolean
        If _hProcess = IntPtr.Zero Then
            SetStatus("Attach to a target first.")
            Return False
        End If
        ' A stale handle to an exited process still tests non-zero — probe
        ' the real state so buttons don't quietly operate on nothing.  On
        ' first detection we log once, clear our own state, and refuse.
        If Not IsTargetAlive() Then
            Log($"[TARGET-GONE] PID {_pid} has exited or is no longer accessible — cleaning up.")
            SetStatus($"Target PID {_pid} is gone (exited or handle invalidated). Attach a new one.")
            DetachTarget()
            Return False
        End If
        Return True
    End Function

    Private Function SelectedModule() As Unpacker.LoadedModule
        Dim i = _lstModules.SelectedIndex
        If i < 0 OrElse i >= _modules.Count Then
            SetStatus("Pick a module first.")
            Return Nothing
        End If
        Return _modules(i)
    End Function

    Private Function TryParseSelectedModulePe(m As Unpacker.LoadedModule) As PeInspector.PeFileInfo
        If String.IsNullOrEmpty(m.FullPath) OrElse Not File.Exists(m.FullPath) Then
            SetStatus("Selected module has no accessible on-disk file.")
            Return Nothing
        End If
        Dim pe = PeInspector.ParsePe(m.FullPath)
        If pe Is Nothing OrElse Not pe.IsValidPe Then
            SetStatus("PE parse of selected module failed.")
            Return Nothing
        End If
        Return pe
    End Function

    ' ── OEP auto-capture / auto-unpack ──────────────────────────────────────

    ' One-click orchestration: arm both OEP-detection mechanisms with auto-
    ' dump on, then wait for the target to trip one of them.  All the same
    ' preconditions the individual buttons check (attach, module picked,
    ' debugger attached to target) apply — errors go to SetStatus.
    Private Sub OnAutoUnpackClick(sender As Object, e As EventArgs)
        If Not CheckAttached() Then Return
        Dim m = SelectedModule()
        If m Is Nothing Then Return
        If String.IsNullOrWhiteSpace(_txtOutputPath.Text) Then
            SetStatus("Set an output path first (Browse...) — Auto-Unpack needs somewhere to write the dump.")
            Return
        End If
        _oepCaught = False
        _autoDumpArmed = _chkAutoDumpOnOep.Checked
        ' Arm the section-jump watcher on the selected section.  Errors are
        ' surfaced via SetStatus by OnArmClick — if that path fails, drop
        ' the auto-dump flag so the user doesn't get a surprise dump later.
        OnArmClick(Nothing, Nothing)
        If _activeArm Is Nothing Then
            _autoDumpArmed = False
            Return
        End If
        ' Layer the VirtualProtect-hook mechanism on top.  Both fire into
        ' the same OnOepCaught path, whichever converges first wins.
        OnAutoOepClick(Nothing, Nothing)
        If _autoDumpArmed Then
            SetStatus("Auto-Unpack armed. Continue the target in the debugger; OEP catch will dump + rebuild automatically.")
        Else
            SetStatus("Auto-Unpack armed (auto-dump off — OEP catch will only populate the RVA field).")
        End If
        Log("[AUTO-UNPACK] armed: section-jump watcher + VirtualProtect hook; auto-dump=" & _autoDumpArmed.ToString())
    End Sub

    ' Called from the debug-loop thread when the auto-OEP HW BP fires.
    ' Marshals to the UI thread and forwards to the shared OEP handler.
    Private Sub OnOepCaughtFromDebugThread(absAddr As IntPtr, rva As UInteger)
        Try
            If Me.IsHandleCreated Then
                Me.BeginInvoke(Sub() HandleOepCaught(absAddr, rva, "VirtualProtect hook"))
            End If
        Catch
        End Try
    End Sub

    ' Shared OEP-capture path.  Both mechanisms — the HW execute BP fired
    ' by the VirtualProtect hook and the guard-page hit fired by the
    ' section-jump watcher — route here.  We latch on the first hit so a
    ' second execute at the same address (thread rescheduling, second call
    ' to entry) doesn't kick off a duplicate dump.
    Private Sub HandleOepCaught(absAddr As IntPtr, rva As UInteger, source As String)
        If _oepCaught Then Return
        _oepCaught = True
        _txtOepRva.Text = rva.ToString("X")
        Log($"*** OEP CAUGHT AT RVA 0x{rva:X} (abs 0x{absAddr.ToInt64():X}, via {source}) ***")
        SetStatus($"OEP caught: RVA 0x{rva:X}. " &
                  If(_autoDumpArmed, "Dumping…", "Click Dump to write it out."))
        If _autoDumpArmed Then
            ' Fire the same code path the Dump button uses — it already
            ' handles the Rebuild-imports checkbox and status updates.
            _autoDumpArmed = False
            Try
                OnDumpClick(Nothing, Nothing)
            Catch ex As Exception
                Log("[AUTO-UNPACK] dump failed: " & ex.Message)
                SetStatus("Auto-Unpack: dump failed — " & ex.Message)
            End Try
        End If
    End Sub

    Private Sub SubscribeToDebugSession()
        UnsubscribeFromDebugSession()
        If _pid = 0UI Then Return
        Dim s = DebugSession.TryGetForPid(_pid)
        If s Is Nothing Then Return
        _subscribedSession = s
        AddHandler s.StateChanged, AddressOf OnDebugSessionStateChanged
    End Sub

    Private Sub UnsubscribeFromDebugSession()
        If _subscribedSession Is Nothing Then Return
        Try
            RemoveHandler _subscribedSession.StateChanged, AddressOf OnDebugSessionStateChanged
        Catch
        End Try
        _subscribedSession = Nothing
    End Sub

    ' Fires on the debug-loop thread.  We only care about EXCEPTION_GUARD_PAGE
    ' stops (0x80000001) whose exception address falls inside a range we
    ' armed — that's a real OEP candidate from the section-jump watcher.
    ' Non-execute guard-page hits are already filtered out inside the
    ' DebugSession loop when the execute-only filter is on, so anything
    ' reaching us here should be an execute access.  We defensively re-check
    ' by consulting ArmedRanges rather than trusting the filter state.
    Private Const EXCEPTION_GUARD_PAGE As UInteger = &H80000001UI

    Private Sub OnDebugSessionStateChanged(state As DebugSession.SessionState,
                                            snap As DebugSession.StopSnapshot,
                                            message As String)
        ' Debugger detached or target died — tear down our own state so
        ' subsequent button clicks fail with a clear message instead of
        ' operating on a zombie handle.
        If state = DebugSession.SessionState.Detached _
           OrElse state = DebugSession.SessionState.ExitedByTarget _
           OrElse state = DebugSession.SessionState.AttachFailed Then
            Try
                If Me.IsHandleCreated Then
                    Me.BeginInvoke(Sub()
                                       Dim reason = If(state = DebugSession.SessionState.ExitedByTarget,
                                                        "target exited",
                                                        If(state = DebugSession.SessionState.Detached,
                                                            "debugger detached",
                                                            "attach failed"))
                                       Log($"[SESSION-END] {reason} ({message}) — clearing unpacker state.")
                                       SetStatus($"Session ended: {reason}. Re-attach to continue.")
                                       DetachTarget()
                                   End Sub)
                End If
            Catch
            End Try
            Return
        End If

        If snap Is Nothing Then Return
        If snap.ExceptionCode <> EXCEPTION_GUARD_PAGE Then Return
        Dim arm = _activeArm
        If arm Is Nothing Then Return
        Dim modBase = arm.ModuleBase.ToInt64()
        If modBase = 0L Then Return
        Dim absVal = snap.ExceptionAddress.ToInt64()
        If absVal < modBase Then Return
        Dim rvaL = absVal - modBase
        If rvaL > UInteger.MaxValue Then Return
        Dim rva = CUInt(rvaL)
        Dim inRange As Boolean = False
        For Each range In arm.ArmedRanges
            If rva >= range.Item1 AndAlso rva < range.Item1 + range.Item2 Then
                inRange = True
                Exit For
            End If
        Next
        If Not inRange Then Return
        Try
            If Me.IsHandleCreated Then
                Me.BeginInvoke(Sub() HandleOepCaught(snap.ExceptionAddress, rva, "section-jump watcher"))
            End If
        Catch
        End Try
    End Sub

    ' Strip a leading "0x" / "0X" prefix if present.  Deliberately does NOT
    ' trim leading zeros — a value like "0x000" would otherwise collapse to
    ' the empty string and fail to parse as zero.
    Private Shared Function StripHexPrefix(s As String) As String
        If s Is Nothing Then Return ""
        If s.Length >= 2 AndAlso s(0) = "0"c AndAlso (s(1) = "x"c OrElse s(1) = "X"c) Then
            Return s.Substring(2)
        End If
        Return s
    End Function

    Private Sub SetStatus(msg As String)
        _lblStatus.Text = msg
    End Sub

    Private Sub Log(msg As String)
        CodeEditor.AppendLog(_txtLog, msg & Environment.NewLine)
    End Sub

End Class
