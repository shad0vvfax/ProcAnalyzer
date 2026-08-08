Option Strict On
Option Infer On

Imports System.Windows.Forms

' Wait Chain viewer.  Shown from the thread context menu ("Show Wait Chain").
' Displays each node WCT returned, with the source thread at index 0 and the
' object it's blocked on / owner thread it's waiting on chaining downward.
'
' Read as: node[0] is waiting on node[1] which is owned/held by node[2]
' which is waiting on node[3]…  A "Deadlock" banner at the top fires when
' WCT set isCycle=TRUE (chain loops back to a thread already listed).
Public Class WaitChainForm
    Inherits Form

    Private ReadOnly _tid As UInteger
    Private ReadOnly _dgv As New DataGridView() With {
        .Dock = DockStyle.Fill,
        .AllowUserToAddRows = False,
        .AllowUserToDeleteRows = False,
        .ReadOnly = True,
        .RowHeadersVisible = False,
        .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
    }
    Private ReadOnly _banner As New Label() With {
        .Dock = DockStyle.Top,
        .Height = 26,
        .TextAlign = ContentAlignment.MiddleLeft,
        .Padding = New Padding(8, 0, 0, 0)
    }
    Private ReadOnly _btnRefresh As New Button() With {
        .Text = "Refresh", .Dock = DockStyle.Right, .Width = 90
    }
    Private ReadOnly _bottomBar As New Panel() With {
        .Dock = DockStyle.Bottom, .Height = 32
    }

    Public Sub New(tid As UInteger)
        _tid = tid
        Me.Text = $"Wait Chain — TID {tid}"
        Me.Width = 900
        Me.Height = 380
        Me.MinimumSize = New Size(600, 260)
        Me.StartPosition = FormStartPosition.Manual

        _dgv.Columns.Add("colIdx", "#")
        _dgv.Columns.Add("colKind", "Node")
        _dgv.Columns.Add("colType", "Object Type")
        _dgv.Columns.Add("colStatus", "Status")
        _dgv.Columns.Add("colDetail", "Details")
        _dgv.Columns("colIdx").Width = 40
        _dgv.Columns("colKind").Width = 100
        _dgv.Columns("colType").Width = 130
        _dgv.Columns("colStatus").Width = 110
        _dgv.Columns("colDetail").AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill
        AppUtils.EnableDoubleBuffering(_dgv)

        _bottomBar.Controls.Add(_btnRefresh)
        Me.Controls.Add(_dgv)
        Me.Controls.Add(_banner)
        Me.Controls.Add(_bottomBar)

        AddHandler _btnRefresh.Click, Sub() Populate()
        AddHandler Me.Load, Sub() Populate()
        AddHandler Me.Shown, Sub(s, e) AppUtils.FreezeFillColumn(_dgv.Columns("colDetail"))
    End Sub

    Private Sub Populate()
        _dgv.Rows.Clear()
        Me.Cursor = Cursors.WaitCursor
        Try
            Dim r = WaitChain.AnalyzeThread(_tid, AddressOf AppUtils.Log)

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                _banner.BackColor = Color.MistyRose
                _banner.Text = "  " & r.ErrorMessage
                Return
            End If

            If r.IsDeadlock Then
                _banner.BackColor = Color.LightCoral
                _banner.Text = $"  DEADLOCK — WCT reports a cycle across {r.Nodes.Count} node(s)."
            ElseIf r.Truncated Then
                _banner.BackColor = Color.LemonChiffon
                _banner.Text = $"  Chain truncated at WCT_MAX_NODE_COUNT ({r.Nodes.Count}) — the real chain may be longer."
            ElseIf r.Nodes.Count = 0 Then
                _banner.BackColor = Color.LemonChiffon
                _banner.Text = "  No wait chain — thread is either running or blocked on something WCT cannot see (kernel syscall, driver, etc.)."
            Else
                _banner.BackColor = Color.Honeydew
                _banner.Text = $"  {r.Nodes.Count} node(s); no cycle detected."
            End If

            For Each n In r.Nodes
                Dim kind = If(n.IsThreadNode, "Thread", "Lock")
                Dim detail As String
                If n.IsThreadNode Then
                    Dim procName As String = TryGetProcessName(n.Pid)
                    detail = $"PID {n.Pid} ({procName})  TID {n.Tid}  wait={n.WaitTimeMs} ms  ctx-switches={n.ContextSwitches}"
                Else
                    Dim name = If(String.IsNullOrEmpty(n.ObjectName), "(unnamed)", n.ObjectName)
                    Dim timeoutText = If(n.TimeoutTicks = 0, "infinite", $"{n.TimeoutTicks} ticks")
                    detail = $"name=""{name}""  timeout={timeoutText}  alertable={n.Alertable}"
                End If

                _dgv.Rows.Add(n.Index.ToString(), kind,
                              WaitChain.ObjectTypeName(n.ObjectType),
                              WaitChain.StatusName(n.Status),
                              detail)
            Next
        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Sub

    Private Function TryGetProcessName(pid As Integer) As String
        If pid <= 0 Then Return "(none)"
        Try
            Using p = Process.GetProcessById(pid)
                Return p.ProcessName
            End Using
        Catch
            Return "(unknown)"
        End Try
    End Function
End Class
