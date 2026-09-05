Option Strict On
Option Infer On

Imports System.ComponentModel

' Tiny modal editor for a single RpcWellKnownUuids entry.  Opened from the
' RPC viewer's context menu on a selected row — the caller passes in the
' UUID (read-only, since we key the DB by it) plus any current name/notes,
' and the dialog returns the edited pair on OK.
Public Class RpcUuidEditForm
    Inherits Form

    Private ReadOnly _txtUuid As TextBox
    Private ReadOnly _txtName As TextBox
    Private ReadOnly _txtNotes As TextBox
    Private ReadOnly _lblSource As Label

    ' Browsable/DesignerSerializationVisibility silence WFO1000 (public
    ' properties on a Form default to serialised, which the analyzer flags
    ' as a bug because there is no matching ShouldSerialize/Reset pair).
    ' Neither of these belongs in the Designer anyway.
    <Browsable(False)>
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property ResultName As String = String.Empty

    <Browsable(False)>
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property ResultNotes As String = String.Empty

    ' initialUuid is display-only and cannot be edited from the dialog —
    ' changing a UUID means "different entry" and the caller would be picking
    ' a different row instead.  initialSource is informational (which layer
    ' this entry currently lives on).
    Public Sub New(initialUuid As Guid, initialName As String, initialNotes As String, initialSource As String)
        Me.Text = "Edit RPC interface UUID name"
        Me.FormBorderStyle = FormBorderStyle.FixedDialog
        Me.MinimizeBox = False
        Me.MaximizeBox = False
        Me.ShowInTaskbar = False
        Me.StartPosition = FormStartPosition.CenterParent
        Me.Size = New Size(560, 340)
        Me.Padding = New Padding(10)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 2,
            .RowCount = 5,
            .AutoSize = False
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        Dim commonMargin As New Padding(0, 4, 6, 4)

        tbl.Controls.Add(New Label() With {.Text = "UUID:", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = commonMargin}, 0, 0)
        _txtUuid = New TextBox() With {
            .Text = initialUuid.ToString("D"),
            .ReadOnly = True,
            .Dock = DockStyle.Fill,
            .Font = New Font("Consolas", 9.0!),
            .Margin = commonMargin
        }
        tbl.Controls.Add(_txtUuid, 1, 0)

        tbl.Controls.Add(New Label() With {.Text = "Name:", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = commonMargin}, 0, 1)
        _txtName = New TextBox() With {
            .Text = If(initialName, ""),
            .Dock = DockStyle.Fill,
            .Font = New Font("Consolas", 9.0!),
            .Margin = commonMargin
        }
        tbl.Controls.Add(_txtName, 1, 1)

        tbl.Controls.Add(New Label() With {.Text = "Notes:", .AutoSize = True, .Anchor = AnchorStyles.Left Or AnchorStyles.Top, .Margin = commonMargin}, 0, 2)
        _txtNotes = New TextBox() With {
            .Text = If(initialNotes, ""),
            .Multiline = True,
            .ScrollBars = ScrollBars.Vertical,
            .Dock = DockStyle.Fill,
            .Font = New Font("Consolas", 9.0!),
            .AcceptsReturn = True,
            .Margin = commonMargin
        }
        tbl.Controls.Add(_txtNotes, 1, 2)

        tbl.Controls.Add(New Label() With {.Text = "Source:", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = commonMargin}, 0, 3)
        _lblSource = New Label() With {
            .Text = If(String.IsNullOrEmpty(initialSource),
                       "(new entry — will be saved as 'manual')",
                       $"{initialSource} — save will promote to 'manual'"),
            .AutoSize = True,
            .Anchor = AnchorStyles.Left,
            .Margin = commonMargin,
            .ForeColor = SystemColors.GrayText
        }
        tbl.Controls.Add(_lblSource, 1, 3)

        Dim buttonRow As New FlowLayoutPanel() With {
            .FlowDirection = FlowDirection.RightToLeft,
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .WrapContents = False
        }
        Dim btnCancel As New Button() With {.Text = "Cancel", .DialogResult = DialogResult.Cancel, .AutoSize = True}
        Dim btnOk As New Button() With {.Text = "OK", .DialogResult = DialogResult.OK, .AutoSize = True}
        buttonRow.Controls.Add(btnCancel)
        buttonRow.Controls.Add(btnOk)
        tbl.SetColumnSpan(buttonRow, 2)
        tbl.Controls.Add(buttonRow, 0, 4)

        Me.AcceptButton = btnOk
        Me.CancelButton = btnCancel

        AddHandler btnOk.Click, Sub(s, e)
                                    ResultName = _txtName.Text.Trim()
                                    ResultNotes = _txtNotes.Text.Trim()
                                End Sub

        AddHandler Me.Shown, Sub(s, e)
                                 _txtName.Focus()
                                 _txtName.SelectAll()
                             End Sub
    End Sub

End Class
