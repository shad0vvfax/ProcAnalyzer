Option Strict On
Option Infer On

Imports System.Runtime.InteropServices

' Shared P/Invoke declarations used by more than one module or class in this project.
' Keep this list to functions that are genuinely needed in multiple places.
Friend Module NativeMethods

    <DllImport("kernel32.dll", SetLastError:=True)>
    Friend Function CloseHandle(hObject As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Friend Function OpenProcess(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwProcessId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Friend Function LocalFree(hMem As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Friend Function CreateToolhelp32Snapshot(dwFlags As UInteger, th32ProcessID As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Friend Function WaitForSingleObject(hHandle As IntPtr, dwMilliseconds As UInteger) As UInteger
    End Function

    ' ── Process access rights ─────────────────────────────────────────────────
    Friend Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
    Friend Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Friend Const PROCESS_VM_READ As UInteger = &H10UI

    ' ── Toolhelp32 snapshot flags ─────────────────────────────────────────────
    Friend Const TH32CS_SNAPMODULE As UInteger = &H8UI
    Friend Const TH32CS_SNAPMODULE32 As UInteger = &H10UI

    ' ── Page protection ───────────────────────────────────────────────────────
    Friend Const PAGE_READWRITE As UInteger = &H4UI

    ' ── Standard access rights ───────────────────────────────────────────────
    Friend Const SYNCHRONIZE As UInteger = &H100000UI

    ' ── Wait return values ────────────────────────────────────────────────────
    Friend Const WAIT_OBJECT_0 As UInteger = &H0UI

End Module
