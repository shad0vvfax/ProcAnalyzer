@echo off
setlocal enabledelayedexpansion

rem =========================================================================
rem Build ReflectiveLoader_x64.bin and ReflectiveLoader_x86.bin from
rem ReflectiveLoader.c.  Must be run from a Visual Studio Developer Command
rem Prompt (any arch — the vcvarsall.bat invocation below picks per-arch).
rem
rem For each architecture:
rem   1. Set up the arch-specific environment via vcvarsall.bat.
rem   2. Compile ReflectiveLoader.c to a .obj with /GS- /Zl /O2 — no CRT,
rem      no security cookies, no RTTI or exception handling.
rem   3. Link to a tiny DLL whose only export is ReflectiveLoader, backed
rem      only by kernel32.lib (which we don't actually call — we resolve
rem      kernel32 APIs at runtime via PEB walking — but the linker still
rem      needs SOMETHING to resolve the externs that __readgsqword /
rem      __readfsdword and WinNT intrinsics drag in).
rem   4. Carve the .rload section out of the resulting DLL with extract.ps1
rem      and drop it as ReflectiveLoader_<arch>.bin alongside this script.
rem
rem After a successful build the patcher (More... -> File Tools ->
rem "Patch DLL (Reflective Loader)") finds the .bin files automatically.
rem =========================================================================

set SCRIPT_DIR=%~dp0
set BUILD_DIR=%SCRIPT_DIR%build

rem Each build step below calls vcvarsall per-arch, so cl.exe doesn't need to
rem already be on PATH.  Locate vcvarsall.bat via vswhere.
set VSWHERE="%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist %VSWHERE% set VSWHERE="%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist %VSWHERE% (
    echo ERROR: vswhere.exe not found. Install Visual Studio Build Tools.
    exit /b 1
)
for /f "usebackq tokens=*" %%I in (`%VSWHERE% -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VS_INSTALL=%%I
if not defined VS_INSTALL (
    echo ERROR: No VS installation with the C++ workload found.
    exit /b 1
)
set VCVARSALL="%VS_INSTALL%\VC\Auxiliary\Build\vcvarsall.bat"
if not exist %VCVARSALL% (
    echo ERROR: vcvarsall.bat not found at %VCVARSALL%.
    exit /b 1
)

if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"

call :build x64 || exit /b 1
call :build x86 || exit /b 1

echo.
echo Done.  Blobs written:
dir /b "%SCRIPT_DIR%ReflectiveLoader_*.bin"
exit /b 0


:build
set ARCH=%1
set ARCH_BUILD_DIR=%BUILD_DIR%\%ARCH%
if not exist "%ARCH_BUILD_DIR%" mkdir "%ARCH_BUILD_DIR%"

echo.
echo ===== Building ReflectiveLoader_%ARCH%.bin =====

rem Each vcvarsall call pollutes the environment, so wrap each arch in a
rem cmd /c so the first arch's env doesn't leak into the second's.
cmd /c "call %VCVARSALL% %ARCH% >nul && cl.exe /nologo /c /O2 /Oi /GS- /GR- /EHa- /W3 /Zl /Fo:""%ARCH_BUILD_DIR%\loader.obj"" ""%SCRIPT_DIR%ReflectiveLoader.c"""
if errorlevel 1 (
    echo    cl.exe failed.
    exit /b 1
)

rem Link to a DLL whose ONLY export is ReflectiveLoader.  /NOENTRY tells the
rem linker we don't have a DllMain and are fine with no entry point; the OS
rem loader would complain if someone tried to LoadLibrary this DLL, but we
rem never do — we just extract .rload from it.
if /I "%ARCH%"=="x64" set MACHINE=X64
if /I "%ARCH%"=="x86" set MACHINE=X86

cmd /c "call %VCVARSALL% %ARCH% >nul && link.exe /nologo /DLL /NOENTRY /NODEFAULTLIB /SUBSYSTEM:WINDOWS /MACHINE:!MACHINE! /EXPORT:ReflectiveLoader /OUT:""%ARCH_BUILD_DIR%\loader.dll"" ""%ARCH_BUILD_DIR%\loader.obj"" kernel32.lib"
if errorlevel 1 (
    echo    link.exe failed.
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%extract.ps1" -InputDll "%ARCH_BUILD_DIR%\loader.dll" -OutputBin "%SCRIPT_DIR%ReflectiveLoader_%ARCH%.bin"
if errorlevel 1 (
    echo    extract.ps1 failed.
    exit /b 1
)
exit /b 0
