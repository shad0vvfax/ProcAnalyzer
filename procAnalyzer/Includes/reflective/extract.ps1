param(
    [Parameter(Mandatory=$true)][string]$InputDll,
    [Parameter(Mandatory=$true)][string]$OutputBin
)

# Extracts the .rload section's raw bytes from a built loader DLL and writes
# them to $OutputBin.  The patched target DLL embeds these bytes verbatim in
# a new PE section, so .rload MUST be fully self-contained -- no references
# into .rdata / .text / .data / jump tables, nothing with a relocation.
#
# Fail hard if any assumption breaks (no .rload, non-zero reloc count, zero
# raw size) rather than ship a broken blob.

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $InputDll)) { throw "Input DLL not found: $InputDll" }

$bytes = [System.IO.File]::ReadAllBytes($InputDll)
if ($bytes.Length -lt 64) { throw "File too small to be a PE." }

# DOS header
if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw "Missing 'MZ' signature." }
$lfanew = [BitConverter]::ToInt32($bytes, 0x3C)
if ($lfanew -le 0 -or $lfanew + 24 -gt $bytes.Length) { throw "Invalid e_lfanew." }

# PE signature
if ([BitConverter]::ToUInt32($bytes, $lfanew) -ne 0x00004550) { throw "Missing 'PE' signature." }

$fileHdr = $lfanew + 4
$optHdr  = $fileHdr + 20
$numSections    = [BitConverter]::ToUInt16($bytes, $fileHdr + 2)
$sizeOfOptHdr   = [BitConverter]::ToUInt16($bytes, $fileHdr + 16)
$sectionTable   = $optHdr + $sizeOfOptHdr

Write-Host "PE: $numSections sections, section table @ 0x$($sectionTable.ToString('X'))"

$rloadFound = $false
for ($i = 0; $i -lt $numSections; $i++) {
    $off = $sectionTable + $i * 40
    $nameBytes = $bytes[$off..($off + 7)]
    # Trim trailing 0s to get the section name.
    $name = [Text.Encoding]::ASCII.GetString($nameBytes).TrimEnd([char]0)
    $virtualSize     = [BitConverter]::ToUInt32($bytes, $off + 8)
    $virtualAddress  = [BitConverter]::ToUInt32($bytes, $off + 12)
    $sizeOfRawData   = [BitConverter]::ToUInt32($bytes, $off + 16)
    $pointerToRaw    = [BitConverter]::ToUInt32($bytes, $off + 20)
    $numRelocs       = [BitConverter]::ToUInt16($bytes, $off + 32)

    Write-Host ("  [{0,2}] {1,-10} VA=0x{2:X8} VS=0x{3:X6} RawPtr=0x{4:X8} RawSize=0x{5:X6} Relocs={6}" -f `
        $i, $name, $virtualAddress, $virtualSize, $pointerToRaw, $sizeOfRawData, $numRelocs)

    if ($name -eq '.rload') {
        $rloadFound = $true
        if ($numRelocs -ne 0) {
            throw ".rload has $numRelocs relocations -- loader is NOT position-independent.  Review ReflectiveLoader.c."
        }
        if ($sizeOfRawData -eq 0) {
            throw ".rload has zero raw size -- the loader body never made it into the section."
        }
        # Dump VirtualSize bytes (less than or equal to SizeOfRawData — SizeOfRawData
        # is the on-disk, FileAlignment-rounded length; VirtualSize is the actual
        # code length).  The patcher pads with its own layout, so we want just the
        # genuine instruction bytes.
        $dump = New-Object byte[] $virtualSize
        [Array]::Copy($bytes, $pointerToRaw, $dump, 0, $virtualSize)
        [System.IO.File]::WriteAllBytes($OutputBin, $dump)
        Write-Host "  -> wrote $virtualSize bytes to $OutputBin"
    }
}

if (-not $rloadFound) {
    throw "Section '.rload' not found in $InputDll.  Did __declspec(code_seg(.rload)) hit?"
}

exit 0
