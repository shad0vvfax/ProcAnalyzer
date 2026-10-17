' DebugLog support is wired through AppUtils.DebugLog throughout this module.

Option Strict On
Option Infer On

Imports System.IO
Imports System.Text
Imports file = System.IO.File
Imports System.Security.Cryptography.Pkcs
Imports System.Security.Cryptography.X509Certificates

Public Module PeInspector
    ' ===== Standard Win32 Resource Types =====
    Private Const RT_CURSOR As UInteger = 1UI
    Private Const RT_BITMAP As UInteger = 2UI
    Private Const RT_ICON As UInteger = 3UI
    Private Const RT_MENU As UInteger = 4UI
    Private Const RT_DIALOG As UInteger = 5UI
    Private Const RT_STRING As UInteger = 6UI
    Private Const RT_FONTDIR As UInteger = 7UI
    Private Const RT_FONT As UInteger = 8UI
    Private Const RT_ACCELERATOR As UInteger = 9UI
    Private Const RT_RCDATA As UInteger = 10UI
    Private Const RT_MESSAGETABLE As UInteger = 11UI
    Private Const RT_GROUP_CURSOR As UInteger = 12UI
    Private Const RT_GROUP_ICON As UInteger = 14UI
    Private Const RT_VERSION As UInteger = 16UI
    Private Const RT_DLGINCLUDE As UInteger = 17UI
    Private Const RT_PLUGPLAY As UInteger = 19UI
    Private Const RT_VXD As UInteger = 20UI
    Private Const RT_ANICURSOR As UInteger = 21UI
    Private Const RT_ANIICON As UInteger = 22UI
    Private Const RT_HTML As UInteger = 23UI
    Private Const RT_MANIFEST As UInteger = 24UI

    ' =========================================================
    ' Public models
    ' =========================================================
    Public Class EntropyPoint
        Public Property BlockIndex As Integer
        Public Property Offset As Long
        Public Property Size As Integer
        Public Property Entropy As Double
    End Class

    Public Class BinaryEntropyResult
        Public Property FilePath As String = ""
        Public Property FileSize As Long
        Public Property BlockSize As Integer
        Public Property OverallEntropy As Double
        Public Property Points As New List(Of EntropyPoint)
        Public Property ErrorMessage As String = ""

        Public ReadOnly Property Success As Boolean
            Get
                Return String.IsNullOrWhiteSpace(ErrorMessage)
            End Get
        End Property
    End Class

    Public Class CompilerDetectionResult
        Implements IPeDisplayable

        Public Property IsValidPe As Boolean
        Public Property CompilerName As String = "Unknown"
        Public Property Confidence As Integer = 0
        Public Property DetectionType As String = "Unknown" ' Strong / Medium / Heuristic
        Public Property Evidence As New List(Of String)
        Public Property Notes As New List(Of String)

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.IsValidPe", IsValidPe.ToString()})
            rows.Add({$"{prefix}.CompilerName", CompilerName})
            rows.Add({$"{prefix}.Confidence", Confidence.ToString()})
            rows.Add({$"{prefix}.DetectionType", DetectionType})
            AppendSimpleList(rows, $"{prefix}.Evidence", Evidence, Function(s) s)
            AppendSimpleList(rows, $"{prefix}.Notes", Notes, Function(s) s)
        End Sub
    End Class

    Public Class PackerDetectionResult
        Implements IPeDisplayable

        Public Property IsValidPe As Boolean
        Public Property ProbablyPacked As Boolean
        Public Property PackerName As String = "Unknown"
        Public Property Confidence As Integer = 0
        Public Property DetectionType As String = "Unknown" ' Strong / Medium / Heuristic
        Public Property Reasons As New List(Of String)

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.IsValidPe", IsValidPe.ToString()})
            rows.Add({$"{prefix}.ProbablyPacked", ProbablyPacked.ToString()})
            rows.Add({$"{prefix}.PackerName", PackerName})
            rows.Add({$"{prefix}.Confidence", Confidence.ToString()})
            rows.Add({$"{prefix}.DetectionType", DetectionType})
            AppendSimpleList(rows, $"{prefix}.Reasons", Reasons, Function(s) s)
        End Sub
    End Class

    ' =========================================================
    ' Display support
    ' =========================================================
    ' Implemented by every model class below so the UI (DisplayForm.ViewPeInfo)
    ' can render a PeFileInfo as a flat list of (Field, Value) rows without
    ' walking the object graph via reflection. Each class explicitly decides
    ' its own field order, labels, and hex/decimal formatting instead of that
    ' being inferred at runtime from property names.
    Public Interface IPeDisplayable
        Sub AppendRows(rows As List(Of Object()), prefix As String)
    End Interface

    ' Caps how many entries of a list are expanded into individual rows before
    ' the rest are collapsed into a single "<truncated>" row. Protects the grid
    ' from huge tables (thousands of imports/exports/resources in some packed
    ' or .NET binaries).
    Private Const MaxDisplayCollectionItems As Integer = 128

    ' Expands a list of model objects into rows, one item at a time, via their
    ' own AppendRows implementation. Truncates past MaxDisplayCollectionItems.
    Private Sub AppendDisplayList(Of T As IPeDisplayable)(rows As List(Of Object()),
                                                           prefix As String,
                                                           items As List(Of T))
        If items Is Nothing OrElse items.Count = 0 Then
            rows.Add({prefix, "(empty)"})
            Return
        End If

        Dim shown As Integer = Math.Min(items.Count, MaxDisplayCollectionItems)
        For i As Integer = 0 To shown - 1
            items(i).AppendRows(rows, $"{prefix}[{i}]")
        Next

        If items.Count > shown Then
            rows.Add({prefix, $"<Collection truncated — showing {shown} of {items.Count}>"})
        End If
    End Sub

    ' Same idea as AppendDisplayList, but for lists of plain values (UInteger,
    ' UShort, String, ...) that have no AppendRows of their own — collapsed
    ' into a single comma-separated row via the supplied formatter.
    Private Sub AppendSimpleList(Of T)(rows As List(Of Object()),
                                       prefix As String,
                                       items As IEnumerable(Of T),
                                       formatter As Func(Of T, String))
        If items Is Nothing Then
            rows.Add({prefix, "(empty)"})
            Return
        End If

        Dim shownParts As New List(Of String)()
        Dim total As Integer = 0
        For Each it In items
            total += 1
            If shownParts.Count < MaxDisplayCollectionItems Then
                shownParts.Add(formatter(it))
            End If
        Next

        If total = 0 Then
            rows.Add({prefix, "(empty)"})
            Return
        End If

        Dim text As String = String.Join(", ", shownParts)
        If total > shownParts.Count Then
            text &= $"  <truncated — showing {shownParts.Count} of {total}>"
        End If
        rows.Add({prefix, text})
    End Sub

    ' Byte arrays render as inline hex when small, or a length placeholder
    ' when large — identical behavior to the old reflection walker's handling
    ' of Byte() properties (FileBytes, DosStubBytes, ...).
    Private Sub AppendByteArray(rows As List(Of Object()), prefix As String, bytes As Byte())
        If bytes Is Nothing Then
            rows.Add({prefix, "Nothing"})
        ElseIf bytes.Length <= 64 Then
            rows.Add({prefix, AppUtils.BytesToHex(bytes)})
        Else
            rows.Add({prefix, $"<Byte[{bytes.Length}]>"})
        End If
    End Sub

    ' ── Decoded flag helpers ────────────────────────────────────────────────
    Public Class DecodedFlags
        Implements IPeDisplayable

        ' Human-readable list of active flag names (e.g. {"EXECUTABLE_IMAGE","DLL"})
        Public Property Flags As New List(Of String)
        ' Raw numeric value
        Public Property RawValue As ULong

        Public Overrides Function ToString() As String
            Return If(Flags.Count > 0, String.Join(" | ", Flags), $"0x{RawValue:X}")
        End Function

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({prefix, ToString()})
        End Sub
    End Class

    ' ── Export directory ────────────────────────────────────────────────────
    Public Class ExportedFunction
        Implements IPeDisplayable

        Public Property Ordinal As UShort          ' actual ordinal (base-adjusted)
        Public Property OrdinalIndex As Integer    ' 0-based index in AddressOfFunctions
        Public Property Name As String = ""        ' empty = exported by ordinal only
        Public Property FunctionRva As UInteger
        Public Property IsForwarder As Boolean
        Public Property ForwarderString As String = "" ' e.g. "NTDLL.RtlAllocateHeap"

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Ordinal", Ordinal.ToString()})
            rows.Add({$"{prefix}.OrdinalIndex", OrdinalIndex.ToString()})
            rows.Add({$"{prefix}.Name", If(String.IsNullOrEmpty(Name), "(by ordinal only)", Name)})
            rows.Add({$"{prefix}.FunctionRva", $"0x{FunctionRva:X8}"})
            rows.Add({$"{prefix}.IsForwarder", IsForwarder.ToString()})
            If IsForwarder Then
                rows.Add({$"{prefix}.ForwarderString", ForwarderString})
            End If
        End Sub
    End Class

    Public Class ExportDirectory
        Implements IPeDisplayable

        Public Property TimeDateStamp As UInteger
        Public Property MajorVersion As UShort
        Public Property MinorVersion As UShort
        Public Property DllNameRva As UInteger
        Public Property DllName As String = ""
        Public Property OrdinalBase As UInteger
        Public Property NumberOfFunctions As UInteger
        Public Property NumberOfNames As UInteger
        Public Property Functions As New List(Of ExportedFunction)

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.DllName", DllName})
            rows.Add({$"{prefix}.DllNameRva", $"0x{DllNameRva:X8}"})
            rows.Add({$"{prefix}.TimeDateStamp", $"0x{TimeDateStamp:X8}"})
            rows.Add({$"{prefix}.MajorVersion", MajorVersion.ToString()})
            rows.Add({$"{prefix}.MinorVersion", MinorVersion.ToString()})
            rows.Add({$"{prefix}.OrdinalBase", OrdinalBase.ToString()})
            rows.Add({$"{prefix}.NumberOfFunctions", NumberOfFunctions.ToString()})
            rows.Add({$"{prefix}.NumberOfNames", NumberOfNames.ToString()})
            AppendDisplayList(rows, $"{prefix}.Functions", Functions)
        End Sub
    End Class

    ' ── Import directory ────────────────────────────────────────────────────
    Public Class ImportedFunction
        Implements IPeDisplayable

        Public Property Name As String = ""    ' empty = imported by ordinal
        Public Property Hint As UShort
        Public Property Ordinal As UShort      ' only valid when Name is empty
        Public Property ThunkRva As UInteger   ' RVA of the IAT slot

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Name", If(String.IsNullOrEmpty(Name), "(by ordinal only)", Name)})
            rows.Add({$"{prefix}.Hint", $"0x{Hint:X4}"})
            rows.Add({$"{prefix}.Ordinal", Ordinal.ToString()})
            rows.Add({$"{prefix}.ThunkRva", $"0x{ThunkRva:X8}"})
        End Sub
    End Class

    Public Class ImportDescriptor
        Implements IPeDisplayable

        Public Property DllName As String = ""
        Public Property TimeDateStamp As UInteger
        Public Property ForwarderChain As UInteger
        Public Property Functions As New List(Of ImportedFunction)
        ' True if the descriptor's TimeDateStamp is non-zero (bound import)
        Public ReadOnly Property IsBound As Boolean
            Get
                Return TimeDateStamp <> 0UI AndAlso TimeDateStamp <> &HFFFFFFFFUI
            End Get
        End Property

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.DllName", DllName})
            rows.Add({$"{prefix}.TimeDateStamp", $"0x{TimeDateStamp:X8}"})
            rows.Add({$"{prefix}.IsBound", IsBound.ToString()})
            rows.Add({$"{prefix}.ForwarderChain", ForwarderChain.ToString()})
            AppendDisplayList(rows, $"{prefix}.Functions", Functions)
        End Sub
    End Class

    ' Single import-table entry resolved by IAT thunk RVA — pairs the function
    ' record with the DLL it came from, since callers need both (e.g. to build
    ' "kernel32!CreateFileW") and the function record alone doesn't carry its
    ' owning descriptor.
    Public Class ImportThunkEntry
        Public Property ImportFunction As ImportedFunction
        Public Property DllName As String
    End Class

    ' ── Delay import directory ──────────────────────────────────────────────
    Public Class DelayImportDescriptor
        Implements IPeDisplayable

        Public Property DllName As String = ""
        Public Property Attributes As UInteger
        Public Property Functions As New List(Of ImportedFunction)

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.DllName", DllName})
            rows.Add({$"{prefix}.Attributes", $"0x{Attributes:X8}"})
            AppendDisplayList(rows, $"{prefix}.Functions", Functions)
        End Sub
    End Class

    ' ── Bound import directory ──────────────────────────────────────────────
    Public Class BoundImportEntry
        Implements IPeDisplayable

        Public Property DllName As String = ""
        Public Property TimeDateStamp As UInteger
        Public Property OffsetModuleName As UShort
        Public Property NumberOfModuleForwarderRefs As UShort

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.DllName", DllName})
            rows.Add({$"{prefix}.TimeDateStamp", $"0x{TimeDateStamp:X8}"})
            rows.Add({$"{prefix}.OffsetModuleName", $"0x{OffsetModuleName:X4}"})
            rows.Add({$"{prefix}.NumberOfModuleForwarderRefs", NumberOfModuleForwarderRefs.ToString()})
        End Sub
    End Class

    ' ── Resource directory ──────────────────────────────────────────────────
    Public Class ResourceEntry
        Implements IPeDisplayable

        Public Property Id As UInteger
        Public Property Name As String = ""       ' set when named, else Id is used
        Public Property IsDirectory As Boolean
        Public Property Children As New List(Of ResourceEntry)
        ' Leaf fields (IsDirectory = False)
        Public Property DataRva As UInteger
        Public Property DataSize As UInteger
        Public Property CodePage As UInteger

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Id", Id.ToString()})
            rows.Add({$"{prefix}.Name", If(String.IsNullOrEmpty(Name), "(unnamed)", Name)})
            rows.Add({$"{prefix}.IsDirectory", IsDirectory.ToString()})
            If IsDirectory Then
                AppendDisplayList(rows, $"{prefix}.Children", Children)
            Else
                rows.Add({$"{prefix}.DataRva", $"0x{DataRva:X8}"})
                rows.Add({$"{prefix}.DataSize", DataSize.ToString()})
                rows.Add({$"{prefix}.CodePage", CodePage.ToString()})
            End If
        End Sub
    End Class

    ' ── Exception directory (.pdata) ────────────────────────────────────────
    Public Class RuntimeFunction
        Implements IPeDisplayable

        Public Property BeginAddress As UInteger
        Public Property EndAddress As UInteger
        Public Property UnwindInfoAddress As UInteger

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.BeginAddress", $"0x{BeginAddress:X8}"})
            rows.Add({$"{prefix}.EndAddress", $"0x{EndAddress:X8}"})
            rows.Add({$"{prefix}.UnwindInfoAddress", $"0x{UnwindInfoAddress:X8}"})
        End Sub
    End Class

    ' ── Debug directory ─────────────────────────────────────────────────────
    Public Class DebugDirectoryEntry
        Implements IPeDisplayable

        Public Property Characteristics As UInteger
        Public Property TimeDateStamp As UInteger
        Public Property MajorVersion As UShort
        Public Property MinorVersion As UShort
        Public Property DebugType As UInteger
        Public Property DebugTypeName As String = ""
        Public Property SizeOfData As UInteger
        Public Property AddressOfRawData As UInteger
        Public Property PointerToRawData As UInteger
        ' CodeView / PDB fields (DebugType = 2)
        Public Property PdbPath As String = ""
        Public Property PdbGuid As String = ""
        Public Property PdbAge As UInteger

        ' Repro (DebugType = 16) — bytes are the reproducible-build hash.
        ' Presence alone signals /BREPRO was used; matching hashes across
        ' rebuilds prove byte-for-byte determinism.
        Public Property ReproHash As Byte()

        ' VC_FEATURE (DebugType = 12) — 5 x DWORD compiler telemetry.
        ' Order per Microsoft's dbgeng: Pre_VC++11, C/C++, /GS, /sdl, guardN.
        Public Property VcFeaturePreVcpp11 As UInteger
        Public Property VcFeatureCCpp As UInteger
        Public Property VcFeatureGs As UInteger
        Public Property VcFeatureSdl As UInteger
        Public Property VcFeatureGuardN As UInteger
        Public Property HasVcFeature As Boolean

        ' POGO (DebugType = 13) — profile-guided-optimization data.  Data
        ' starts with a signature (LTCG/PGI/PGO/PGU), followed by named
        ' section-order entries.  We record the signature and the first
        ' handful of entry names.
        Public Property PogoSignature As String = ""
        Public Property PogoEntries As New List(Of String)

        ' EX_DLLCHARACTERISTICS (DebugType = 20) — modern CET / CFI /
        ' forward-CFI hint bits that extend the fixed DllCharacteristics.
        Public Property ExDllCharacteristics As UInteger
        Public Property ExDllCharacteristicsDecoded As New DecodedFlags()
        Public Property HasExDllCharacteristics As Boolean

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Characteristics", $"0x{Characteristics:X8}"})
            rows.Add({$"{prefix}.TimeDateStamp", $"0x{TimeDateStamp:X8}"})
            rows.Add({$"{prefix}.MajorVersion", MajorVersion.ToString()})
            rows.Add({$"{prefix}.MinorVersion", MinorVersion.ToString()})
            rows.Add({$"{prefix}.DebugType", $"{DebugType} ({DebugTypeName})"})
            rows.Add({$"{prefix}.SizeOfData", SizeOfData.ToString()})
            rows.Add({$"{prefix}.AddressOfRawData", $"0x{AddressOfRawData:X8}"})
            rows.Add({$"{prefix}.PointerToRawData", $"0x{PointerToRawData:X8}"})
            If Not String.IsNullOrEmpty(PdbPath) Then
                rows.Add({$"{prefix}.PdbPath", PdbPath})
                rows.Add({$"{prefix}.PdbGuid", PdbGuid})
                rows.Add({$"{prefix}.PdbAge", PdbAge.ToString()})
            End If
            If ReproHash IsNot Nothing AndAlso ReproHash.Length > 0 Then
                Dim sb As New StringBuilder(ReproHash.Length * 2)
                For Each b In ReproHash : sb.Append(b.ToString("X2")) : Next
                rows.Add({$"{prefix}.ReproHash", sb.ToString()})
            End If
            If HasVcFeature Then
                rows.Add({$"{prefix}.VcFeature.PreVC++11", VcFeaturePreVcpp11.ToString()})
                rows.Add({$"{prefix}.VcFeature.C/C++", VcFeatureCCpp.ToString()})
                rows.Add({$"{prefix}.VcFeature./GS", VcFeatureGs.ToString()})
                rows.Add({$"{prefix}.VcFeature./sdl", VcFeatureSdl.ToString()})
                rows.Add({$"{prefix}.VcFeature.guardN", VcFeatureGuardN.ToString()})
            End If
            If Not String.IsNullOrEmpty(PogoSignature) Then
                rows.Add({$"{prefix}.PogoSignature", PogoSignature})
                For i As Integer = 0 To PogoEntries.Count - 1
                    rows.Add({$"{prefix}.PogoEntries[{i}]", PogoEntries(i)})
                Next
            End If
            If HasExDllCharacteristics Then
                rows.Add({$"{prefix}.ExDllCharacteristics", $"0x{ExDllCharacteristics:X8}"})
                ExDllCharacteristicsDecoded.AppendRows(rows, $"{prefix}.ExDllCharacteristics")
            End If
        End Sub
    End Class

    ' ── TLS directory ───────────────────────────────────────────────────────
    Public Class TlsDirectory
        Implements IPeDisplayable

        Public Property StartAddressOfRawData As ULong
        Public Property EndAddressOfRawData As ULong
        Public Property AddressOfIndex As ULong
        Public Property AddressOfCallBacks As ULong
        Public Property SizeOfZeroFill As UInteger
        Public Property Characteristics As UInteger
        Public Property CallbackRvas As New List(Of UInteger)

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.StartAddressOfRawData", $"0x{StartAddressOfRawData:X}"})
            rows.Add({$"{prefix}.EndAddressOfRawData", $"0x{EndAddressOfRawData:X}"})
            rows.Add({$"{prefix}.AddressOfIndex", $"0x{AddressOfIndex:X}"})
            rows.Add({$"{prefix}.AddressOfCallBacks", $"0x{AddressOfCallBacks:X}"})
            rows.Add({$"{prefix}.SizeOfZeroFill", SizeOfZeroFill.ToString()})
            rows.Add({$"{prefix}.Characteristics", $"0x{Characteristics:X8}"})
            AppendSimpleList(rows, $"{prefix}.CallbackRvas", CallbackRvas, Function(v) $"0x{v:X8}")
        End Sub
    End Class

    ' ── Load config directory ───────────────────────────────────────────────
    Public Class LoadConfigDirectory
        Implements IPeDisplayable

        Public Property Size As UInteger
        Public Property TimeDateStamp As UInteger
        Public Property MajorVersion As UShort
        Public Property MinorVersion As UShort
        Public Property GlobalFlagsClear As UInteger
        Public Property GlobalFlagsSet As UInteger
        Public Property CriticalSectionDefaultTimeout As UInteger
        Public Property DeCommitFreeBlockThreshold As ULong
        Public Property DeCommitTotalFreeThreshold As ULong
        Public Property LockPrefixTable As ULong
        Public Property MaximumAllocationSize As ULong
        Public Property VirtualMemoryThreshold As ULong
        Public Property ProcessAffinityMask As ULong
        Public Property ProcessHeapFlags As UInteger
        Public Property CSDVersion As UShort
        Public Property DependentLoadFlags As UShort
        Public Property EditList As ULong
        Public Property SecurityCookie As ULong
        Public Property SEHandlerTable As ULong
        Public Property SEHandlerCount As ULong
        ' CFG (Control Flow Guard) fields
        Public Property GuardCFCheckFunctionPointer As ULong
        Public Property GuardCFDispatchFunctionPointer As ULong
        Public Property GuardCFFunctionTable As ULong
        Public Property GuardCFFunctionCount As ULong
        Public Property GuardFlags As UInteger
        Public Property GuardFlagsDecoded As New DecodedFlags()
        ' CFG export suppression / longjump / EH continuation
        Public Property GuardAddressTakenIatEntryTable As ULong
        Public Property GuardAddressTakenIatEntryCount As ULong
        Public Property GuardLongJumpTargetTable As ULong
        Public Property GuardLongJumpTargetCount As ULong
        Public Property DynamicValueRelocTable As ULong
        Public Property CHPEMetadataPointer As ULong
        Public Property GuardRFFailureRoutine As ULong
        Public Property GuardRFFailureRoutineFunctionPointer As ULong
        Public Property DynamicValueRelocTableOffset As UInteger
        Public Property DynamicValueRelocTableSection As UShort
        Public Property GuardRFVerifyStackPointerFunctionPointer As ULong
        Public Property HotPatchTableOffset As UInteger
        Public Property EnclaveConfigurationPointer As ULong
        Public Property VolatileMetadataPointer As ULong
        Public Property GuardEHContinuationTable As ULong
        Public Property GuardEHContinuationCount As ULong

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Size", Size.ToString()})
            rows.Add({$"{prefix}.TimeDateStamp", $"0x{TimeDateStamp:X8}"})
            rows.Add({$"{prefix}.MajorVersion", MajorVersion.ToString()})
            rows.Add({$"{prefix}.MinorVersion", MinorVersion.ToString()})
            rows.Add({$"{prefix}.GlobalFlagsClear", $"0x{GlobalFlagsClear:X8}"})
            rows.Add({$"{prefix}.GlobalFlagsSet", $"0x{GlobalFlagsSet:X8}"})
            rows.Add({$"{prefix}.CriticalSectionDefaultTimeout", CriticalSectionDefaultTimeout.ToString()})
            rows.Add({$"{prefix}.DeCommitFreeBlockThreshold", $"0x{DeCommitFreeBlockThreshold:X}"})
            rows.Add({$"{prefix}.DeCommitTotalFreeThreshold", $"0x{DeCommitTotalFreeThreshold:X}"})
            rows.Add({$"{prefix}.LockPrefixTable", $"0x{LockPrefixTable:X}"})
            rows.Add({$"{prefix}.MaximumAllocationSize", $"0x{MaximumAllocationSize:X}"})
            rows.Add({$"{prefix}.VirtualMemoryThreshold", $"0x{VirtualMemoryThreshold:X}"})
            rows.Add({$"{prefix}.ProcessAffinityMask", $"0x{ProcessAffinityMask:X}"})
            rows.Add({$"{prefix}.ProcessHeapFlags", $"0x{ProcessHeapFlags:X8}"})
            rows.Add({$"{prefix}.CSDVersion", CSDVersion.ToString()})
            rows.Add({$"{prefix}.DependentLoadFlags", $"0x{DependentLoadFlags:X4}"})
            rows.Add({$"{prefix}.EditList", $"0x{EditList:X}"})
            rows.Add({$"{prefix}.SecurityCookie", $"0x{SecurityCookie:X}"})
            rows.Add({$"{prefix}.SEHandlerTable", $"0x{SEHandlerTable:X}"})
            rows.Add({$"{prefix}.SEHandlerCount", SEHandlerCount.ToString()})
            rows.Add({$"{prefix}.GuardCFCheckFunctionPointer", $"0x{GuardCFCheckFunctionPointer:X}"})
            rows.Add({$"{prefix}.GuardCFDispatchFunctionPointer", $"0x{GuardCFDispatchFunctionPointer:X}"})
            rows.Add({$"{prefix}.GuardCFFunctionTable", $"0x{GuardCFFunctionTable:X}"})
            rows.Add({$"{prefix}.GuardCFFunctionCount", GuardCFFunctionCount.ToString()})
            rows.Add({$"{prefix}.GuardFlags", $"0x{GuardFlags:X8}"})
            GuardFlagsDecoded.AppendRows(rows, $"{prefix}.GuardFlagsDecoded")
            rows.Add({$"{prefix}.GuardAddressTakenIatEntryTable", $"0x{GuardAddressTakenIatEntryTable:X}"})
            rows.Add({$"{prefix}.GuardAddressTakenIatEntryCount", GuardAddressTakenIatEntryCount.ToString()})
            rows.Add({$"{prefix}.GuardLongJumpTargetTable", $"0x{GuardLongJumpTargetTable:X}"})
            rows.Add({$"{prefix}.GuardLongJumpTargetCount", GuardLongJumpTargetCount.ToString()})
            rows.Add({$"{prefix}.DynamicValueRelocTable", $"0x{DynamicValueRelocTable:X}"})
            rows.Add({$"{prefix}.CHPEMetadataPointer", $"0x{CHPEMetadataPointer:X}"})
            rows.Add({$"{prefix}.GuardRFFailureRoutine", $"0x{GuardRFFailureRoutine:X}"})
            rows.Add({$"{prefix}.GuardRFFailureRoutineFunctionPointer", $"0x{GuardRFFailureRoutineFunctionPointer:X}"})
            rows.Add({$"{prefix}.DynamicValueRelocTableOffset", $"0x{DynamicValueRelocTableOffset:X8}"})
            rows.Add({$"{prefix}.DynamicValueRelocTableSection", DynamicValueRelocTableSection.ToString()})
            rows.Add({$"{prefix}.GuardRFVerifyStackPointerFunctionPointer", $"0x{GuardRFVerifyStackPointerFunctionPointer:X}"})
            rows.Add({$"{prefix}.HotPatchTableOffset", $"0x{HotPatchTableOffset:X8}"})
            rows.Add({$"{prefix}.EnclaveConfigurationPointer", $"0x{EnclaveConfigurationPointer:X}"})
            rows.Add({$"{prefix}.VolatileMetadataPointer", $"0x{VolatileMetadataPointer:X}"})
            rows.Add({$"{prefix}.GuardEHContinuationTable", $"0x{GuardEHContinuationTable:X}"})
            rows.Add({$"{prefix}.GuardEHContinuationCount", GuardEHContinuationCount.ToString()})
        End Sub
    End Class

    ' ── Base relocation ─────────────────────────────────────────────────────
    Public Class BaseRelocationBlock
        Implements IPeDisplayable

        Public Property PageRva As UInteger
        Public Property BlockSize As UInteger
        ' Each entry: low 12 bits = offset within page, high 4 bits = type
        Public Property Entries As New List(Of UShort)

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.PageRva", $"0x{PageRva:X8}"})
            rows.Add({$"{prefix}.BlockSize", BlockSize.ToString()})
            AppendSimpleList(rows, $"{prefix}.Entries", Entries,
                             Function(e) $"type={(e >> 12) And &HF} offset=0x{e And &HFFFUS:X3}")
        End Sub
    End Class

    ' ── Rich header ─────────────────────────────────────────────────────────
    Public Class RichEntry
        Implements IPeDisplayable

        Public Property ProductId As UShort
        Public Property BuildNumber As UShort
        Public Property Count As UInteger

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.ProductId", ProductId.ToString()})
            rows.Add({$"{prefix}.BuildNumber", BuildNumber.ToString()})
            rows.Add({$"{prefix}.Count", Count.ToString()})
        End Sub
    End Class

    Public Class RichHeader
        Implements IPeDisplayable

        Public Property XorKey As UInteger
        Public Property DanSOffset As Integer     ' file offset of DanS marker
        Public Property RichOffset As Integer     ' file offset of Rich marker
        Public Property Entries As New List(Of RichEntry)

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.XorKey", $"0x{XorKey:X8}"})
            rows.Add({$"{prefix}.DanSOffset", $"0x{DanSOffset:X8}"})
            rows.Add({$"{prefix}.RichOffset", $"0x{RichOffset:X8}"})
            AppendDisplayList(rows, $"{prefix}.Entries", Entries)
        End Sub
    End Class

    ' ── Overlay ─────────────────────────────────────────────────────────────
    Public Class OverlayInfo
        Implements IPeDisplayable

        Public Property HasOverlay As Boolean
        Public Property OverlayOffset As Long
        Public Property OverlaySize As Long
        Public Property Entropy As Double

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.HasOverlay", HasOverlay.ToString()})
            If HasOverlay Then
                rows.Add({$"{prefix}.OverlayOffset", $"0x{OverlayOffset:X}"})
                rows.Add({$"{prefix}.OverlaySize", OverlaySize.ToString()})
                rows.Add({$"{prefix}.Entropy", Entropy.ToString("F3")})
            End If
        End Sub
    End Class

    ' ── Certificate table entry (WIN_CERTIFICATE) ────────────────────────────
    ' PE data directory 4.  Unlike every other data directory whose entries
    ' live at RVAs inside a section, WIN_CERTIFICATE entries live at RAW
    ' FILE OFFSETS in the certificate table blob — this is why signatures
    ' are stripped when a file is memory-mapped.  Each WIN_CERTIFICATE
    ' header is:  DWORD Length; WORD Revision; WORD CertificateType;
    ' followed by (Length - 8) bytes of certificate data.  Entries are
    ' 8-byte aligned.
    Public Class CertificateEntry
        Implements IPeDisplayable

        Public Property Index As Integer
        Public Property Offset As Long                  ' raw file offset of this WIN_CERTIFICATE
        Public Property Length As UInteger              ' includes 8-byte header
        Public Property Revision As UShort              ' 0x0100 v1, 0x0200 v2
        Public Property CertificateType As UShort       ' 0x0002 = PKCS_SIGNED_DATA is what Authenticode uses
        Public Property TypeName As String = String.Empty
        Public Property RevisionName As String = String.Empty

        ' Populated when CertificateType == PKCS_SIGNED_DATA and SignedCms
        ' successfully decodes the blob.  Multiple signers are rare but
        ' possible (dual-signing) — all are captured.
        Public Property Signers As New List(Of CertificateSigner)
        Public Property ParseError As String = String.Empty

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Index", Index.ToString()})
            rows.Add({$"{prefix}.Offset", $"0x{Offset:X}"})
            rows.Add({$"{prefix}.Length", Length.ToString()})
            rows.Add({$"{prefix}.Revision", $"0x{Revision:X4} ({RevisionName})"})
            rows.Add({$"{prefix}.CertificateType", $"0x{CertificateType:X4} ({TypeName})"})
            If Not String.IsNullOrEmpty(ParseError) Then
                rows.Add({$"{prefix}.ParseError", ParseError})
            End If
            AppendDisplayList(rows, $"{prefix}.Signers", Signers)
        End Sub
    End Class

    Public Class CertificateSigner
        Implements IPeDisplayable

        Public Property Subject As String = String.Empty
        Public Property Issuer As String = String.Empty
        Public Property SerialNumber As String = String.Empty
        Public Property Thumbprint As String = String.Empty
        Public Property NotBefore As DateTime
        Public Property NotAfter As DateTime
        Public Property SignatureAlgorithm As String = String.Empty
        Public Property CounterSigners As New List(Of String)   ' each entry: "SubjectCN @ CounterSigTime"

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Subject", Subject})
            rows.Add({$"{prefix}.Issuer", Issuer})
            rows.Add({$"{prefix}.SerialNumber", SerialNumber})
            rows.Add({$"{prefix}.Thumbprint", Thumbprint})
            rows.Add({$"{prefix}.NotBefore", NotBefore.ToString("u")})
            rows.Add({$"{prefix}.NotAfter", NotAfter.ToString("u")})
            rows.Add({$"{prefix}.SignatureAlgorithm", SignatureAlgorithm})
            If CounterSigners.Count > 0 Then
                For i As Integer = 0 To CounterSigners.Count - 1
                    rows.Add({$"{prefix}.CounterSigners[{i}]", CounterSigners(i)})
                Next
            End If
        End Sub
    End Class

    ' ── CLR Runtime Header (IMAGE_COR20_HEADER) ──────────────────────────────
    ' PE data directory 14.  Fixed 72-byte structure — the metadata gateway
    ' for every managed binary.  RVAs inside point at the #~ metadata
    ' tables stream, strong-name signature blob, VTableFixups, managed
    ' resources, and (if present) the ManagedNativeHeader for ReadyToRun /
    ' NGen images.  We parse the header only — walking the metadata tables
    ' themselves is a separate multi-thousand-line spec.
    Public Class ClrHeaderInfo
        Implements IPeDisplayable

        Public Property Cb As UInteger                              ' should be 72
        Public Property MajorRuntimeVersion As UShort
        Public Property MinorRuntimeVersion As UShort
        Public Property MetaDataRva As UInteger
        Public Property MetaDataSize As UInteger
        Public Property Flags As UInteger
        Public Property FlagsDecoded As New DecodedFlags()
        ' The EntryPointToken union is either a metadata token or (if
        ' COMIMAGE_FLAGS_NATIVE_ENTRYPOINT is set) an unmanaged RVA.
        Public Property EntryPointTokenOrRva As UInteger
        Public Property ResourcesRva As UInteger
        Public Property ResourcesSize As UInteger
        Public Property StrongNameSignatureRva As UInteger
        Public Property StrongNameSignatureSize As UInteger
        Public Property CodeManagerTableRva As UInteger             ' reserved, must be zero
        Public Property CodeManagerTableSize As UInteger
        Public Property VTableFixupsRva As UInteger
        Public Property VTableFixupsSize As UInteger
        Public Property ExportAddressTableJumpsRva As UInteger
        Public Property ExportAddressTableJumpsSize As UInteger
        Public Property ManagedNativeHeaderRva As UInteger
        Public Property ManagedNativeHeaderSize As UInteger
        Public Property ParseError As String = String.Empty

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Cb", Cb.ToString()})
            rows.Add({$"{prefix}.RuntimeVersion", $"{MajorRuntimeVersion}.{MinorRuntimeVersion}"})
            rows.Add({$"{prefix}.MetaData", $"RVA=0x{MetaDataRva:X} Size={MetaDataSize}"})
            rows.Add({$"{prefix}.Flags", $"0x{Flags:X8}"})
            FlagsDecoded.AppendRows(rows, $"{prefix}.Flags")
            rows.Add({$"{prefix}.EntryPointTokenOrRva", $"0x{EntryPointTokenOrRva:X8}"})
            rows.Add({$"{prefix}.Resources", $"RVA=0x{ResourcesRva:X} Size={ResourcesSize}"})
            rows.Add({$"{prefix}.StrongNameSignature", $"RVA=0x{StrongNameSignatureRva:X} Size={StrongNameSignatureSize}"})
            rows.Add({$"{prefix}.CodeManagerTable", $"RVA=0x{CodeManagerTableRva:X} Size={CodeManagerTableSize}"})
            rows.Add({$"{prefix}.VTableFixups", $"RVA=0x{VTableFixupsRva:X} Size={VTableFixupsSize}"})
            rows.Add({$"{prefix}.ExportAddressTableJumps", $"RVA=0x{ExportAddressTableJumpsRva:X} Size={ExportAddressTableJumpsSize}"})
            rows.Add({$"{prefix}.ManagedNativeHeader", $"RVA=0x{ManagedNativeHeaderRva:X} Size={ManagedNativeHeaderSize}"})
            If Not String.IsNullOrEmpty(ParseError) Then
                rows.Add({$"{prefix}.ParseError", ParseError})
            End If
        End Sub
    End Class

    ' ── COFF Symbol Table entry ──────────────────────────────────────────────
    ' Nearly always stripped in modern release binaries (IMAGE_FILE_LOCAL_SYMS_
    ' STRIPPED) but non-zero on some drivers, MinGW builds, and static libs.
    ' Each symbol is an 18-byte record; long names are stored in a trailing
    ' string table pointed to by the record's Offset field.
    Public Class CoffSymbolEntry
        Implements IPeDisplayable

        Public Property Index As Integer
        Public Property Name As String = String.Empty
        Public Property Value As UInteger
        Public Property SectionNumber As Short          ' can be negative sentinel (ABS/DEBUG/UNDEF)
        Public Property SectionName As String = String.Empty
        Public Property Type As UShort
        Public Property StorageClass As Byte
        Public Property StorageClassName As String = String.Empty
        Public Property NumberOfAuxSymbols As Byte

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Index", Index.ToString()})
            rows.Add({$"{prefix}.Name", Name})
            rows.Add({$"{prefix}.Value", $"0x{Value:X}"})
            rows.Add({$"{prefix}.SectionNumber", $"{SectionNumber} ({SectionName})"})
            rows.Add({$"{prefix}.Type", $"0x{Type:X4}"})
            rows.Add({$"{prefix}.StorageClass", $"{StorageClass} ({StorageClassName})"})
            rows.Add({$"{prefix}.NumberOfAuxSymbols", NumberOfAuxSymbols.ToString()})
        End Sub
    End Class

    ' ── Main PE model ────────────────────────────────────────────────────────
    Public Class PeFileInfo
        Implements IPeDisplayable

        Public Property FilePath As String = ""
        Public Property FileBytes As Byte()
        Public Property IsValidPe As Boolean
        Public Property ParseError As String = ""

        ' Headers
        Public Property DosHeader As New ImageDosHeader()
        Public Property DosStubBytes As Byte()          ' raw bytes of the DOS stub program
        Public Property NtHeadersOffset As Integer
        Public Property Signature As UInteger
        Public Property CoffHeader As New ImageFileHeader()
        Public Property OptionalHeader As New ImageOptionalHeader()
        Public Property DataDirectories As New List(Of ImageDataDirectory)
        Public Property Sections As New List(Of SectionHeader)

        ' Rich header (may be Nothing if not present)
        Public Property RichHeader As RichHeader

        ' Backward-compat shim so existing callers of .RichHeaderEntries still compile
        Public ReadOnly Property RichHeaderEntries As List(Of RichEntry)
            Get
                Return If(RichHeader IsNot Nothing, RichHeader.Entries, New List(Of RichEntry)())
            End Get
        End Property

        ' Parsed directories
        Public Property ExportDirectory As ExportDirectory          ' Nothing if absent
        Public Property ImportDescriptors As New List(Of ImportDescriptor)
        Public Property DelayImportDescriptors As New List(Of DelayImportDescriptor)
        Public Property BoundImports As New List(Of BoundImportEntry)
        Public Property Resources As New List(Of ResourceEntry)     ' top-level type entries
        Public Property RuntimeFunctions As New List(Of RuntimeFunction)
        Public Property DebugEntries As New List(Of DebugDirectoryEntry)
        Public Property TlsDirectory As TlsDirectory                ' Nothing if absent
        Public Property LoadConfigDirectory As LoadConfigDirectory  ' Nothing if absent
        Public Property BaseRelocations As New List(Of BaseRelocationBlock)
        Public Property Overlay As New OverlayInfo()

        ' Additional parsed structures.  IsDotNet stays a DataDirectories(14)
        ' presence check — ClrHeader is populated ONLY when that same
        ' directory both exists AND parses cleanly, so any code path that
        ' just wants "is this a managed binary" reads IsDotNet as before.
        Public Property Certificates As New List(Of CertificateEntry)
        Public Property ClrHeader As ClrHeaderInfo                  ' Nothing if not .NET or parse failed
        Public Property CoffSymbols As New List(Of CoffSymbolEntry)

        ' Helpers
        Public ReadOnly Property IsPe32Plus As Boolean
            Get
                Return OptionalHeader.Magic = &H20BUS
            End Get
        End Property

        Public ReadOnly Property IsDotNet As Boolean
            Get
                If DataDirectories.Count > 14 Then
                    Return DataDirectories(14).VirtualAddress <> 0UI AndAlso DataDirectories(14).Size <> 0UI
                End If
                Return False
            End Get
        End Property

        ' ── Cached RVA lookup indexes ────────────────────────────────────────
        ' Resolving a branch/call target used to mean a linear scan over
        ' ExportDirectory.Functions and/or every ImportDescriptor's Functions
        ' list, repeated for every single call/jmp/jcc instruction. That's
        ' O(instructions × exports) and O(instructions × imports) — for a
        ' file with a large import or export table, the cost of disassembly
        ' scales with table size, not just instruction count, which is why
        ' file size alone never predicted how long a disassembly would take.
        ' These dictionaries are built once (lazily, on first use) and reused
        ' for the lifetime of this PeFileInfo instance — including across the
        ' repeat calls GetOrParsePe already caches per file path — turning
        ' every one of those lookups into O(1).
        Private _exportRvaIndex As Dictionary(Of ULong, ExportedFunction) = Nothing
        Private _importThunkIndex As Dictionary(Of ULong, ImportThunkEntry) = Nothing

        Public Function GetExportRvaIndex() As Dictionary(Of ULong, ExportedFunction)
            If _exportRvaIndex Is Nothing Then
                Dim idx As New Dictionary(Of ULong, ExportedFunction)()
                If ExportDirectory IsNot Nothing AndAlso ExportDirectory.Functions IsNot Nothing Then
                    For Each fn In ExportDirectory.Functions
                        If fn Is Nothing Then Continue For
                        Dim rva As ULong = CULng(fn.FunctionRva)
                        ' First entry wins on a duplicate RVA (matches the
                        ' original FirstOrDefault scan behavior).
                        If Not idx.ContainsKey(rva) Then
                            idx(rva) = fn
                        End If
                    Next
                End If
                _exportRvaIndex = idx
            End If
            Return _exportRvaIndex
        End Function

        Public Function GetImportThunkIndex() As Dictionary(Of ULong, ImportThunkEntry)
            If _importThunkIndex Is Nothing Then
                Dim idx As New Dictionary(Of ULong, ImportThunkEntry)()
                If ImportDescriptors IsNot Nothing Then
                    For Each desc In ImportDescriptors
                        If desc Is Nothing OrElse desc.Functions Is Nothing Then Continue For
                        For Each fn In desc.Functions
                            If fn Is Nothing Then Continue For
                            Dim rva As ULong = CULng(fn.ThunkRva)
                            If Not idx.ContainsKey(rva) Then
                                idx(rva) = New ImportThunkEntry With {
                                    .ImportFunction = fn,
                                    .DllName = desc.DllName
                                }
                            End If
                        Next
                    Next
                End If
                _importThunkIndex = idx
            End If
            Return _importThunkIndex
        End Function

        Public Function RvaToOffset(rva As UInteger) As Integer
            For Each s In Sections
                Dim startRva = s.VirtualAddress
                ' Use VirtualSize as the in-memory range limit (PE spec). When
                ' VirtualSize is zero some linkers emit only SizeOfRawData, so
                ' fall back to that rather than treating the section as empty.
                Dim virtualLen = If(s.VirtualSize <> 0UI, s.VirtualSize, s.SizeOfRawData)
                Dim endRva = s.VirtualAddress + virtualLen
                If rva >= startRva AndAlso rva < endRva Then
                    ' Guard: the translated file offset must lie within the raw data.
                    Dim fileOff = CInt((rva - s.VirtualAddress) + s.PointerToRawData)
                    If fileOff >= 0 AndAlso fileOff < CInt(s.PointerToRawData + s.SizeOfRawData) Then
                        Return fileOff
                    End If
                End If
            Next
            Return -1
        End Function

        Public Function FindSectionForRva(rva As UInteger) As SectionHeader
            For Each s In Sections
                Dim startRva = s.VirtualAddress
                ' Mirror the VirtualSize logic from RvaToOffset.
                Dim virtualLen = If(s.VirtualSize <> 0UI, s.VirtualSize, s.SizeOfRawData)
                Dim endRva = s.VirtualAddress + virtualLen
                If rva >= startRva AndAlso rva < endRva Then
                    Return s
                End If
            Next
            Return Nothing
        End Function

        ' Convenience: get the raw bytes of a section.
        ' Clamped to VirtualSize (when known) as well as SizeOfRawData — mirrors
        ' the same PE-spec guard already used by RvaToOffset/FindSectionForRva.
        ' SizeOfRawData is the on-disk size and is commonly padded up to the
        ' linker's file alignment; the padding past VirtualSize is normally
        ' zero-fill, not real code or data. Callers that disassemble these bytes
        ' (DisassembleSection, DisassembleFunctionAtRva) would otherwise walk into
        ' that padding and decode garbage out of it.
        Public Function GetSectionBytes(sec As SectionHeader) As Byte()
            If sec Is Nothing OrElse FileBytes Is Nothing Then Return Array.Empty(Of Byte)()
            If sec.PointerToRawData = 0 OrElse sec.SizeOfRawData = 0 Then Return Array.Empty(Of Byte)()
            Dim offset = CInt(sec.PointerToRawData)
            Dim effectiveLen As UInteger = If(sec.VirtualSize <> 0UI,
                                              Math.Min(sec.VirtualSize, sec.SizeOfRawData),
                                              sec.SizeOfRawData)
            Dim size = CInt(Math.Min(effectiveLen, CUInt(FileBytes.Length - offset)))
            If size <= 0 Then Return Array.Empty(Of Byte)()
            Dim buf(size - 1) As Byte
            Buffer.BlockCopy(FileBytes, offset, buf, 0, size)
            Return buf
        End Function

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.FilePath", FilePath})
            AppendByteArray(rows, $"{prefix}.FileBytes", FileBytes)
            rows.Add({$"{prefix}.IsValidPe", IsValidPe.ToString()})
            If Not String.IsNullOrEmpty(ParseError) Then
                rows.Add({$"{prefix}.ParseError", ParseError})
            End If

            DosHeader.AppendRows(rows, $"{prefix}.DosHeader")
            AppendByteArray(rows, $"{prefix}.DosStubBytes", DosStubBytes)
            rows.Add({$"{prefix}.NtHeadersOffset", $"0x{NtHeadersOffset:X8}"})
            rows.Add({$"{prefix}.Signature", $"0x{Signature:X8}"})
            CoffHeader.AppendRows(rows, $"{prefix}.CoffHeader")
            OptionalHeader.AppendRows(rows, $"{prefix}.OptionalHeader")
            AppendDisplayList(rows, $"{prefix}.DataDirectories", DataDirectories)
            AppendDisplayList(rows, $"{prefix}.Sections", Sections)

            If RichHeader IsNot Nothing Then
                RichHeader.AppendRows(rows, $"{prefix}.RichHeader")
            End If

            If ExportDirectory IsNot Nothing Then
                ExportDirectory.AppendRows(rows, $"{prefix}.ExportDirectory")
            End If
            AppendDisplayList(rows, $"{prefix}.ImportDescriptors", ImportDescriptors)
            AppendDisplayList(rows, $"{prefix}.DelayImportDescriptors", DelayImportDescriptors)
            AppendDisplayList(rows, $"{prefix}.BoundImports", BoundImports)
            AppendDisplayList(rows, $"{prefix}.Resources", Resources)
            AppendDisplayList(rows, $"{prefix}.RuntimeFunctions", RuntimeFunctions)
            AppendDisplayList(rows, $"{prefix}.DebugEntries", DebugEntries)

            If TlsDirectory IsNot Nothing Then
                TlsDirectory.AppendRows(rows, $"{prefix}.TlsDirectory")
            End If
            If LoadConfigDirectory IsNot Nothing Then
                LoadConfigDirectory.AppendRows(rows, $"{prefix}.LoadConfigDirectory")
            End If
            AppendDisplayList(rows, $"{prefix}.BaseRelocations", BaseRelocations)
            Overlay.AppendRows(rows, $"{prefix}.Overlay")

            AppendDisplayList(rows, $"{prefix}.Certificates", Certificates)
            If ClrHeader IsNot Nothing Then
                ClrHeader.AppendRows(rows, $"{prefix}.ClrHeader")
            End If
            AppendDisplayList(rows, $"{prefix}.CoffSymbols", CoffSymbols)

            rows.Add({$"{prefix}.IsPe32Plus", IsPe32Plus.ToString()})
            rows.Add({$"{prefix}.IsDotNet", IsDotNet.ToString()})
        End Sub
    End Class

    ' ── Header sub-models ────────────────────────────────────────────────────
    Public Class ImageDosHeader
        Implements IPeDisplayable

        Public Property EMagic As UShort
        Public Property ECblp As UShort
        Public Property ECp As UShort
        Public Property ECrlc As UShort
        Public Property ECparhdr As UShort
        Public Property EMinalloc As UShort
        Public Property EMaxalloc As UShort
        Public Property ESs As UShort
        Public Property ESp As UShort
        Public Property ECsum As UShort
        Public Property EIp As UShort
        Public Property ECs As UShort
        Public Property ELfarlc As UShort
        Public Property EOvno As UShort
        Public Property ERes As UShort()
        Public Property EOemid As UShort
        Public Property EOeminfo As UShort
        Public Property ERes2 As UShort()
        Public Property ELfanew As Integer

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.EMagic", $"0x{EMagic:X4}" & If(EMagic = &H5A4D, " (MZ)", "")})
            rows.Add({$"{prefix}.ECblp", ECblp.ToString()})
            rows.Add({$"{prefix}.ECp", ECp.ToString()})
            rows.Add({$"{prefix}.ECrlc", ECrlc.ToString()})
            rows.Add({$"{prefix}.ECparhdr", ECparhdr.ToString()})
            rows.Add({$"{prefix}.EMinalloc", EMinalloc.ToString()})
            rows.Add({$"{prefix}.EMaxalloc", EMaxalloc.ToString()})
            rows.Add({$"{prefix}.ESs", $"0x{ESs:X4}"})
            rows.Add({$"{prefix}.ESp", $"0x{ESp:X4}"})
            rows.Add({$"{prefix}.ECsum", $"0x{ECsum:X4}"})
            rows.Add({$"{prefix}.EIp", $"0x{EIp:X4}"})
            rows.Add({$"{prefix}.ECs", $"0x{ECs:X4}"})
            rows.Add({$"{prefix}.ELfarlc", $"0x{ELfarlc:X4}"})
            rows.Add({$"{prefix}.EOvno", EOvno.ToString()})
            AppendSimpleList(rows, $"{prefix}.ERes", ERes, Function(v) $"0x{v:X4}")
            rows.Add({$"{prefix}.EOemid", EOemid.ToString()})
            rows.Add({$"{prefix}.EOeminfo", $"0x{EOeminfo:X4}"})
            AppendSimpleList(rows, $"{prefix}.ERes2", ERes2, Function(v) $"0x{v:X4}")
            rows.Add({$"{prefix}.ELfanew", $"0x{ELfanew:X8}"})
        End Sub
    End Class

    Public Class ImageFileHeader
        Implements IPeDisplayable

        Public Property Machine As UShort
        Public Property MachineDescription As String = ""     ' human-readable
        Public Property NumberOfSections As UShort
        Public Property TimeDateStamp As UInteger
        Public Property TimeDateStampUtc As DateTime          ' decoded
        Public Property PointerToSymbolTable As UInteger
        Public Property NumberOfSymbols As UInteger
        Public Property SizeOfOptionalHeader As UShort
        Public Property Characteristics As UShort
        Public Property CharacteristicsDecoded As New DecodedFlags()

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Machine", $"0x{Machine:X4} ({MachineDescription})"})
            rows.Add({$"{prefix}.NumberOfSections", NumberOfSections.ToString()})
            rows.Add({$"{prefix}.TimeDateStamp", $"0x{TimeDateStamp:X8} ({TimeDateStampUtc:u})"})
            rows.Add({$"{prefix}.PointerToSymbolTable", $"0x{PointerToSymbolTable:X8}"})
            rows.Add({$"{prefix}.NumberOfSymbols", NumberOfSymbols.ToString()})
            rows.Add({$"{prefix}.SizeOfOptionalHeader", SizeOfOptionalHeader.ToString()})
            rows.Add({$"{prefix}.Characteristics", $"0x{Characteristics:X4}"})
            CharacteristicsDecoded.AppendRows(rows, $"{prefix}.CharacteristicsDecoded")
        End Sub
    End Class

    Public Class ImageOptionalHeader
        Implements IPeDisplayable

        Public Property Magic As UShort
        Public Property MajorLinkerVersion As Byte
        Public Property MinorLinkerVersion As Byte
        Public Property SizeOfCode As UInteger
        Public Property SizeOfInitializedData As UInteger
        Public Property SizeOfUninitializedData As UInteger
        Public Property AddressOfEntryPoint As UInteger
        Public Property BaseOfCode As UInteger
        Public Property BaseOfData As UInteger?  ' PE32 only

        Public Property ImageBase As ULong
        Public Property SectionAlignment As UInteger
        Public Property FileAlignment As UInteger
        Public Property MajorOperatingSystemVersion As UShort
        Public Property MinorOperatingSystemVersion As UShort
        Public Property MajorImageVersion As UShort
        Public Property MinorImageVersion As UShort
        Public Property MajorSubsystemVersion As UShort
        Public Property MinorSubsystemVersion As UShort
        Public Property Win32VersionValue As UInteger
        Public Property SizeOfImage As UInteger
        Public Property SizeOfHeaders As UInteger
        Public Property CheckSum As UInteger
        Public Property Subsystem As UShort
        Public Property SubsystemDescription As String = ""  ' human-readable
        Public Property DllCharacteristics As UShort
        Public Property DllCharacteristicsDecoded As New DecodedFlags()

        Public Property SizeOfStackReserve As ULong
        Public Property SizeOfStackCommit As ULong
        Public Property SizeOfHeapReserve As ULong
        Public Property SizeOfHeapCommit As ULong
        Public Property LoaderFlags As UInteger
        Public Property NumberOfRvaAndSizes As UInteger

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Magic", $"0x{Magic:X4}"})
            rows.Add({$"{prefix}.MajorLinkerVersion", MajorLinkerVersion.ToString()})
            rows.Add({$"{prefix}.MinorLinkerVersion", MinorLinkerVersion.ToString()})
            rows.Add({$"{prefix}.SizeOfCode", $"0x{SizeOfCode:X8}"})
            rows.Add({$"{prefix}.SizeOfInitializedData", $"0x{SizeOfInitializedData:X8}"})
            rows.Add({$"{prefix}.SizeOfUninitializedData", $"0x{SizeOfUninitializedData:X8}"})
            rows.Add({$"{prefix}.AddressOfEntryPoint", $"0x{AddressOfEntryPoint:X8}"})
            rows.Add({$"{prefix}.BaseOfCode", $"0x{BaseOfCode:X8}"})
            If BaseOfData.HasValue Then
                rows.Add({$"{prefix}.BaseOfData", $"0x{BaseOfData.Value:X8}"})
            End If

            rows.Add({$"{prefix}.ImageBase", $"0x{ImageBase:X}"})
            rows.Add({$"{prefix}.SectionAlignment", $"0x{SectionAlignment:X8}"})
            rows.Add({$"{prefix}.FileAlignment", $"0x{FileAlignment:X8}"})
            rows.Add({$"{prefix}.MajorOperatingSystemVersion", MajorOperatingSystemVersion.ToString()})
            rows.Add({$"{prefix}.MinorOperatingSystemVersion", MinorOperatingSystemVersion.ToString()})
            rows.Add({$"{prefix}.MajorImageVersion", MajorImageVersion.ToString()})
            rows.Add({$"{prefix}.MinorImageVersion", MinorImageVersion.ToString()})
            rows.Add({$"{prefix}.MajorSubsystemVersion", MajorSubsystemVersion.ToString()})
            rows.Add({$"{prefix}.MinorSubsystemVersion", MinorSubsystemVersion.ToString()})
            rows.Add({$"{prefix}.Win32VersionValue", Win32VersionValue.ToString()})
            rows.Add({$"{prefix}.SizeOfImage", $"0x{SizeOfImage:X8}"})
            rows.Add({$"{prefix}.SizeOfHeaders", $"0x{SizeOfHeaders:X8}"})
            rows.Add({$"{prefix}.CheckSum", $"0x{CheckSum:X8}"})
            rows.Add({$"{prefix}.Subsystem", $"{Subsystem} ({SubsystemDescription})"})
            rows.Add({$"{prefix}.DllCharacteristics", $"0x{DllCharacteristics:X4}"})
            DllCharacteristicsDecoded.AppendRows(rows, $"{prefix}.DllCharacteristicsDecoded")

            rows.Add({$"{prefix}.SizeOfStackReserve", $"0x{SizeOfStackReserve:X}"})
            rows.Add({$"{prefix}.SizeOfStackCommit", $"0x{SizeOfStackCommit:X}"})
            rows.Add({$"{prefix}.SizeOfHeapReserve", $"0x{SizeOfHeapReserve:X}"})
            rows.Add({$"{prefix}.SizeOfHeapCommit", $"0x{SizeOfHeapCommit:X}"})
            rows.Add({$"{prefix}.LoaderFlags", $"0x{LoaderFlags:X8}"})
            rows.Add({$"{prefix}.NumberOfRvaAndSizes", NumberOfRvaAndSizes.ToString()})
        End Sub
    End Class

    Public Class ImageDataDirectory
        Implements IPeDisplayable

        Public Property Index As Integer
        Public Property Name As String = ""
        Public Property VirtualAddress As UInteger
        Public Property Size As UInteger

        Public ReadOnly Property IsPresent As Boolean
            Get
                Return VirtualAddress <> 0UI AndAlso Size <> 0UI
            End Get
        End Property

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Name", $"[{Index}] {Name}"})
            rows.Add({$"{prefix}.VirtualAddress", $"0x{VirtualAddress:X8}"})
            rows.Add({$"{prefix}.Size", Size.ToString()})
            rows.Add({$"{prefix}.IsPresent", IsPresent.ToString()})
        End Sub
    End Class

    Public Class SectionHeader
        Implements IPeDisplayable

        Public Property Name As String
        Public Property VirtualSize As UInteger
        Public Property VirtualAddress As UInteger
        Public Property SizeOfRawData As UInteger
        Public Property PointerToRawData As UInteger
        Public Property PointerToRelocations As UInteger
        Public Property PointerToLinenumbers As UInteger
        Public Property NumberOfRelocations As UShort
        Public Property NumberOfLinenumbers As UShort
        Public Property Characteristics As UInteger
        Public Property CharacteristicsDecoded As New DecodedFlags()
        Public Property Entropy As Double    ' Shannon entropy of raw section bytes

        Public Sub AppendRows(rows As List(Of Object()), prefix As String) Implements IPeDisplayable.AppendRows
            rows.Add({$"{prefix}.Name", Name})
            rows.Add({$"{prefix}.VirtualAddress", $"0x{VirtualAddress:X8}"})
            rows.Add({$"{prefix}.VirtualSize", $"0x{VirtualSize:X8}"})
            rows.Add({$"{prefix}.PointerToRawData", $"0x{PointerToRawData:X8}"})
            rows.Add({$"{prefix}.SizeOfRawData", $"0x{SizeOfRawData:X8}"})
            rows.Add({$"{prefix}.Characteristics", $"0x{Characteristics:X8}"})
            CharacteristicsDecoded.AppendRows(rows, $"{prefix}.CharacteristicsDecoded")
            rows.Add({$"{prefix}.Entropy", Entropy.ToString("F3")})
            ' PointerToRelocations/PointerToLinenumbers/NumberOfRelocations/
            ' NumberOfLinenumbers are legacy COFF object-file fields that are
            ' always zero in image files — intentionally omitted.
        End Sub
    End Class

    Private ReadOnly KnownNoReturnFunctions As New HashSet(Of String)(
    StringComparer.OrdinalIgnoreCase
            ) From {
                "rtlraisestatus",
                "rtlfailfast",
                "rtlfailfast2",
                "rtlreportcriticalfailure",
                "ntterminateprocess",
                "ntterminatejobobject",
                "zwterminateprocess",
                "terminateprocess",
                "exitprocess",
                "exitthread",
                "terminatethread",
                "raisefailfastexception",
                "fatalappexitw",
                "fatalappexita",
                "abort",
                "_exit",
                "_cexit"
            }

    Public Class CallGraph
        Public Property Root As String
        Public Property Calls As New HashSet(Of String)
    End Class

    ' Node in the module call graph.
    '
    ' Post-build layout is sorted-array-based rather than HashSet-based:
    ' every edge collection ends up as a compact, immutable array keyed by
    ' Array.BinarySearch for lookups.  Two reasons that matters here:
    '   1. External callee names are interned once per graph into
    '      ModuleCallGraph.ExternalNames, so each node only pays an Integer
    '      index per external edge instead of a String reference — the same
    '      "KERNEL32!GetLastError" string shared across every one of its
    '      callers lives exactly once in memory.
    '   2. The analysis cap in BuildModuleCallGraph can now be lifted
    '      (maxNodes:=-1 in DisassembleDotTextAsync) without the per-node
    '      cost blowing up — HashSets had an ~80-byte object overhead
    '      regardless of content, which was fine at 20K nodes but added up
    '      quickly past 100K.
    '
    ' Mutation during BuildModuleCallGraph goes through AddInternalCallee /
    ' AddExternalCallee, which route into transient builder HashSets.  The
    ' Compact() pass on ModuleCallGraph sorts and drops those builders.
    ' Consumers that iterate the final arrays treat them as sorted and
    ' deduplicated.
    '
    ' A node holds a back-reference to its ParentGraph so the string-table
    ' lookup in the ExternalCallees iterator stays encapsulated — consumers
    ' keep enumerating names directly.  This creates a cycle (graph -> node
    ' -> graph), harmless under GC but worth flagging if the graph ever
    ' becomes directly serializable: System.Text.Json / Newtonsoft.Json
    ' would infinite-recurse without a [JsonIgnore]-equivalent on
    ' ParentGraph.  The existing exporter walks fields manually and is
    ' unaffected.
    Public NotInheritable Class CallGraphNodeEx
        Public Property RVA As ULong
        Public Property Name As String = ""

        Public Property InternalCallees As ULong() = Array.Empty(Of ULong)()
        Public Property ExternalCalleeIndices As Integer() = Array.Empty(Of Integer)()
        Public Property ParentGraph As ModuleCallGraph

        ' Builder-only state, nulled by CompactCallees.  Kept as HashSets
        ' rather than Lists so Add() dedupes in O(1) without needing to
        ' walk the set — a hot function called 50 times from the same
        ' caller otherwise adds 50 duplicate RVAs that we'd have to filter
        ' out later anyway.
        Private _internalBuilder As HashSet(Of ULong)
        Private _externalIndexBuilder As HashSet(Of Integer)

        Friend Sub AddInternalCallee(rva As ULong)
            If _internalBuilder Is Nothing Then
                _internalBuilder = New HashSet(Of ULong)()
            End If
            _internalBuilder.Add(rva)
        End Sub

        Friend Sub AddExternalCallee(name As String, graph As ModuleCallGraph)
            If graph Is Nothing OrElse String.IsNullOrEmpty(name) Then Return
            Dim idx As Integer = graph.GetOrAddExternalIndex(name)
            If _externalIndexBuilder Is Nothing Then
                _externalIndexBuilder = New HashSet(Of Integer)()
            End If
            _externalIndexBuilder.Add(idx)
        End Sub

        Friend Sub CompactCallees()
            If _internalBuilder IsNot Nothing AndAlso _internalBuilder.Count > 0 Then
                Dim arr(_internalBuilder.Count - 1) As ULong
                _internalBuilder.CopyTo(arr)
                Array.Sort(arr)
                InternalCallees = arr
            Else
                InternalCallees = Array.Empty(Of ULong)()
            End If
            _internalBuilder = Nothing

            If _externalIndexBuilder IsNot Nothing AndAlso _externalIndexBuilder.Count > 0 Then
                Dim arr(_externalIndexBuilder.Count - 1) As Integer
                _externalIndexBuilder.CopyTo(arr)
                Array.Sort(arr)
                ExternalCalleeIndices = arr
            Else
                ExternalCalleeIndices = Array.Empty(Of Integer)()
            End If
            _externalIndexBuilder = Nothing
        End Sub

        ' Lazy iterator over external callee names via ParentGraph's string
        ' table — consumers get names (which is what they want) while the
        ' node stays small (indices only).  Returns nothing when the graph
        ' hasn't been Compact()'d yet, which is a programming error we
        ' tolerate silently here rather than throwing from a hot UI path.
        Public ReadOnly Iterator Property ExternalCallees As IEnumerable(Of String)
            Get
                If ParentGraph Is Nothing Then Return
                Dim names = ParentGraph.ExternalNames
                If names Is Nothing OrElse names.Length = 0 Then Return
                For Each idx In ExternalCalleeIndices
                    If idx >= 0 AndAlso idx < names.Length Then
                        Yield names(idx)
                    End If
                Next
            End Get
        End Property
    End Class

    Public NotInheritable Class ModuleCallGraph
        Public Property Nodes As New Dictionary(Of ULong, CallGraphNodeEx)()
        Public Property RootFunctions As New HashSet(Of ULong)()

        ' Deduplicated external callee names shared across every node in
        ' this graph.  Populated by Compact() from the per-build _nameList.
        ' Nodes point into this via ExternalCalleeIndices.
        Public Property ExternalNames As String() = Array.Empty(Of String)()

        Private _externalNameToIndex As Dictionary(Of String, Integer)
        Private _externalNameList As List(Of String)

        Friend Function GetOrAddExternalIndex(name As String) As Integer
            If _externalNameToIndex Is Nothing Then
                _externalNameToIndex = New Dictionary(Of String, Integer)(StringComparer.OrdinalIgnoreCase)
                _externalNameList = New List(Of String)()
            End If
            Dim idx As Integer
            If _externalNameToIndex.TryGetValue(name, idx) Then Return idx
            idx = _externalNameList.Count
            _externalNameList.Add(name)
            _externalNameToIndex(name) = idx
            Return idx
        End Function

        ' Freezes the graph: externalizes the name table, compacts every
        ' node's edge builders into sorted immutable arrays, and wires up
        ' each node's ParentGraph back-reference.  Must be called exactly
        ' once at the end of BuildModuleCallGraph.
        Public Sub Compact()
            If _externalNameList IsNot Nothing Then
                ExternalNames = _externalNameList.ToArray()
            Else
                ExternalNames = Array.Empty(Of String)()
            End If
            _externalNameToIndex = Nothing
            _externalNameList = Nothing

            For Each node In Nodes.Values
                node.CompactCallees()
                node.ParentGraph = Me
            Next
        End Sub
    End Class

    ' =========================================================
    ' Public parser
    ' =========================================================
    Public Function ParsePe(filePath As String) As PeFileInfo
        Dim pe As New PeFileInfo()
        pe.FilePath = filePath

        Try
            If Not file.Exists(filePath) Then
                pe.ParseError = "File does not exist."
                Return pe
            End If

            Dim data = file.ReadAllBytes(filePath)
            pe.FileBytes = data

            If data.Length < 64 Then
                pe.ParseError = "File too small to be a valid PE."
                Return pe
            End If

            Using ms As New MemoryStream(data)
                Using br As New BinaryReader(ms)

                    ' ─────────────────────────────────────
                    ' DOS HEADER  (64 bytes at offset 0)
                    ' ─────────────────────────────────────
                    ms.Position = 0
                    pe.DosHeader.EMagic = br.ReadUInt16()
                    pe.DosHeader.ECblp = br.ReadUInt16()
                    pe.DosHeader.ECp = br.ReadUInt16()
                    pe.DosHeader.ECrlc = br.ReadUInt16()
                    pe.DosHeader.ECparhdr = br.ReadUInt16()
                    pe.DosHeader.EMinalloc = br.ReadUInt16()
                    pe.DosHeader.EMaxalloc = br.ReadUInt16()
                    pe.DosHeader.ESs = br.ReadUInt16()
                    pe.DosHeader.ESp = br.ReadUInt16()
                    pe.DosHeader.ECsum = br.ReadUInt16()
                    pe.DosHeader.EIp = br.ReadUInt16()
                    pe.DosHeader.ECs = br.ReadUInt16()
                    pe.DosHeader.ELfarlc = br.ReadUInt16()
                    pe.DosHeader.EOvno = br.ReadUInt16()

                    Dim eres(3) As UShort
                    For i As Integer = 0 To 3 : eres(i) = br.ReadUInt16() : Next
                    pe.DosHeader.ERes = eres

                    pe.DosHeader.EOemid = br.ReadUInt16()
                    pe.DosHeader.EOeminfo = br.ReadUInt16()

                    Dim eres2(9) As UShort
                    For i As Integer = 0 To 9 : eres2(i) = br.ReadUInt16() : Next
                    pe.DosHeader.ERes2 = eres2

                    pe.DosHeader.ELfanew = br.ReadInt32()  ' ms.Position is now 64

                    If pe.DosHeader.EMagic <> &H5A4DUS Then
                        pe.ParseError = "Missing MZ signature."
                        Return pe
                    End If

                    If pe.DosHeader.ELfanew <= 0 OrElse pe.DosHeader.ELfanew + 4 > data.Length Then
                        pe.ParseError = "Invalid e_lfanew."
                        Return pe
                    End If

                    ' DOS stub: bytes between end of DOS header (64) and e_lfanew
                    Dim stubLen = pe.DosHeader.ELfanew - 64
                    If stubLen > 0 Then
                        pe.DosStubBytes = New Byte(stubLen - 1) {}
                        Buffer.BlockCopy(data, 64, pe.DosStubBytes, 0, stubLen)
                    Else
                        pe.DosStubBytes = Array.Empty(Of Byte)()
                    End If

                    pe.NtHeadersOffset = pe.DosHeader.ELfanew

                    ' ─────────────────────────────────────
                    ' NT SIGNATURE
                    ' ─────────────────────────────────────
                    ms.Position = pe.NtHeadersOffset
                    pe.Signature = br.ReadUInt32()
                    If pe.Signature <> &H4550UI Then
                        pe.ParseError = "Missing PE signature."
                        Return pe
                    End If

                    ' ─────────────────────────────────────
                    ' COFF / FILE HEADER  (20 bytes)
                    ' ─────────────────────────────────────
                    pe.CoffHeader.Machine = br.ReadUInt16()
                    pe.CoffHeader.NumberOfSections = br.ReadUInt16()
                    pe.CoffHeader.TimeDateStamp = br.ReadUInt32()
                    pe.CoffHeader.PointerToSymbolTable = br.ReadUInt32()
                    pe.CoffHeader.NumberOfSymbols = br.ReadUInt32()
                    pe.CoffHeader.SizeOfOptionalHeader = br.ReadUInt16()
                    pe.CoffHeader.Characteristics = br.ReadUInt16()

                    pe.CoffHeader.MachineDescription = DecodeMachine(pe.CoffHeader.Machine)
                    pe.CoffHeader.TimeDateStampUtc = DateTimeOffset.FromUnixTimeSeconds(pe.CoffHeader.TimeDateStamp).UtcDateTime
                    pe.CoffHeader.CharacteristicsDecoded = DecodeCoffCharacteristics(pe.CoffHeader.Characteristics)

                    ' ─────────────────────────────────────
                    ' OPTIONAL HEADER
                    ' ─────────────────────────────────────
                    Dim optionalHeaderStart = ms.Position
                    pe.OptionalHeader.Magic = br.ReadUInt16()

                    If pe.OptionalHeader.Magic <> &H10BUS AndAlso pe.OptionalHeader.Magic <> &H20BUS Then
                        pe.ParseError = "Unsupported optional header magic."
                        Return pe
                    End If

                    pe.OptionalHeader.MajorLinkerVersion = br.ReadByte()
                    pe.OptionalHeader.MinorLinkerVersion = br.ReadByte()
                    pe.OptionalHeader.SizeOfCode = br.ReadUInt32()
                    pe.OptionalHeader.SizeOfInitializedData = br.ReadUInt32()
                    pe.OptionalHeader.SizeOfUninitializedData = br.ReadUInt32()
                    pe.OptionalHeader.AddressOfEntryPoint = br.ReadUInt32()
                    pe.OptionalHeader.BaseOfCode = br.ReadUInt32()

                    If pe.OptionalHeader.Magic = &H10BUS Then   ' PE32
                        pe.OptionalHeader.BaseOfData = br.ReadUInt32()
                        pe.OptionalHeader.ImageBase = br.ReadUInt32()
                    Else                                         ' PE32+
                        pe.OptionalHeader.BaseOfData = Nothing
                        pe.OptionalHeader.ImageBase = br.ReadUInt64()
                    End If

                    pe.OptionalHeader.SectionAlignment = br.ReadUInt32()
                    pe.OptionalHeader.FileAlignment = br.ReadUInt32()
                    pe.OptionalHeader.MajorOperatingSystemVersion = br.ReadUInt16()
                    pe.OptionalHeader.MinorOperatingSystemVersion = br.ReadUInt16()
                    pe.OptionalHeader.MajorImageVersion = br.ReadUInt16()
                    pe.OptionalHeader.MinorImageVersion = br.ReadUInt16()
                    pe.OptionalHeader.MajorSubsystemVersion = br.ReadUInt16()
                    pe.OptionalHeader.MinorSubsystemVersion = br.ReadUInt16()
                    pe.OptionalHeader.Win32VersionValue = br.ReadUInt32()
                    pe.OptionalHeader.SizeOfImage = br.ReadUInt32()
                    pe.OptionalHeader.SizeOfHeaders = br.ReadUInt32()
                    pe.OptionalHeader.CheckSum = br.ReadUInt32()
                    pe.OptionalHeader.Subsystem = br.ReadUInt16()
                    pe.OptionalHeader.DllCharacteristics = br.ReadUInt16()

                    If pe.OptionalHeader.Magic = &H10BUS Then
                        pe.OptionalHeader.SizeOfStackReserve = br.ReadUInt32()
                        pe.OptionalHeader.SizeOfStackCommit = br.ReadUInt32()
                        pe.OptionalHeader.SizeOfHeapReserve = br.ReadUInt32()
                        pe.OptionalHeader.SizeOfHeapCommit = br.ReadUInt32()
                    Else
                        pe.OptionalHeader.SizeOfStackReserve = br.ReadUInt64()
                        pe.OptionalHeader.SizeOfStackCommit = br.ReadUInt64()
                        pe.OptionalHeader.SizeOfHeapReserve = br.ReadUInt64()
                        pe.OptionalHeader.SizeOfHeapCommit = br.ReadUInt64()
                    End If

                    pe.OptionalHeader.LoaderFlags = br.ReadUInt32()
                    pe.OptionalHeader.NumberOfRvaAndSizes = br.ReadUInt32()

                    pe.OptionalHeader.SubsystemDescription = DecodeSubsystem(pe.OptionalHeader.Subsystem)
                    pe.OptionalHeader.DllCharacteristicsDecoded = DecodeDllCharacteristics(pe.OptionalHeader.DllCharacteristics)

                    ' ─────────────────────────────────────
                    ' DATA DIRECTORIES
                    ' ─────────────────────────────────────
                    pe.DataDirectories.Clear()
                    Dim dirNames As String() = {
                        "Export Table", "Import Table", "Resource Table",
                        "Exception Table", "Certificate Table", "Base Relocation Table",
                        "Debug", "Architecture", "Global Ptr", "TLS Table",
                        "Load Config Table", "Bound Import", "IAT",
                        "Delay Import Descriptor", "CLR Runtime Header", "Reserved"
                    }
                    Dim dirCount As Integer = CInt(Math.Min(pe.OptionalHeader.NumberOfRvaAndSizes, 16UI))
                    For i As Integer = 0 To dirCount - 1
                        Dim dd As New ImageDataDirectory With {
                            .Index = i,
                            .Name = dirNames(i),
                            .VirtualAddress = br.ReadUInt32(),
                            .Size = br.ReadUInt32()
                        }
                        pe.DataDirectories.Add(dd)
                    Next
                    If pe.OptionalHeader.NumberOfRvaAndSizes > 16UI Then
                        Dim extras = CInt(pe.OptionalHeader.NumberOfRvaAndSizes - 16UI)
                        For i As Integer = 1 To extras
                            If ms.Position + 8 <= ms.Length Then br.ReadUInt32() : br.ReadUInt32()
                        Next
                    End If

                    ' ─────────────────────────────────────
                    ' SECTION HEADERS
                    ' ─────────────────────────────────────
                    Dim sectionTableOffset = pe.NtHeadersOffset + 4 + 20 + pe.CoffHeader.SizeOfOptionalHeader
                    ms.Position = sectionTableOffset
                    pe.Sections.Clear()

                    For i As Integer = 0 To pe.CoffHeader.NumberOfSections - 1
                        If ms.Position + 40 > ms.Length Then Exit For
                        Dim nameBytes = br.ReadBytes(8)
                        Dim sec As New SectionHeader With {
                            .Name = SectionNameFromBytes(nameBytes),
                            .VirtualSize = br.ReadUInt32(),
                            .VirtualAddress = br.ReadUInt32(),
                            .SizeOfRawData = br.ReadUInt32(),
                            .PointerToRawData = br.ReadUInt32(),
                            .PointerToRelocations = br.ReadUInt32(),
                            .PointerToLinenumbers = br.ReadUInt32(),
                            .NumberOfRelocations = br.ReadUInt16(),
                            .NumberOfLinenumbers = br.ReadUInt16(),
                            .Characteristics = br.ReadUInt32()
                        }
                        sec.CharacteristicsDecoded = DecodeSectionCharacteristics(sec.Characteristics)
                        sec.Entropy = ComputeSectionEntropy(data, sec)
                        pe.Sections.Add(sec)
                    Next

                    ' ─────────────────────────────────────
                    ' RICH HEADER
                    ' ─────────────────────────────────────
                    pe.RichHeader = ParseRichHeader(data, pe.NtHeadersOffset)

                End Using
            End Using

            ' ─────────────────────────────────────
            ' PARSED DIRECTORIES (outside Using so
            ' we work from the byte array directly)
            ' ─────────────────────────────────────
            Dim isPe32Plus = pe.IsPe32Plus

            ' 0 — Export table
            pe.ExportDirectory = ParseExportDirectory(pe)

            ' 1 — Import table
            pe.ImportDescriptors = ParseImportDescriptors(pe, isPe32Plus)

            ' 2 — Resource table
            pe.Resources = ParseResourceDirectory(pe)

            ' 3 — Exception table (.pdata)
            pe.RuntimeFunctions = ParseExceptionDirectory(pe)

            ' 6 — Debug directory
            pe.DebugEntries = ParseDebugDirectory(pe)

            ' 9 — TLS directory
            pe.TlsDirectory = ParseTlsDirectory(pe, isPe32Plus)

            ' 10 — Load config directory
            pe.LoadConfigDirectory = ParseLoadConfigDirectory(pe, isPe32Plus)

            ' 5 — Base relocation table
            pe.BaseRelocations = ParseBaseRelocations(pe)

            ' 11 — Bound import directory
            pe.BoundImports = ParseBoundImports(pe)

            ' 13 — Delay import descriptor
            pe.DelayImportDescriptors = ParseDelayImports(pe, isPe32Plus)

            ' 4 — Certificate table (Authenticode).  Independent of the
            ' MalwareScanner.CheckSignature WinVerifyTrust path — this
            ' returns structural detail per WIN_CERTIFICATE entry.
            pe.Certificates = ParseCertificateTable(pe)

            ' 14 — CLR runtime header (IMAGE_COR20_HEADER).  Only touched
            ' when the data directory is present; IsDotNet remains the
            ' authoritative "is this managed" check for other callers.
            pe.ClrHeader = ParseClrHeader(pe)

            ' COFF symbol table — pointed to by CoffHeader.PointerToSymbolTable.
            ' Nearly always stripped in modern binaries, but worth reading
            ' when it's not.
            pe.CoffSymbols = ParseCoffSymbolTable(pe)

            ' Overlay
            pe.Overlay = DetectOverlay(pe)

            pe.IsValidPe = True
            Return pe

        Catch ex As Exception
            pe.ParseError = ex.Message
            Return pe
        End Try
    End Function

    ' =========================================================
    ' Directory parsers
    ' =========================================================

    ' ── Export directory ────────────────────────────────────────────────────
    Private Function ParseExportDirectory(pe As PeFileInfo) As ExportDirectory
        Try
            If pe.DataDirectories.Count < 1 Then Return Nothing
            Dim dd = pe.DataDirectories(0)
            If Not dd.IsPresent Then Return Nothing

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 OrElse offset + 40 > pe.FileBytes.Length Then Return Nothing

            Dim data = pe.FileBytes
            Dim p = offset
            Dim exp As New ExportDirectory()

            ' Characteristics(4) — reserved
            p += 4
            exp.TimeDateStamp = BitConverter.ToUInt32(data, p) : p += 4
            exp.MajorVersion = BitConverter.ToUInt16(data, p) : p += 2
            exp.MinorVersion = BitConverter.ToUInt16(data, p) : p += 2
            exp.DllNameRva = BitConverter.ToUInt32(data, p) : p += 4
            exp.OrdinalBase = BitConverter.ToUInt32(data, p) : p += 4
            Dim numFunctions = BitConverter.ToUInt32(data, p) : p += 4
            Dim numNames = BitConverter.ToUInt32(data, p) : p += 4
            Dim addrOfFunctions = BitConverter.ToUInt32(data, p) : p += 4
            Dim addrOfNames = BitConverter.ToUInt32(data, p) : p += 4
            Dim addrOfOrdinals = BitConverter.ToUInt32(data, p)

            exp.NumberOfFunctions = numFunctions
            exp.NumberOfNames = numNames

            ' DLL name
            Dim dllNameOffset = pe.RvaToOffset(exp.DllNameRva)
            If dllNameOffset >= 0 Then exp.DllName = ReadAsciiString(data, dllNameOffset)

            ' Function address table
            Dim funcTableOffset = pe.RvaToOffset(addrOfFunctions)
            Dim nameTableOffset = pe.RvaToOffset(addrOfNames)
            Dim ordTableOffset = pe.RvaToOffset(addrOfOrdinals)

            If funcTableOffset < 0 Then Return exp

            ' Export RVA range for forwarder detection
            Dim expDirStart = dd.VirtualAddress
            Dim expDirEnd = dd.VirtualAddress + dd.Size

            ' Build ordinal-only functions first
            Dim funcRvas(CInt(numFunctions) - 1) As UInteger
            For i As Integer = 0 To CInt(numFunctions) - 1
                Dim fp = funcTableOffset + i * 4
                If fp + 4 <= data.Length Then
                    funcRvas(i) = BitConverter.ToUInt32(data, fp)
                End If
            Next

            ' Map ordinal index -> name
            Dim indexToName As New Dictionary(Of Integer, String)
            If nameTableOffset >= 0 AndAlso ordTableOffset >= 0 Then
                For i As Integer = 0 To CInt(numNames) - 1
                    Dim np = nameTableOffset + i * 4
                    Dim op = ordTableOffset + i * 2
                    If np + 4 > data.Length OrElse op + 2 > data.Length Then Continue For
                    Dim nameRva = BitConverter.ToUInt32(data, np)
                    Dim ordIndex = BitConverter.ToUInt16(data, op)
                    Dim nameOff = pe.RvaToOffset(nameRva)
                    If nameOff >= 0 Then
                        indexToName(CInt(ordIndex)) = ReadAsciiString(data, nameOff)
                    End If
                Next
            End If

            ' Emit one entry per function slot
            For i As Integer = 0 To CInt(numFunctions) - 1
                Dim rva = funcRvas(i)
                If rva = 0UI Then Continue For

                Dim fn As New ExportedFunction()
                fn.OrdinalIndex = i
                fn.Ordinal = CUShort(i + CInt(exp.OrdinalBase))
                fn.FunctionRva = rva

                If indexToName.ContainsKey(i) Then fn.Name = indexToName(i)

                ' Forwarder: RVA falls inside the export directory itself
                If rva >= expDirStart AndAlso rva < expDirEnd Then
                    fn.IsForwarder = True
                    Dim fwdOff = pe.RvaToOffset(rva)
                    If fwdOff >= 0 Then fn.ForwarderString = ReadAsciiString(data, fwdOff)
                End If

                exp.Functions.Add(fn)
            Next

            Return exp
        Catch ex As Exception
            pe.ParseError = $"ParseExportDirectory: {ex.Message}"
            Return Nothing
        End Try
    End Function
    Private Function ParseImportDescriptors(pe As PeFileInfo, isPe32Plus As Boolean) As List(Of ImportDescriptor)
        Dim list As New List(Of ImportDescriptor)
        Try
            If pe.DataDirectories.Count < 2 Then Return list
            Dim dd = pe.DataDirectories(1)
            If Not dd.IsPresent Then Return list

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 Then Return list

            Dim data = pe.FileBytes
            Dim p = offset

            Do
                If p + 20 > data.Length Then Exit Do
                Dim origFirstThunk = BitConverter.ToUInt32(data, p)
                Dim tds = BitConverter.ToUInt32(data, p + 4)
                Dim fwdChain = BitConverter.ToUInt32(data, p + 8)
                Dim nameRva = BitConverter.ToUInt32(data, p + 12)
                Dim firstThunk = BitConverter.ToUInt32(data, p + 16)
                p += 20

                ' Null terminator entry
                If origFirstThunk = 0UI AndAlso tds = 0UI AndAlso fwdChain = 0UI AndAlso
                   nameRva = 0UI AndAlso firstThunk = 0UI Then Exit Do

                Dim desc As New ImportDescriptor()
                desc.TimeDateStamp = tds
                desc.ForwarderChain = fwdChain

                Dim nameOff = pe.RvaToOffset(nameRva)
                If nameOff >= 0 Then desc.DllName = ReadAsciiString(data, nameOff)

                ' Walk the thunk array (prefer OriginalFirstThunk; fall back to FirstThunk)
                Dim thunkRva = If(origFirstThunk <> 0UI, origFirstThunk, firstThunk)
                Dim thunkOff = pe.RvaToOffset(thunkRva)
                Dim iatOff = pe.RvaToOffset(firstThunk)

                If thunkOff >= 0 Then
                    Dim t = thunkOff
                    Dim entryIndex As Integer = 0
                    Dim ordinalFlag As ULong = If(isPe32Plus, &H8000000000000000UL, &H80000000UL)

                    Do
                        If isPe32Plus Then
                            If t + 8 > data.Length Then Exit Do
                            Dim val = BitConverter.ToUInt64(data, t)
                            If val = 0UL Then Exit Do

                            Dim fn As New ImportedFunction()
                            fn.ThunkRva = If(iatOff >= 0, firstThunk + CUInt(entryIndex * 8), 0UI)

                            If (val And ordinalFlag) <> 0UL Then
                                fn.Ordinal = CUShort(val And &HFFFFUL)
                            Else
                                Dim hintOff = pe.RvaToOffset(CUInt(val And &HFFFFFFFFUL))
                                If hintOff >= 0 AndAlso hintOff + 2 <= data.Length Then
                                    fn.Hint = BitConverter.ToUInt16(data, hintOff)
                                    fn.Name = ReadAsciiString(data, hintOff + 2)
                                End If
                            End If
                            desc.Functions.Add(fn)
                            t += 8
                        Else
                            If t + 4 > data.Length Then Exit Do
                            Dim val = BitConverter.ToUInt32(data, t)
                            If val = 0UI Then Exit Do

                            Dim fn As New ImportedFunction()
                            fn.ThunkRva = If(iatOff >= 0, firstThunk + CUInt(entryIndex * 4), 0UI)

                            If (val And CUInt(ordinalFlag)) <> 0UI Then
                                fn.Ordinal = CUShort(val And &HFFFFUL)
                            Else
                                ' High bit is already confirmed 0; use full 32-bit value as RVA.
                                Dim hintOff = pe.RvaToOffset(val And &HFFFFFFFFUI)
                                If hintOff >= 0 AndAlso hintOff + 2 <= data.Length Then
                                    fn.Hint = BitConverter.ToUInt16(data, hintOff)
                                    fn.Name = ReadAsciiString(data, hintOff + 2)
                                End If
                            End If
                            desc.Functions.Add(fn)
                            t += 4
                        End If
                        entryIndex += 1
                    Loop
                End If

                list.Add(desc)
            Loop

        Catch ex As Exception
            pe.ParseError = $"ParseImportDescriptors: {ex.Message}"
        End Try
        Return list
    End Function

    ' ── Delay import directory ──────────────────────────────────────────────
    Private Function ParseDelayImports(pe As PeFileInfo, isPe32Plus As Boolean) As List(Of DelayImportDescriptor)
        Dim list As New List(Of DelayImportDescriptor)
        Try
            If pe.DataDirectories.Count < 14 Then Return list
            Dim dd = pe.DataDirectories(13)
            If Not dd.IsPresent Then Return list

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 Then Return list

            Dim data = pe.FileBytes
            Dim p = offset

            Do
                If p + 32 > data.Length Then Exit Do
                ' ImgDelayDescr layout (32 bytes):
                ' Attributes(4), DllNameRva(4), ModuleHandleRva(4), IATRva(4),
                ' INTRva(4), BoundIATRva(4), UnloadIATRva(4), TimeDateStamp(4)
                Dim attrs = BitConverter.ToUInt32(data, p)
                Dim dllNameRva = BitConverter.ToUInt32(data, p + 4)
                Dim iatRva = BitConverter.ToUInt32(data, p + 12)
                Dim intRva = BitConverter.ToUInt32(data, p + 16)
                p += 32

                If attrs = 0UI AndAlso dllNameRva = 0UI Then Exit Do

                Dim desc As New DelayImportDescriptor()
                desc.Attributes = attrs

                Dim nameOff = pe.RvaToOffset(dllNameRva)
                If nameOff >= 0 Then desc.DllName = ReadAsciiString(data, nameOff)

                ' Walk INT (same thunk format as regular imports)
                Dim thunkOff = pe.RvaToOffset(intRva)
                If thunkOff >= 0 Then
                    Dim t = thunkOff
                    Dim ordinalFlag As ULong = If(isPe32Plus, &H8000000000000000UL, &H80000000UL)
                    Do
                        If isPe32Plus Then
                            If t + 8 > data.Length Then Exit Do
                            Dim val = BitConverter.ToUInt64(data, t) : t += 8
                            If val = 0UL Then Exit Do
                            Dim fn As New ImportedFunction()
                            If (val And ordinalFlag) <> 0UL Then
                                fn.Ordinal = CUShort(val And &HFFFFUL)
                            Else
                                Dim hintOff = pe.RvaToOffset(CUInt(val And &HFFFFFFFFUL))
                                If hintOff >= 0 AndAlso hintOff + 2 <= data.Length Then
                                    fn.Hint = BitConverter.ToUInt16(data, hintOff)
                                    fn.Name = ReadAsciiString(data, hintOff + 2)
                                End If
                            End If
                            desc.Functions.Add(fn)
                        Else
                            If t + 4 > data.Length Then Exit Do
                            Dim val = BitConverter.ToUInt32(data, t) : t += 4
                            If val = 0UI Then Exit Do
                            Dim fn As New ImportedFunction()
                            If (val And CUInt(ordinalFlag)) <> 0UI Then
                                fn.Ordinal = CUShort(val And &HFFFFUL)
                            Else
                                ' High bit is already confirmed 0; use full 32-bit value as RVA.
                                Dim hintOff = pe.RvaToOffset(val And &HFFFFFFFFUI)
                                If hintOff >= 0 AndAlso hintOff + 2 <= data.Length Then
                                    fn.Hint = BitConverter.ToUInt16(data, hintOff)
                                    fn.Name = ReadAsciiString(data, hintOff + 2)
                                End If
                            End If
                            desc.Functions.Add(fn)
                        End If
                    Loop
                End If

                list.Add(desc)
            Loop
        Catch ex As Exception
            pe.ParseError = $"ParseDelayImports: {ex.Message}"
        End Try
        Return list
    End Function

    ' ── Bound import directory ──────────────────────────────────────────────
    Private Function ParseBoundImports(pe As PeFileInfo) As List(Of BoundImportEntry)
        Dim list As New List(Of BoundImportEntry)
        Try
            If pe.DataDirectories.Count < 12 Then Return list
            Dim dd = pe.DataDirectories(11)
            If Not dd.IsPresent Then Return list

            ' Bound import dir is at a raw file offset, NOT an RVA
            Dim offset = CInt(dd.VirtualAddress)
            If offset <= 0 OrElse offset >= pe.FileBytes.Length Then Return list

            Dim data = pe.FileBytes
            Dim base = offset
            Dim p = offset

            Do
                If p + 8 > data.Length Then Exit Do
                Dim ts = BitConverter.ToUInt32(data, p)
                Dim nameOff = BitConverter.ToUInt16(data, p + 4)
                Dim numFwd = BitConverter.ToUInt16(data, p + 6)
                p += 8

                If ts = 0UI AndAlso nameOff = 0US Then Exit Do

                Dim entry As New BoundImportEntry()
                entry.TimeDateStamp = ts
                entry.OffsetModuleName = nameOff
                entry.NumberOfModuleForwarderRefs = numFwd

                Dim strOff = base + CInt(nameOff)
                If strOff >= 0 AndAlso strOff < data.Length Then
                    entry.DllName = ReadAsciiString(data, strOff)
                End If

                list.Add(entry)
                ' Skip forwarder ref entries (8 bytes each)
                p += numFwd * 8
            Loop
        Catch ex As Exception
            pe.ParseError = $"ParseBoundImports: {ex.Message}"
        End Try
        Return list
    End Function

    ' ── Resource directory ──────────────────────────────────────────────────
    Private Function ParseResourceDirectory(pe As PeFileInfo) As List(Of ResourceEntry)
        Dim list As New List(Of ResourceEntry)
        Try
            If pe.DataDirectories.Count < 3 Then Return list
            Dim dd = pe.DataDirectories(2)
            If Not dd.IsPresent Then Return list

            Dim rsrcRva = dd.VirtualAddress
            Dim rsrcOffset = pe.RvaToOffset(rsrcRva)
            If rsrcOffset < 0 Then Return list

            ' Top-level = type directory
            list = ParseResourceDir(pe.FileBytes, rsrcOffset, rsrcOffset, rsrcRva, 0)
        Catch ex As Exception
            pe.ParseError = $"ParseResourceDirectory: {ex.Message}"
        End Try
        Return list
    End Function

    Private Function ParseResourceDir(data As Byte(), dirOffset As Integer, rsrcBase As Integer,
                                       rsrcRva As UInteger, depth As Integer) As List(Of ResourceEntry)
        Dim list As New List(Of ResourceEntry)
        If depth > 5 Then Return list   ' guard against malformed/cyclic tables
        If dirOffset + 16 > data.Length Then Return list

        ' IMAGE_RESOURCE_DIRECTORY: Characteristics(4)+TimeDateStamp(4)+Major(2)+Minor(2)+NamedEntryCount(2)+IdEntryCount(2)
        Dim namedCount = BitConverter.ToUInt16(data, dirOffset + 12)
        Dim idCount = BitConverter.ToUInt16(data, dirOffset + 14)
        Dim totalCount = CInt(namedCount) + CInt(idCount)

        Dim entryOffset = dirOffset + 16
        For i As Integer = 0 To totalCount - 1
            If entryOffset + 8 > data.Length Then Exit For
            ' IMAGE_RESOURCE_DIRECTORY_ENTRY: NameOffset/Id(4) + DataEntryOffset/SubdirOffset(4)
            Dim nameField = BitConverter.ToUInt32(data, entryOffset)
            Dim dataField = BitConverter.ToUInt32(data, entryOffset + 4)
            entryOffset += 8

            Dim entry As New ResourceEntry()

            ' High bit of nameField: 1 = named, 0 = integer ID
            If (nameField And &H80000000UI) <> 0UI Then
                Dim nameStrOff = rsrcBase + CInt(nameField And &H7FFFFFFFUI)
                If nameStrOff + 2 <= data.Length Then
                    Dim charCount = BitConverter.ToUInt16(data, nameStrOff)
                    If nameStrOff + 2 + charCount * 2 <= data.Length Then
                        entry.Name = Encoding.Unicode.GetString(data, nameStrOff + 2, charCount * 2)
                    End If
                End If
            Else
                entry.Id = nameField And &HFFFFUI
            End If

            ' High bit of dataField: 1 = subdirectory, 0 = leaf data entry
            If (dataField And &H80000000UI) <> 0UI Then
                entry.IsDirectory = True
                Dim subDirOff = rsrcBase + CInt(dataField And &H7FFFFFFFUI)
                entry.Children = ParseResourceDir(data, subDirOff, rsrcBase, rsrcRva, depth + 1)
            Else
                entry.IsDirectory = False
                ' IMAGE_RESOURCE_DATA_ENTRY: DataRva(4)+Size(4)+CodePage(4)+Reserved(4)
                Dim dataEntryOff = rsrcBase + CInt(dataField)
                If dataEntryOff + 12 <= data.Length Then
                    entry.DataRva = BitConverter.ToUInt32(data, dataEntryOff)
                    entry.DataSize = BitConverter.ToUInt32(data, dataEntryOff + 4)
                    entry.CodePage = BitConverter.ToUInt32(data, dataEntryOff + 8)
                End If
            End If

            list.Add(entry)
        Next
        Return list
    End Function

    ' ── Exception directory (.pdata) ────────────────────────────────────────
    Private Function ParseExceptionDirectory(pe As PeFileInfo) As List(Of RuntimeFunction)
        Dim list As New List(Of RuntimeFunction)
        Try
            If pe.DataDirectories.Count < 4 Then Return list
            Dim dd = pe.DataDirectories(3)
            If Not dd.IsPresent Then Return list

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 Then Return list

            Dim data = pe.FileBytes
            Dim p = offset
            Dim endP = Math.Min(p + CInt(dd.Size), data.Length)

            While p + 12 <= endP
                Dim rf As New RuntimeFunction With {
                    .BeginAddress = BitConverter.ToUInt32(data, p),
                    .EndAddress = BitConverter.ToUInt32(data, p + 4),
                    .UnwindInfoAddress = BitConverter.ToUInt32(data, p + 8)
                }
                p += 12
                If rf.BeginAddress = 0UI Then Exit While
                list.Add(rf)
            End While
        Catch ex As Exception
            pe.ParseError = $"ParseExceptionDirectory: {ex.Message}"
        End Try
        Return list
    End Function

    ' ── Debug directory ─────────────────────────────────────────────────────
    Private Function ParseDebugDirectory(pe As PeFileInfo) As List(Of DebugDirectoryEntry)
        Dim list As New List(Of DebugDirectoryEntry)
        Try
            If pe.DataDirectories.Count < 7 Then Return list
            Dim dd = pe.DataDirectories(6)
            If Not dd.IsPresent Then Return list

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 Then Return list

            Dim data = pe.FileBytes
            Dim entryCount = CInt(dd.Size) \ 28
            Dim p = offset

            For i As Integer = 0 To entryCount - 1
                If p + 28 > data.Length Then Exit For

                Dim entry As New DebugDirectoryEntry()
                entry.Characteristics = BitConverter.ToUInt32(data, p)
                entry.TimeDateStamp = BitConverter.ToUInt32(data, p + 4)
                entry.MajorVersion = BitConverter.ToUInt16(data, p + 8)
                entry.MinorVersion = BitConverter.ToUInt16(data, p + 10)
                entry.DebugType = BitConverter.ToUInt32(data, p + 12)
                entry.SizeOfData = BitConverter.ToUInt32(data, p + 16)
                entry.AddressOfRawData = BitConverter.ToUInt32(data, p + 20)
                entry.PointerToRawData = BitConverter.ToUInt32(data, p + 24)
                p += 28

                entry.DebugTypeName = DecodeDebugType(entry.DebugType)

                ' CodeView (type 2): read PDB path and GUID
                If entry.DebugType = 2UI AndAlso entry.PointerToRawData > 0UI Then
                    Dim raw = CInt(entry.PointerToRawData)
                    If raw + 4 <= data.Length Then
                        Dim sig = BitConverter.ToUInt32(data, raw)
                        If sig = &H53445352UI Then  ' "RSDS"
                            ' RSDS: Signature(4)+GUID(16)+Age(4)+PdbPath(null-terminated UTF-8)
                            If raw + 24 <= data.Length Then
                                Dim g = New Byte(15) {}
                                Buffer.BlockCopy(data, raw + 4, g, 0, 16)
                                entry.PdbGuid = New Guid(g).ToString("B").ToUpperInvariant()
                                entry.PdbAge = BitConverter.ToUInt32(data, raw + 20)
                                entry.PdbPath = ReadAsciiString(data, raw + 24)
                            End If
                        ElseIf sig = &H3031424EUI Then  ' "NB10"
                            ' NB10: Signature(4)+Offset(4)+Timestamp(4)+Age(4)+PdbPath
                            If raw + 16 <= data.Length Then
                                entry.PdbAge = BitConverter.ToUInt32(data, raw + 12)
                                entry.PdbPath = ReadAsciiString(data, raw + 16)
                            End If
                        End If
                    End If

                ElseIf entry.DebugType = 12UI AndAlso entry.PointerToRawData > 0UI Then
                    ' VC_FEATURE: 5 x DWORD.  Fixed layout per Microsoft's
                    ' dbgeng — no version field, size is always 20.
                    Dim raw = CInt(entry.PointerToRawData)
                    If raw + 20 <= data.Length Then
                        entry.VcFeaturePreVcpp11 = BitConverter.ToUInt32(data, raw)
                        entry.VcFeatureCCpp = BitConverter.ToUInt32(data, raw + 4)
                        entry.VcFeatureGs = BitConverter.ToUInt32(data, raw + 8)
                        entry.VcFeatureSdl = BitConverter.ToUInt32(data, raw + 12)
                        entry.VcFeatureGuardN = BitConverter.ToUInt32(data, raw + 16)
                        entry.HasVcFeature = True
                    End If

                ElseIf entry.DebugType = 13UI AndAlso entry.PointerToRawData > 0UI Then
                    ' POGO: 4-byte signature followed by (RVA, Size,
                    ' NULL-terminated Name) triples.  Signature is a
                    ' little-endian DWORD tag; canonical tags read
                    ' HIGH-BYTE first, e.g. bytes 0x4F 0x47 0x50 0x53
                    ' → DWORD 0x5350474F → "SPGO" (Sample-PGO).  Other
                    ' tags: "PGI\0", "PGO\0", "PGU\0", "LTCG".
                    Dim raw = CInt(entry.PointerToRawData)
                    Dim sz = CInt(entry.SizeOfData)
                    If raw + 4 <= data.Length AndAlso sz >= 4 Then
                        Dim sigBytes = New Byte() {data(raw + 3), data(raw + 2), data(raw + 1), data(raw)}
                        entry.PogoSignature = Encoding.ASCII.GetString(sigBytes).TrimEnd(ChrW(0))

                        Dim q As Integer = raw + 4
                        Dim [end] As Integer = Math.Min(raw + sz, data.Length)
                        While q + 8 < [end] AndAlso entry.PogoEntries.Count < 64
                            Dim nameStart = q + 8
                            Dim nameEnd = nameStart
                            While nameEnd < [end] AndAlso data(nameEnd) <> 0
                                nameEnd += 1
                            End While
                            If nameEnd = nameStart Then Exit While
                            entry.PogoEntries.Add(Encoding.ASCII.GetString(data, nameStart, nameEnd - nameStart))
                            ' 4-byte-align past the NUL terminator.
                            q = ((nameEnd + 1) + 3) And Not 3
                        End While
                    End If

                ElseIf entry.DebugType = 16UI AndAlso entry.PointerToRawData > 0UI Then
                    ' REPRO: SizeOfData bytes of hash.  Format is one DWORD
                    ' length followed by that many bytes on newer toolchains;
                    ' older /BREPRO emits just the raw hash.  Handle both.
                    Dim raw = CInt(entry.PointerToRawData)
                    Dim sz = CInt(entry.SizeOfData)
                    If sz >= 4 AndAlso raw + 4 <= data.Length Then
                        Dim hashLen = BitConverter.ToUInt32(data, raw)
                        If hashLen > 0UI AndAlso hashLen <= CUInt(sz - 4) AndAlso
                           raw + 4 + CInt(hashLen) <= data.Length Then
                            entry.ReproHash = New Byte(CInt(hashLen) - 1) {}
                            Buffer.BlockCopy(data, raw + 4, entry.ReproHash, 0, CInt(hashLen))
                        Else
                            entry.ReproHash = New Byte(sz - 1) {}
                            Buffer.BlockCopy(data, raw, entry.ReproHash, 0, sz)
                        End If
                    ElseIf sz > 0 AndAlso raw + sz <= data.Length Then
                        entry.ReproHash = New Byte(sz - 1) {}
                        Buffer.BlockCopy(data, raw, entry.ReproHash, 0, sz)
                    End If

                ElseIf entry.DebugType = 20UI AndAlso entry.PointerToRawData > 0UI Then
                    ' EX_DLL_CHARACTERISTICS: single DWORD of extended flags.
                    Dim raw = CInt(entry.PointerToRawData)
                    If raw + 4 <= data.Length Then
                        entry.ExDllCharacteristics = BitConverter.ToUInt32(data, raw)
                        entry.ExDllCharacteristicsDecoded = DecodeFlagBitmap(entry.ExDllCharacteristics, ExDllCharBits)
                        entry.HasExDllCharacteristics = True
                    End If
                End If

                list.Add(entry)
            Next
        Catch ex As Exception
            pe.ParseError = $"ParseDebugDirectory: {ex.Message}"
        End Try
        Return list
    End Function

    ' ── TLS directory ───────────────────────────────────────────────────────
    Private Function ParseTlsDirectory(pe As PeFileInfo, isPe32Plus As Boolean) As TlsDirectory
        Try
            If pe.DataDirectories.Count < 10 Then Return Nothing
            Dim dd = pe.DataDirectories(9)
            If Not dd.IsPresent Then Return Nothing

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 Then Return Nothing

            Dim data = pe.FileBytes
            Dim tls As New TlsDirectory()

            If isPe32Plus Then
                ' PE32+: all addresses are 8 bytes
                If offset + 40 > data.Length Then Return Nothing
                tls.StartAddressOfRawData = BitConverter.ToUInt64(data, offset)
                tls.EndAddressOfRawData = BitConverter.ToUInt64(data, offset + 8)
                tls.AddressOfIndex = BitConverter.ToUInt64(data, offset + 16)
                tls.AddressOfCallBacks = BitConverter.ToUInt64(data, offset + 24)
                tls.SizeOfZeroFill = BitConverter.ToUInt32(data, offset + 32)
                tls.Characteristics = BitConverter.ToUInt32(data, offset + 36)
            Else
                ' PE32: all addresses are 4 bytes
                If offset + 24 > data.Length Then Return Nothing
                tls.StartAddressOfRawData = BitConverter.ToUInt32(data, offset)
                tls.EndAddressOfRawData = BitConverter.ToUInt32(data, offset + 4)
                tls.AddressOfIndex = BitConverter.ToUInt32(data, offset + 8)
                tls.AddressOfCallBacks = BitConverter.ToUInt32(data, offset + 12)
                tls.SizeOfZeroFill = BitConverter.ToUInt32(data, offset + 16)
                tls.Characteristics = BitConverter.ToUInt32(data, offset + 20)
            End If

            ' Try to enumerate TLS callback RVAs (VA list, null-terminated)
            ' AddressOfCallBacks is a VA; convert to RVA then to file offset
            If tls.AddressOfCallBacks <> 0UL Then
                Dim cbRva = CUInt(tls.AddressOfCallBacks - pe.OptionalHeader.ImageBase)
                Dim cbOff = pe.RvaToOffset(cbRva)
                If cbOff >= 0 Then
                    Dim cp = cbOff
                    Do
                        If isPe32Plus Then
                            If cp + 8 > data.Length Then Exit Do
                            Dim va = BitConverter.ToUInt64(data, cp) : cp += 8
                            If va = 0UL Then Exit Do
                            tls.CallbackRvas.Add(CUInt(va - pe.OptionalHeader.ImageBase))
                        Else
                            If cp + 4 > data.Length Then Exit Do
                            Dim va = BitConverter.ToUInt32(data, cp) : cp += 4
                            If va = 0UI Then Exit Do
                            tls.CallbackRvas.Add(CUInt(CULng(va) - pe.OptionalHeader.ImageBase))
                        End If
                    Loop
                End If
            End If

            Return tls
        Catch ex As Exception
            pe.ParseError = $"ParseTlsDirectory: {ex.Message}"
            Return Nothing
        End Try
    End Function

    ' ── Load config directory ───────────────────────────────────────────────
    Private Function ParseLoadConfigDirectory(pe As PeFileInfo, isPe32Plus As Boolean) As LoadConfigDirectory
        Try
            If pe.DataDirectories.Count < 11 Then Return Nothing
            Dim dd = pe.DataDirectories(10)
            If Not dd.IsPresent Then Return Nothing

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 OrElse offset + 4 > pe.FileBytes.Length Then Return Nothing

            Dim data = pe.FileBytes
            Dim lc As New LoadConfigDirectory()
            Dim p = offset

            ' The first DWORD is the Size of the structure itself, which varies by OS version.
            lc.Size = BitConverter.ToUInt32(data, p) : p += 4
            lc.TimeDateStamp = BitConverter.ToUInt32(data, p) : p += 4
            lc.MajorVersion = BitConverter.ToUInt16(data, p) : p += 2
            lc.MinorVersion = BitConverter.ToUInt16(data, p) : p += 2
            lc.GlobalFlagsClear = BitConverter.ToUInt32(data, p) : p += 4
            lc.GlobalFlagsSet = BitConverter.ToUInt32(data, p) : p += 4
            lc.CriticalSectionDefaultTimeout = BitConverter.ToUInt32(data, p) : p += 4

            ' All remaining fields are pointer-width
            Dim ReadPtr As Func(Of Integer, ULong) = If(isPe32Plus,
                Function(pos As Integer) BitConverter.ToUInt64(data, pos),
                Function(pos As Integer) CULng(BitConverter.ToUInt32(data, pos)))
            Dim ptrSize = If(isPe32Plus, 8, 4)

            If p + ptrSize > data.Length Then Return lc
            lc.DeCommitFreeBlockThreshold = ReadPtr(p) : p += ptrSize
            lc.DeCommitTotalFreeThreshold = ReadPtr(p) : p += ptrSize
            lc.LockPrefixTable = ReadPtr(p) : p += ptrSize
            lc.MaximumAllocationSize = ReadPtr(p) : p += ptrSize
            lc.VirtualMemoryThreshold = ReadPtr(p) : p += ptrSize
            lc.ProcessAffinityMask = ReadPtr(p) : p += ptrSize

            If p + 4 > data.Length Then Return lc
            lc.ProcessHeapFlags = BitConverter.ToUInt32(data, p) : p += 4
            lc.CSDVersion = BitConverter.ToUInt16(data, p) : p += 2
            lc.DependentLoadFlags = BitConverter.ToUInt16(data, p) : p += 2
            lc.EditList = ReadPtr(p) : p += ptrSize
            lc.SecurityCookie = ReadPtr(p) : p += ptrSize
            lc.SEHandlerTable = ReadPtr(p) : p += ptrSize
            lc.SEHandlerCount = ReadPtr(p) : p += ptrSize

            ' CFG fields (Windows 8.1+)
            If p + ptrSize > data.Length Then Return lc
            lc.GuardCFCheckFunctionPointer = ReadPtr(p) : p += ptrSize
            lc.GuardCFDispatchFunctionPointer = ReadPtr(p) : p += ptrSize
            lc.GuardCFFunctionTable = ReadPtr(p) : p += ptrSize
            lc.GuardCFFunctionCount = ReadPtr(p) : p += ptrSize

            If p + 4 > data.Length Then Return lc
            lc.GuardFlags = BitConverter.ToUInt32(data, p) : p += 4
            lc.GuardFlagsDecoded = DecodeGuardFlags(lc.GuardFlags)

            ' Extended CFG fields (Windows 10+)
            If p + ptrSize > data.Length Then Return lc
            lc.GuardAddressTakenIatEntryTable = ReadPtr(p) : p += ptrSize
            lc.GuardAddressTakenIatEntryCount = ReadPtr(p) : p += ptrSize
            lc.GuardLongJumpTargetTable = ReadPtr(p) : p += ptrSize
            lc.GuardLongJumpTargetCount = ReadPtr(p) : p += ptrSize
            lc.DynamicValueRelocTable = ReadPtr(p) : p += ptrSize
            lc.CHPEMetadataPointer = ReadPtr(p) : p += ptrSize
            lc.GuardRFFailureRoutine = ReadPtr(p) : p += ptrSize
            lc.GuardRFFailureRoutineFunctionPointer = ReadPtr(p) : p += ptrSize

            If p + 4 > data.Length Then Return lc
            lc.DynamicValueRelocTableOffset = BitConverter.ToUInt32(data, p) : p += 4
            lc.DynamicValueRelocTableSection = BitConverter.ToUInt16(data, p) : p += 2
            p += 2  ' Reserved2

            lc.GuardRFVerifyStackPointerFunctionPointer = ReadPtr(p) : p += ptrSize
            If p + 4 > data.Length Then Return lc
            lc.HotPatchTableOffset = BitConverter.ToUInt32(data, p) : p += 4
            p += 4  ' Reserved3
            lc.EnclaveConfigurationPointer = ReadPtr(p) : p += ptrSize
            lc.VolatileMetadataPointer = ReadPtr(p) : p += ptrSize
            lc.GuardEHContinuationTable = ReadPtr(p) : p += ptrSize
            lc.GuardEHContinuationCount = ReadPtr(p)

            Return lc
        Catch ex As Exception
            pe.ParseError = $"ParseLoadConfigDirectory: {ex.Message}"
            Return Nothing
        End Try
    End Function

    ' ── Base relocations ────────────────────────────────────────────────────
    Private Function ParseBaseRelocations(pe As PeFileInfo) As List(Of BaseRelocationBlock)
        Dim list As New List(Of BaseRelocationBlock)
        Try
            If pe.DataDirectories.Count < 6 Then Return list
            Dim dd = pe.DataDirectories(5)
            If Not dd.IsPresent Then Return list

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 Then Return list

            Dim data = pe.FileBytes
            Dim p = offset
            Dim endP = Math.Min(p + CInt(dd.Size), data.Length)

            While p + 8 <= endP
                Dim pageRva = BitConverter.ToUInt32(data, p)
                Dim blockSize = BitConverter.ToUInt32(data, p + 4)
                If blockSize < 8UI Then Exit While
                p += 8

                Dim block As New BaseRelocationBlock With {
                    .PageRva = pageRva,
                    .BlockSize = blockSize
                }

                Dim entryCount = CInt((blockSize - 8UI) \ 2UI)
                For i As Integer = 0 To entryCount - 1
                    If p + 2 > data.Length Then Exit For
                    block.Entries.Add(BitConverter.ToUInt16(data, p))
                    p += 2
                Next

                list.Add(block)
            End While
        Catch ex As Exception
            pe.ParseError = $"ParseBaseRelocations: {ex.Message}"
        End Try
        Return list
    End Function

    ' ── Certificate table (data directory 4) ────────────────────────────────
    Private ReadOnly WinCertRevisionNames As New Dictionary(Of UShort, String) From {
        {&H100US, "WIN_CERT_REVISION_1_0"},
        {&H200US, "WIN_CERT_REVISION_2_0"}
    }
    Private ReadOnly WinCertTypeNames As New Dictionary(Of UShort, String) From {
        {&H1US, "X509"},
        {&H2US, "PKCS_SIGNED_DATA (Authenticode)"},
        {&H3US, "Reserved"},
        {&H4US, "TS_STACK_SIGNED"}
    }

    Private Function ParseCertificateTable(pe As PeFileInfo) As List(Of CertificateEntry)
        Dim result As New List(Of CertificateEntry)
        Try
            If pe.DataDirectories.Count < 5 Then Return result
            Dim dd = pe.DataDirectories(4)
            If Not dd.IsPresent Then Return result

            ' Certificate table VirtualAddress is a raw file offset, NOT
            ' an RVA (this is the one exception in the whole PE spec).
            Dim data = pe.FileBytes
            Dim baseOff As Long = CLng(dd.VirtualAddress)
            Dim endOff As Long = baseOff + CLng(dd.Size)
            If endOff > data.Length Then endOff = data.Length

            Dim p As Long = baseOff
            Dim idx As Integer = 0
            While p + 8 <= endOff
                Dim length As UInteger = BitConverter.ToUInt32(data, CInt(p))
                Dim revision As UShort = BitConverter.ToUInt16(data, CInt(p + 4))
                Dim certType As UShort = BitConverter.ToUInt16(data, CInt(p + 6))

                If length < 8UI OrElse p + CLng(length) > endOff Then Exit While

                Dim entry As New CertificateEntry With {
                    .Index = idx,
                    .Offset = p,
                    .Length = length,
                    .Revision = revision,
                    .CertificateType = certType,
                    .RevisionName = If(WinCertRevisionNames.ContainsKey(revision), WinCertRevisionNames(revision), "Unknown"),
                    .TypeName = If(WinCertTypeNames.ContainsKey(certType), WinCertTypeNames(certType), "Unknown")
                }

                If certType = 2US AndAlso length > 8UI Then
                    Try
                        Dim blobLen As Integer = CInt(length - 8UI)
                        Dim blob(blobLen - 1) As Byte
                        Buffer.BlockCopy(data, CInt(p + 8), blob, 0, blobLen)

                        Dim cms As New SignedCms()
                        cms.Decode(blob)
                        For Each si As SignerInfo In cms.SignerInfos
                            Dim cert = si.Certificate
                            If cert IsNot Nothing Then
                                Dim s As New CertificateSigner With {
                                    .Subject = cert.Subject,
                                    .Issuer = cert.Issuer,
                                    .SerialNumber = cert.SerialNumber,
                                    .Thumbprint = cert.Thumbprint,
                                    .NotBefore = cert.NotBefore,
                                    .NotAfter = cert.NotAfter,
                                    .SignatureAlgorithm = si.SignatureAlgorithm.FriendlyName
                                }
                                For Each cs As SignerInfo In si.CounterSignerInfos
                                    Dim csCert = cs.Certificate
                                    Dim csName = If(csCert IsNot Nothing, csCert.Subject, "(no cert)")
                                    s.CounterSigners.Add(csName)
                                Next
                                entry.Signers.Add(s)
                            End If
                        Next
                    Catch ex As Exception
                        entry.ParseError = $"SignedCms decode: {ex.Message}"
                    End Try
                End If

                result.Add(entry)
                idx += 1

                ' 8-byte alignment between entries.
                Dim nextOff As Long = p + CLng(length)
                Dim aligned As Long = (nextOff + 7L) And Not 7L
                p = aligned
            End While
        Catch ex As Exception
            pe.ParseError = $"ParseCertificateTable: {ex.Message}"
        End Try
        Return result
    End Function

    ' ── CLR Runtime header (data directory 14) ──────────────────────────────
    Private ReadOnly ComImageFlagBits As New Dictionary(Of UInteger, String) From {
        {&H1UI, "COMIMAGE_FLAGS_ILONLY"},
        {&H2UI, "COMIMAGE_FLAGS_32BITREQUIRED"},
        {&H4UI, "COMIMAGE_FLAGS_IL_LIBRARY"},
        {&H8UI, "COMIMAGE_FLAGS_STRONGNAMESIGNED"},
        {&H10UI, "COMIMAGE_FLAGS_NATIVE_ENTRYPOINT"},
        {&H10000UI, "COMIMAGE_FLAGS_TRACKDEBUGDATA"},
        {&H20000UI, "COMIMAGE_FLAGS_32BITPREFERRED"}
    }

    ' IMAGE_DLLCHARACTERISTICS_EX_* — Debug entry type 20 payload bits.
    Private ReadOnly ExDllCharBits As New Dictionary(Of UInteger, String) From {
        {&H1UI, "CET_COMPAT"},
        {&H2UI, "CET_COMPAT_STRICT_MODE"},
        {&H4UI, "CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE"},
        {&H8UI, "CET_DYNAMIC_APIS_ALLOW_IN_PROC"},
        {&H10UI, "CET_RESERVED_1"},
        {&H20UI, "CET_RESERVED_2"},
        {&H40UI, "FORWARD_CFI_COMPAT"},
        {&H80UI, "HOTPATCH_COMPATIBLE"}
    }

    Private Function ParseClrHeader(pe As PeFileInfo) As ClrHeaderInfo
        Try
            If pe.DataDirectories.Count < 15 Then Return Nothing
            Dim dd = pe.DataDirectories(14)
            If Not dd.IsPresent Then Return Nothing

            Dim offset = pe.RvaToOffset(dd.VirtualAddress)
            If offset < 0 OrElse offset + 72 > pe.FileBytes.Length Then Return Nothing

            Dim data = pe.FileBytes
            Dim p As Integer = offset
            Dim h As New ClrHeaderInfo() With {
                .Cb = BitConverter.ToUInt32(data, p),
                .MajorRuntimeVersion = BitConverter.ToUInt16(data, p + 4),
                .MinorRuntimeVersion = BitConverter.ToUInt16(data, p + 6),
                .MetaDataRva = BitConverter.ToUInt32(data, p + 8),
                .MetaDataSize = BitConverter.ToUInt32(data, p + 12),
                .Flags = BitConverter.ToUInt32(data, p + 16),
                .EntryPointTokenOrRva = BitConverter.ToUInt32(data, p + 20),
                .ResourcesRva = BitConverter.ToUInt32(data, p + 24),
                .ResourcesSize = BitConverter.ToUInt32(data, p + 28),
                .StrongNameSignatureRva = BitConverter.ToUInt32(data, p + 32),
                .StrongNameSignatureSize = BitConverter.ToUInt32(data, p + 36),
                .CodeManagerTableRva = BitConverter.ToUInt32(data, p + 40),
                .CodeManagerTableSize = BitConverter.ToUInt32(data, p + 44),
                .VTableFixupsRva = BitConverter.ToUInt32(data, p + 48),
                .VTableFixupsSize = BitConverter.ToUInt32(data, p + 52),
                .ExportAddressTableJumpsRva = BitConverter.ToUInt32(data, p + 56),
                .ExportAddressTableJumpsSize = BitConverter.ToUInt32(data, p + 60),
                .ManagedNativeHeaderRva = BitConverter.ToUInt32(data, p + 64),
                .ManagedNativeHeaderSize = BitConverter.ToUInt32(data, p + 68)
            }

            h.FlagsDecoded = DecodeFlagBitmap(h.Flags, ComImageFlagBits)
            Return h
        Catch ex As Exception
            Return New ClrHeaderInfo With {.ParseError = ex.Message}
        End Try
    End Function

    ' ── COFF symbol table ───────────────────────────────────────────────────
    Private ReadOnly CoffStorageClassNames As New Dictionary(Of Byte, String) From {
        {0, "NULL"}, {1, "AUTOMATIC"}, {2, "EXTERNAL"}, {3, "STATIC"},
        {4, "REGISTER"}, {5, "EXTERNAL_DEF"}, {6, "LABEL"}, {7, "UNDEFINED_LABEL"},
        {8, "MEMBER_OF_STRUCT"}, {9, "ARGUMENT"}, {10, "STRUCT_TAG"},
        {11, "MEMBER_OF_UNION"}, {12, "UNION_TAG"}, {13, "TYPE_DEFINITION"},
        {14, "UNDEFINED_STATIC"}, {15, "ENUM_TAG"}, {16, "MEMBER_OF_ENUM"},
        {17, "REGISTER_PARAM"}, {18, "BIT_FIELD"}, {100, "BLOCK"},
        {101, "FUNCTION"}, {102, "END_OF_STRUCT"}, {103, "FILE"},
        {104, "SECTION"}, {105, "WEAK_EXTERNAL"}, {107, "CLR_TOKEN"}
    }

    Private Function ParseCoffSymbolTable(pe As PeFileInfo) As List(Of CoffSymbolEntry)
        Dim result As New List(Of CoffSymbolEntry)
        Try
            Dim ptr = pe.CoffHeader.PointerToSymbolTable
            Dim count = pe.CoffHeader.NumberOfSymbols
            If ptr = 0UI OrElse count = 0UI Then Return result

            Dim symTableEnd As Long = CLng(ptr) + CLng(count) * 18L
            If symTableEnd > pe.FileBytes.Length Then Return result

            ' String table lives right after the symbol table.  First 4
            ' bytes are its total size (including those 4 bytes).
            Dim strTableOff As Long = symTableEnd
            Dim strTableSize As UInteger = 0UI
            If strTableOff + 4 <= pe.FileBytes.Length Then
                strTableSize = BitConverter.ToUInt32(pe.FileBytes, CInt(strTableOff))
            End If
            Dim strTableEnd As Long = strTableOff + CLng(strTableSize)

            Dim i As UInteger = 0UI
            Dim skipAux As Integer = 0
            While i < count
                Dim recOff As Long = CLng(ptr) + CLng(i) * 18L
                If recOff + 18 > pe.FileBytes.Length Then Exit While

                If skipAux > 0 Then
                    skipAux -= 1
                    i += 1UI
                    Continue While
                End If

                Dim data = pe.FileBytes
                Dim entry As New CoffSymbolEntry With {
                    .Index = CInt(i),
                    .Value = BitConverter.ToUInt32(data, CInt(recOff + 8)),
                    .SectionNumber = BitConverter.ToInt16(data, CInt(recOff + 12)),
                    .Type = BitConverter.ToUInt16(data, CInt(recOff + 14)),
                    .StorageClass = data(CInt(recOff + 16)),
                    .NumberOfAuxSymbols = data(CInt(recOff + 17))
                }
                entry.StorageClassName = If(CoffStorageClassNames.ContainsKey(entry.StorageClass),
                                            CoffStorageClassNames(entry.StorageClass), "Unknown")

                ' Name: if first 4 bytes are zero, next 4 are a string-table
                ' offset; otherwise it's 8 inline ASCII bytes (NUL-padded).
                Dim inline0 As UInteger = BitConverter.ToUInt32(data, CInt(recOff))
                If inline0 = 0UI Then
                    Dim strOff As UInteger = BitConverter.ToUInt32(data, CInt(recOff + 4))
                    If strOff >= 4UI AndAlso strTableOff + CLng(strOff) < strTableEnd Then
                        entry.Name = ReadAsciiString(data, CInt(strTableOff + CLng(strOff)))
                    End If
                Else
                    Dim nameBytes(7) As Byte
                    Buffer.BlockCopy(data, CInt(recOff), nameBytes, 0, 8)
                    Dim nulIdx = Array.IndexOf(nameBytes, CByte(0))
                    Dim nameLen = If(nulIdx < 0, 8, nulIdx)
                    entry.Name = Encoding.ASCII.GetString(nameBytes, 0, nameLen)
                End If

                ' Section-number sentinels (per Microsoft PE/COFF spec).
                Select Case entry.SectionNumber
                    Case 0 : entry.SectionName = "UNDEFINED"
                    Case -1 : entry.SectionName = "ABSOLUTE"
                    Case -2 : entry.SectionName = "DEBUG"
                    Case Else
                        If entry.SectionNumber >= 1 AndAlso entry.SectionNumber <= pe.Sections.Count Then
                            entry.SectionName = pe.Sections(entry.SectionNumber - 1).Name
                        Else
                            entry.SectionName = "(out of range)"
                        End If
                End Select

                result.Add(entry)
                skipAux = entry.NumberOfAuxSymbols
                i += 1UI
            End While
        Catch ex As Exception
            pe.ParseError = $"ParseCoffSymbolTable: {ex.Message}"
        End Try
        Return result
    End Function

    ' ── Overlay detection ───────────────────────────────────────────────────
    Private Function DetectOverlay(pe As PeFileInfo) As OverlayInfo
        Dim info As New OverlayInfo()
        Try
            If pe.FileBytes Is Nothing OrElse pe.Sections.Count = 0 Then Return info

            ' Overlay starts after the last byte of the last section's raw data
            Dim lastSectionEnd As Long = 0
            For Each sec In pe.Sections
                If sec.PointerToRawData > 0UI AndAlso sec.SizeOfRawData > 0UI Then
                    Dim sEnd = CLng(sec.PointerToRawData) + CLng(sec.SizeOfRawData)
                    If sEnd > lastSectionEnd Then lastSectionEnd = sEnd
                End If
            Next

            If lastSectionEnd > 0 AndAlso lastSectionEnd < pe.FileBytes.Length Then
                ' The Win32 Authenticode certificate table (data directory index 4) lives
                ' after all sections by design — its VirtualAddress is a raw file offset,
                ' not an RVA.  A signed binary whose cert table fills the rest of the file
                ' does NOT have a real overlay; exclude that case before flagging one.
                Dim hasCertOnly As Boolean = False
                If pe.DataDirectories.Count > 4 Then
                    Dim certDir = pe.DataDirectories(4)
                    If certDir.IsPresent Then
                        Dim certEnd As Long = CLng(certDir.VirtualAddress) + CLng(certDir.Size)
                        If certEnd = pe.FileBytes.Length AndAlso
                           CLng(certDir.VirtualAddress) = lastSectionEnd Then
                            hasCertOnly = True
                        End If
                    End If
                End If

                If Not hasCertOnly Then
                    info.HasOverlay = True
                    info.OverlayOffset = lastSectionEnd
                    info.OverlaySize = pe.FileBytes.Length - lastSectionEnd
                    Dim overlayBytes(CInt(Math.Min(info.OverlaySize, 65536L)) - 1) As Byte
                    Buffer.BlockCopy(pe.FileBytes, CInt(lastSectionEnd), overlayBytes, 0, overlayBytes.Length)
                    info.Entropy = ShannonEntropy(overlayBytes)
                End If
            End If
        Catch ex As Exception
            pe.ParseError = $"DetectOverlay: {ex.Message}"
        End Try
        Return info
    End Function

    ' Writes the overlay bytes (pe.FileBytes[OverlayOffset .. end of file])
    ' to outPath.  Returns (True, size) on success or (False, 0) on any
    ' failure — no overlay, IO error, or nonsensical stored range.
    '
    ' The whole file is already cached on pe.FileBytes (a Byte(), so bounded
    ' by ~2 GB), and the overlay offset/size were computed from 32-bit PE
    ' fields, so the range is guaranteed to fit an Int32 — no chunking
    ' needed and no intermediate copy.  If the caller passes a PE whose
    ' FileBytes was somehow cleared, we bail cleanly.
    Public Function ExtractOverlayToFile(pe As PeFileInfo,
                                          outPath As String,
                                          Optional debugAction As Action(Of String) = Nothing
                                          ) As (Success As Boolean, BytesWritten As Long)
        If pe Is Nothing OrElse Not pe.IsValidPe Then
            AppUtils.DebugLog("PE", "ExtractOverlayToFile:PE not valid.", debugAction)
            Return (False, 0)
        End If
        If pe.Overlay Is Nothing OrElse Not pe.Overlay.HasOverlay Then
            AppUtils.DebugLog("PE", "ExtractOverlayToFile:file has no overlay to extract.", debugAction)
            Return (False, 0)
        End If
        If pe.FileBytes Is Nothing Then
            AppUtils.DebugLog("PE", "ExtractOverlayToFile:PE file bytes are not cached.", debugAction)
            Return (False, 0)
        End If

        Dim off As Long = pe.Overlay.OverlayOffset
        Dim sz As Long = pe.Overlay.OverlaySize
        If off < 0 OrElse sz <= 0 OrElse off + sz > pe.FileBytes.LongLength Then
            AppUtils.DebugLog("PE", $"ExtractOverlayToFile:bad overlay range off=0x{off:X} sz={sz} fileLen={pe.FileBytes.LongLength}.", debugAction)
            Return (False, 0)
        End If

        Try
            Using fs As New IO.FileStream(outPath, IO.FileMode.Create, IO.FileAccess.Write,
                                           IO.FileShare.None, 65536)
                fs.Write(pe.FileBytes, CInt(off), CInt(sz))
            End Using
            Return (True, sz)
        Catch ex As Exception
            AppUtils.DebugLog("PE", $"ExtractOverlayToFile:{ex.Message}", debugAction)
            Return (False, 0)
        End Try
    End Function

    ' =========================================================
    ' Flag decoders
    ' =========================================================

    ' Static lookup table — see KnownTypeNames in HandleEnumerator.vb for the
    ' same pattern; a flat code→name table is easier to scan/extend than a
    ' one-Case-per-line block once it grows past a handful of entries.
    Private ReadOnly MachineNames As New Dictionary(Of UShort, String) From {
        {&H0US, "Unknown"}, {&H14CUS, "x86 (i386)"}, {&H8664US, "x64 (AMD64)"},
        {&HAA64US, "ARM64"}, {&H1C4US, "ARM (Thumb-2)"}, {&H1C0US, "ARM little-endian"},
        {&H200US, "IA-64 (Itanium)"}, {&H5032US, "RISC-V 32-bit"}, {&H5064US, "RISC-V 64-bit"},
        {&H5128US, "RISC-V 128-bit"}, {&H6232US, "LoongArch 32-bit"}, {&H6264US, "LoongArch 64-bit"},
        {&HBCUS, "EBC (EFI Byte Code)"}
    }

    Private Function DecodeMachine(machine As UShort) As String
        Dim name As String = Nothing
        If MachineNames.TryGetValue(machine, name) Then Return name
        Return $"Unknown (0x{machine:X4})"
    End Function

    Private ReadOnly SubsystemNames As New Dictionary(Of UShort, String) From {
        {0US, "Unknown"}, {1US, "Native"}, {2US, "Windows GUI"}, {3US, "Windows Console (CUI)"},
        {5US, "OS/2 Console"}, {7US, "POSIX Console"}, {9US, "Windows CE GUI"},
        {10US, "EFI Application"}, {11US, "EFI Boot Service Driver"}, {12US, "EFI Runtime Driver"},
        {13US, "EFI ROM"}, {14US, "Xbox"}, {16US, "Windows Boot Application"}
    }

    Private Function DecodeSubsystem(subsys As UShort) As String
        Dim name As String = Nothing
        If SubsystemNames.TryGetValue(subsys, name) Then Return name
        Return $"Unknown ({subsys})"
    End Function

    ' Generic bitmap → DecodedFlags for the ComImage / EX_DLL_CHARACTERISTICS
    ' style tables where each bit has a canonical name.  Existing per-field
    ' decoders were written before we had a table — leave them alone.
    Private Function DecodeFlagBitmap(value As UInteger,
                                       bits As Dictionary(Of UInteger, String)) As DecodedFlags
        Dim d As New DecodedFlags() With {.RawValue = value}
        For Each kv In bits
            If (value And kv.Key) <> 0UI Then d.Flags.Add(kv.Value)
        Next
        Return d
    End Function

    Private Function DecodeCoffCharacteristics(ch As UShort) As DecodedFlags
        Dim d As New DecodedFlags() With {.RawValue = ch}
        If (ch And &H1US) <> 0US Then d.Flags.Add("RELOCS_STRIPPED")
        If (ch And &H2US) <> 0US Then d.Flags.Add("EXECUTABLE_IMAGE")
        If (ch And &H4US) <> 0US Then d.Flags.Add("LINE_NUMS_STRIPPED")
        If (ch And &H8US) <> 0US Then d.Flags.Add("LOCAL_SYMS_STRIPPED")
        If (ch And &H10US) <> 0US Then d.Flags.Add("AGGRESSIVE_WS_TRIM")
        If (ch And &H20US) <> 0US Then d.Flags.Add("LARGE_ADDRESS_AWARE")
        If (ch And &H80US) <> 0US Then d.Flags.Add("BYTES_REVERSED_LO")
        If (ch And &H100US) <> 0US Then d.Flags.Add("32BIT_MACHINE")
        If (ch And &H200US) <> 0US Then d.Flags.Add("DEBUG_STRIPPED")
        If (ch And &H400US) <> 0US Then d.Flags.Add("REMOVABLE_RUN_FROM_SWAP")
        If (ch And &H800US) <> 0US Then d.Flags.Add("NET_RUN_FROM_SWAP")
        If (ch And &H1000US) <> 0US Then d.Flags.Add("SYSTEM")
        If (ch And &H2000US) <> 0US Then d.Flags.Add("DLL")
        If (ch And &H4000US) <> 0US Then d.Flags.Add("UP_SYSTEM_ONLY")
        If (ch And &H8000US) <> 0US Then d.Flags.Add("BYTES_REVERSED_HI")
        Return d
    End Function

    Private Function DecodeDllCharacteristics(ch As UShort) As DecodedFlags
        Dim d As New DecodedFlags() With {.RawValue = ch}
        If (ch And &H20US) <> 0US Then d.Flags.Add("HIGH_ENTROPY_VA")
        If (ch And &H40US) <> 0US Then d.Flags.Add("DYNAMIC_BASE (ASLR)")
        If (ch And &H80US) <> 0US Then d.Flags.Add("FORCE_INTEGRITY")
        If (ch And &H100US) <> 0US Then d.Flags.Add("NX_COMPAT (DEP)")
        If (ch And &H200US) <> 0US Then d.Flags.Add("NO_ISOLATION")
        If (ch And &H400US) <> 0US Then d.Flags.Add("NO_SEH")
        If (ch And &H800US) <> 0US Then d.Flags.Add("NO_BIND")
        If (ch And &H1000US) <> 0US Then d.Flags.Add("APPCONTAINER")
        If (ch And &H2000US) <> 0US Then d.Flags.Add("WDM_DRIVER")
        If (ch And &H4000US) <> 0US Then d.Flags.Add("GUARD_CF")
        If (ch And &H8000US) <> 0US Then d.Flags.Add("TERMINAL_SERVER_AWARE")
        Return d
    End Function

    Private Function DecodeSectionCharacteristics(ch As UInteger) As DecodedFlags
        Dim d As New DecodedFlags() With {.RawValue = ch}
        If (ch And &H20UI) <> 0UI Then d.Flags.Add("CNT_CODE")
        If (ch And &H40UI) <> 0UI Then d.Flags.Add("CNT_INITIALIZED_DATA")
        If (ch And &H80UI) <> 0UI Then d.Flags.Add("CNT_UNINITIALIZED_DATA")
        If (ch And &H200UI) <> 0UI Then d.Flags.Add("LNK_INFO")
        If (ch And &H800UI) <> 0UI Then d.Flags.Add("LNK_REMOVE")
        If (ch And &H1000UI) <> 0UI Then d.Flags.Add("LNK_COMDAT")
        If (ch And &H8000UI) <> 0UI Then d.Flags.Add("GPREL")
        If (ch And &H100000UI) <> 0UI Then d.Flags.Add("ALIGN_1")
        If (ch And &H200000UI) <> 0UI Then d.Flags.Add("ALIGN_2")
        If (ch And &H400000UI) <> 0UI Then d.Flags.Add("ALIGN_4")
        If (ch And &H1000000UI) <> 0UI Then d.Flags.Add("LNK_NRELOC_OVFL")
        If (ch And &H2000000UI) <> 0UI Then d.Flags.Add("MEM_DISCARDABLE")
        If (ch And &H4000000UI) <> 0UI Then d.Flags.Add("MEM_NOT_CACHED")
        If (ch And &H8000000UI) <> 0UI Then d.Flags.Add("MEM_NOT_PAGED")
        If (ch And &H10000000UI) <> 0UI Then d.Flags.Add("MEM_SHARED")
        If (ch And &H20000000UI) <> 0UI Then d.Flags.Add("MEM_EXECUTE")
        If (ch And &H40000000UI) <> 0UI Then d.Flags.Add("MEM_READ")
        If (ch And &H80000000UI) <> 0UI Then d.Flags.Add("MEM_WRITE")
        Return d
    End Function

    Private Function DecodeGuardFlags(gf As UInteger) As DecodedFlags
        Dim d As New DecodedFlags() With {.RawValue = gf}
        If (gf And &H100UI) <> 0UI Then d.Flags.Add("CF_INSTRUMENTED")
        If (gf And &H200UI) <> 0UI Then d.Flags.Add("CFW_INSTRUMENTED")
        If (gf And &H400UI) <> 0UI Then d.Flags.Add("CF_FUNCTION_TABLE_PRESENT")
        If (gf And &H800UI) <> 0UI Then d.Flags.Add("SECURITY_COOKIE_UNUSED")
        If (gf And &H1000UI) <> 0UI Then d.Flags.Add("PROTECT_DELAYLOAD_IAT")
        If (gf And &H2000UI) <> 0UI Then d.Flags.Add("DELAYLOAD_IAT_IN_ITS_OWN_SECTION")
        If (gf And &H4000UI) <> 0UI Then d.Flags.Add("CF_EXPORT_SUPPRESSION_INFO_PRESENT")
        If (gf And &H8000UI) <> 0UI Then d.Flags.Add("CF_ENABLE_EXPORT_SUPPRESSION")
        If (gf And &H10000UI) <> 0UI Then d.Flags.Add("CF_LONGJUMP_TABLE_PRESENT")
        If (gf And &H20000000UI) <> 0UI Then d.Flags.Add("RF_INSTRUMENTED")
        If (gf And &H40000000UI) <> 0UI Then d.Flags.Add("RF_ENABLE")
        If (gf And &H80000000UI) <> 0UI Then d.Flags.Add("RF_STRICT")
        Return d
    End Function

    ' IMAGE_DEBUG_TYPE_* per current Microsoft PE/COFF spec.  Every entry
    ' below 13 in the previous version of this table was misnumbered — the
    ' new decoders in ParseDebugDirectory already branched on the correct
    ' numeric IDs, so only the display name needed fixing.
    Private ReadOnly DebugTypeNames As New Dictionary(Of UInteger, String) From {
        {0UI, "Unknown"}, {1UI, "COFF"}, {2UI, "CodeView (PDB)"}, {3UI, "FPO"},
        {4UI, "Misc (DBG path)"}, {5UI, "Exception"}, {6UI, "Fixup"},
        {7UI, "OMAP_TO_SRC"}, {8UI, "OMAP_FROM_SRC"}, {9UI, "Borland"},
        {10UI, "Reserved10"}, {11UI, "CLSID"}, {12UI, "VC++ Feature"},
        {13UI, "POGO (Profile-Guided)"}, {14UI, "ILTCG"}, {15UI, "MPX"},
        {16UI, "Repro"}, {17UI, "EmbeddedPortablePDB"}, {18UI, "SPGO"},
        {19UI, "PDB Checksum"}, {20UI, "Ex DLL Characteristics"}, {21UI, "PerfMap"}
    }

    Private Function DecodeDebugType(t As UInteger) As String
        Dim name As String = Nothing
        If DebugTypeNames.TryGetValue(t, name) Then Return name
        Return $"Unknown ({t})"
    End Function

    ' =========================================================
    ' Low-level helpers
    ' =========================================================

    Private Function ReadAsciiString(data As Byte(), offset As Integer,
                                     Optional maxLen As Integer = 512) As String
        If offset < 0 OrElse offset >= data.Length Then Return ""
        Dim sb As New StringBuilder()
        Dim i = offset
        While i < data.Length AndAlso i - offset < maxLen
            Dim b = data(i)
            If b = 0 Then Exit While
            sb.Append(ChrW(b))
            i += 1
        End While
        Return sb.ToString()
    End Function

    Private Function ComputeSectionEntropy(data As Byte(), sec As SectionHeader) As Double
        If sec.PointerToRawData = 0UI OrElse sec.SizeOfRawData = 0UI Then Return 0.0
        Dim off = CInt(sec.PointerToRawData)
        If off >= data.Length Then Return 0.0
        Dim size = CInt(Math.Min(sec.SizeOfRawData, CUInt(data.Length - off)))
        If size <= 0 Then Return 0.0
        Dim chunk(size - 1) As Byte
        Buffer.BlockCopy(data, off, chunk, 0, size)
        Return ShannonEntropy(chunk)
    End Function

    Public Function DetectPacker(pe As PeFileInfo) As PackerDetectionResult
        Dim result As New PackerDetectionResult()

        result.IsValidPe = pe.IsValidPe

        If Not pe.IsValidPe Then
            result.PackerName = "Not a valid PE"
            result.ProbablyPacked = False
            result.Confidence = 0
            result.Reasons.Add(pe.ParseError)
            Return result
        End If

        Dim names = pe.Sections.
        Select(Function(s) If(s.Name, String.Empty).Trim().ToLowerInvariant()).
        ToList()

        Dim wholeFileText = AppUtils.BytesToAscii(pe.FileBytes, 32768, " "c)

        ' =========================
        ' Strong signature matches
        ' =========================
        If names.Any(Function(n) n = "upx0" OrElse n = "upx1" OrElse n = "upx2") OrElse
       wholeFileText.IndexOf("UPX!", StringComparison.OrdinalIgnoreCase) >= 0 Then

            result.ProbablyPacked = True
            result.PackerName = "UPX"
            result.Confidence = 98
            result.Reasons.Add("Matched UPX section names and/or UPX! marker.")
            Return result
        End If

        If names.Any(Function(n) n = ".mpress1" OrElse n = ".mpress2") Then
            result.ProbablyPacked = True
            result.PackerName = "MPRESS"
            result.Confidence = 97
            result.Reasons.Add("Matched MPRESS section names.")
            Return result
        End If

        If names.Any(Function(n) n = ".aspack" OrElse n = "aspack") Then
            result.ProbablyPacked = True
            result.PackerName = "ASPack"
            result.Confidence = 97
            result.Reasons.Add("Matched ASPack section names.")
            Return result
        End If

        If names.Any(Function(n) n = "pecompact2" OrElse n = "pec2to" OrElse n = "pec2mo") Then
            result.ProbablyPacked = True
            result.PackerName = "PECompact"
            result.Confidence = 97
            result.Reasons.Add("Matched PECompact section names.")
            Return result
        End If

        If names.Any(Function(n) n = ".vmp0" OrElse n = ".vmp1" OrElse n = ".vmp2") Then
            result.ProbablyPacked = True
            result.PackerName = "VMProtect"
            result.Confidence = 97
            result.Reasons.Add("Matched VMProtect section names.")
            Return result
        End If

        If names.Any(Function(n) n.Contains("themida")) Then
            result.ProbablyPacked = True
            result.PackerName = "Themida"
            result.Confidence = 96
            result.Reasons.Add("Matched Themida section name.")
            Return result
        End If

        If names.Any(Function(n) n = ".enigma1" OrElse n = ".enigma2") Then
            result.ProbablyPacked = True
            result.PackerName = "Enigma Protector"
            result.Confidence = 96
            result.Reasons.Add("Matched Enigma section names.")
            Return result
        End If

        If names.Any(Function(n) n = ".nsp0" OrElse n = ".nsp1" OrElse n = ".nsp2") Then
            result.ProbablyPacked = True
            result.PackerName = "NSPack"
            result.Confidence = 97
            result.Reasons.Add("Matched NSPack section names.")
            Return result
        End If

        If names.Any(Function(n) n = ".petite") OrElse
           wholeFileText.IndexOf("petite", StringComparison.OrdinalIgnoreCase) >= 0 Then
            result.ProbablyPacked = True
            result.PackerName = "PEtite"
            result.Confidence = 95
            result.Reasons.Add("Matched PEtite section name and/or string.")
            Return result
        End If

        If names.Any(Function(n) n = ".spinlock") OrElse
           wholeFileText.IndexOf("pespin", StringComparison.OrdinalIgnoreCase) >= 0 Then
            result.ProbablyPacked = True
            result.PackerName = "PESpin"
            result.Confidence = 95
            result.Reasons.Add("Matched PESpin section name and/or string.")
            Return result
        End If

        If names.Any(Function(n) n = "kkrunchy") Then
            result.ProbablyPacked = True
            result.PackerName = "Kkrunchy"
            result.Confidence = 97
            result.Reasons.Add("Matched kkrunchy section name.")
            Return result
        End If

        If names.Any(Function(n) n = ".tlock") OrElse
           wholeFileText.IndexOf("telock", StringComparison.OrdinalIgnoreCase) >= 0 Then
            result.ProbablyPacked = True
            result.PackerName = "tElock"
            result.Confidence = 95
            result.Reasons.Add("Matched tElock section name and/or string.")
            Return result
        End If

        If names.Any(Function(n) n = ".obsidium") Then
            result.ProbablyPacked = True
            result.PackerName = "Obsidium"
            result.Confidence = 97
            result.Reasons.Add("Matched Obsidium section name.")
            Return result
        End If

        If names.Any(Function(n) n = ".sedata") Then
            result.ProbablyPacked = True
            result.PackerName = "Safengine/Shielden"
            result.Confidence = 96
            result.Reasons.Add("Matched Safengine/Shielden section name.")
            Return result
        End If

        If names.Any(Function(n) n = ".vmsec") Then
            result.ProbablyPacked = True
            result.PackerName = "Code Virtualizer"
            result.Confidence = 96
            result.Reasons.Add("Matched Code Virtualizer section name.")
            Return result
        End If

        If wholeFileText.IndexOf("silicon realms", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
           names.Any(Function(n) n = ".imrsiv") Then
            result.ProbablyPacked = True
            result.PackerName = "Armadillo"
            result.Confidence = 95
            result.Reasons.Add("Matched Armadillo signature string and/or section name.")
            Return result
        End If

        If wholeFileText.IndexOf("acprotect", StringComparison.OrdinalIgnoreCase) >= 0 Then
            result.ProbablyPacked = True
            result.PackerName = "ACProtect"
            result.Confidence = 94
            result.Reasons.Add("Matched ACProtect string.")
            Return result
        End If

        If names.Any(Function(n) n.StartsWith(".expr", StringComparison.OrdinalIgnoreCase)) Then
            result.ProbablyPacked = True
            result.PackerName = "eXPressor"
            result.Confidence = 95
            result.Reasons.Add("Matched eXPressor section name.")
            Return result
        End If

        If wholeFileText.IndexOf("winupack", StringComparison.OrdinalIgnoreCase) >= 0 Then
            result.ProbablyPacked = True
            result.PackerName = "WinUpack"
            result.Confidence = 94
            result.Reasons.Add("Matched WinUpack string.")
            Return result
        End If

        ' .NET-specific protectors — only meaningful when the CLR header is still intact.
        If pe.IsDotNet Then
            If wholeFileText.IndexOf("confuserex", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
               wholeFileText.IndexOf("confuser.core", StringComparison.OrdinalIgnoreCase) >= 0 Then
                result.ProbablyPacked = True
                result.PackerName = "ConfuserEx"
                result.Confidence = 93
                result.Reasons.Add("Matched ConfuserEx strings in managed assembly.")
                Return result
            End If
            If wholeFileText.IndexOf("eziriz", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
               wholeFileText.IndexOf("netreactor", StringComparison.OrdinalIgnoreCase) >= 0 Then
                result.ProbablyPacked = True
                result.PackerName = ".NET Reactor"
                result.Confidence = 93
                result.Reasons.Add("Matched .NET Reactor / Eziriz strings in managed assembly.")
                Return result
            End If
            If wholeFileText.IndexOf("smartassembly", StringComparison.OrdinalIgnoreCase) >= 0 Then
                result.ProbablyPacked = True
                result.PackerName = "SmartAssembly"
                result.Confidence = 92
                result.Reasons.Add("Matched SmartAssembly string in managed assembly.")
                Return result
            End If
        End If

        ' =========================
        ' Heuristic detection
        ' =========================
        Dim suspiciousScore As Integer = 0

        ' Use the already-parsed import descriptor list — no need to re-walk raw bytes.
        Dim importCount As Integer = pe.ImportDescriptors.Count
        Dim hasImports As Boolean = importCount > 2

        Dim hasNormalCodeSection As Boolean = pe.Sections.Any(
        Function(s) If(s.Name, String.Empty).Equals(".text", StringComparison.OrdinalIgnoreCase) AndAlso
                    s.Entropy >= 5.5 AndAlso
                    s.Entropy <= 7.0
    )

        Dim executableSections = pe.Sections.
        Where(Function(s) (s.Characteristics And &H20000000UI) <> 0UI).
        ToList()

        Dim highEntropyExecSections = executableSections.
        Where(Function(s) s.Entropy >= 7.2).
        ToList()

        Dim moderatelyHighEntropyExecSections = executableSections.
        Where(Function(s) s.Entropy >= 6.8 AndAlso s.Entropy < 7.2).
        ToList()

        ' High entropy EXECUTABLE sections are much stronger indicators than generic entropy
        If highEntropyExecSections.Count >= 1 Then
            suspiciousScore += 3
            For Each sec In highEntropyExecSections
                result.Reasons.Add($"High entropy executable section: {sec.Name} (H={sec.Entropy:F2})")
            Next
        ElseIf moderatelyHighEntropyExecSections.Count >= 2 Then
            suspiciousScore += 2
            For Each sec In moderatelyHighEntropyExecSections
                result.Reasons.Add($"Moderately high entropy executable section: {sec.Name} (H={sec.Entropy:F2})")
            Next
        End If

        ' Secondary signal: any section (including non-executable) above 7.5.
        ' Skip sections already counted in highEntropyExecSections to avoid
        ' inflating the score for the same section twice.
        ' sec.Entropy is already computed during parsing — no need to re-extract
        ' raw bytes and recompute Shannon entropy here.
        For Each sec In pe.Sections
            If sec.Entropy >= 7.5 AndAlso Not highEntropyExecSections.Contains(sec) Then
                suspiciousScore += 1
                result.Reasons.Add($"Very high entropy section: {sec.Name} (H={sec.Entropy:F2})")
            End If
        Next

        ' Entry point in suspicious section
        Dim epSection = pe.FindSectionForRva(pe.OptionalHeader.AddressOfEntryPoint)
        If epSection IsNot Nothing Then
            Dim epName = If(epSection.Name, String.Empty).ToLowerInvariant()

            If Not (epName = ".text" OrElse
                epName = "text" OrElse
                epName = "code" OrElse
                epName.StartsWith(".text", StringComparison.OrdinalIgnoreCase)) Then

                suspiciousScore += 2
                result.Reasons.Add($"Entry point is in unusual section: {epSection.Name}")
            End If
        End If

        ' Import count heuristic
        If importCount > 0 AndAlso importCount <= 2 Then
            suspiciousScore += 1
            result.Reasons.Add($"Very low import descriptor count: {importCount}")
        End If

        ' LoadLibrary + GetProcAddress as the only imports is a classic packer stub pattern.
        Dim loaderStubs As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase) From {
            "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress"
        }
        Dim allImportedFnNames = pe.ImportDescriptors.
            SelectMany(Function(d) d.Functions).
            Select(Function(f) f.Name).
            Where(Function(n) Not String.IsNullOrEmpty(n)).
            ToList()
        If allImportedFnNames.Count > 0 AndAlso
           allImportedFnNames.All(Function(n) loaderStubs.Contains(n)) Then
            suspiciousScore += 4
            result.Reasons.Add("All imports are LoadLibrary/GetProcAddress variants — classic packer IAT stub")
        End If

        ' Section VirtualSize >> SizeOfRawData — data is decompressed to a much larger
        ' region at runtime, typical of packers that embed a small stub + compressed payload.
        For Each sec In pe.Sections
            If sec.SizeOfRawData > 0 AndAlso CULng(sec.VirtualSize) > CULng(sec.SizeOfRawData) * 8UL Then
                suspiciousScore += 2
                result.Reasons.Add($"Section {sec.Name}: VirtualSize ({sec.VirtualSize:X}h) >> SizeOfRawData ({sec.SizeOfRawData:X}h) — possible unpack target")
            End If
        Next

        ' Non-standard section names
        Dim knownBenign As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase) From {
        ".text", ".rdata", ".data", ".pdata", ".idata", ".edata", ".rsrc", ".reloc",
        ".tls", ".gfids", ".00cfg", ".didat",
        "text", "code", "data", "bss", "rdata", "rsrc"
    }

        Dim oddSections = names.Where(Function(n) Not String.IsNullOrWhiteSpace(n) AndAlso Not knownBenign.Contains(n)).Count()
        If oddSections >= 4 Then
            suspiciousScore += 1
            result.Reasons.Add($"Several non-standard section names found: {oddSections}")
        End If

        ' RWX detection
        Dim rwxSections = pe.Sections.Where(Function(s) _
    (s.Characteristics And &H20000000UI) <> 0UI AndAlso
    (s.Characteristics And &H80000000UI) <> 0UI).ToList()

        If rwxSections.Count > 0 Then
            suspiciousScore += 3
            result.Reasons.Add($"RWX section(s): {rwxSections.Count}")
        End If

        ' EP entropy
        If epSection IsNot Nothing AndAlso epSection.Entropy > 7.2 Then
            suspiciousScore += 2
            result.Reasons.Add($"High entropy entry point section ({epSection.Name})")
        End If

        ' High-entropy overlay — packed payload appended after the last section.
        If pe.Overlay.HasOverlay Then
            If pe.Overlay.Entropy >= 7.2 Then
                suspiciousScore += 3
                result.Reasons.Add($"High-entropy overlay ({pe.Overlay.OverlaySize} bytes, H={pe.Overlay.Entropy:F2}) — compressed/encrypted payload common in packers")
            ElseIf pe.Overlay.Entropy >= 6.5 Then
                suspiciousScore += 1
                result.Reasons.Add($"Overlay present ({pe.Overlay.OverlaySize} bytes, H={pe.Overlay.Entropy:F2})")
            End If
        End If

        ' TLS callbacks — frequently used by protectors (Themida, VMProtect, Obsidium) for
        ' pre-EP anti-debug code that runs before the OEP.
        If pe.TlsDirectory IsNot Nothing AndAlso pe.TlsDirectory.CallbackRvas.Count > 0 Then
            suspiciousScore += 1
            result.Reasons.Add($"TLS callbacks present ({pe.TlsDirectory.CallbackRvas.Count}) — common in protectors for pre-EP execution")
        End If

        ' Missing relocations (safe access!)
        If pe.DataDirectories.Count > 5 AndAlso Not pe.DataDirectories(5).IsPresent Then
            suspiciousScore += 1
            result.Reasons.Add("No relocation table (ASLR disabled)")
        End If

        ' Benign indicators
        Dim benignScore As Integer = 0

        If hasNormalCodeSection Then
            benignScore += 1
            result.Reasons.Add("Normal .text section entropy/profile detected.")
        End If

        If hasImports Then
            benignScore += 1
            result.Reasons.Add($"Non-trivial import descriptor count detected: {importCount}")
        End If

        If epSection IsNot Nothing Then
            Dim epName = If(epSection.Name, String.Empty)
            If epName.Equals(".text", StringComparison.OrdinalIgnoreCase) OrElse
           epName.StartsWith(".text", StringComparison.OrdinalIgnoreCase) Then
                benignScore += 1
                result.Reasons.Add("Entry point is in a normal code section.")
            End If
        End If

        ' Debug directory presence is a strong benign signal — packers strip symbols.
        If pe.DebugEntries IsNot Nothing AndAlso pe.DebugEntries.Count > 0 Then
            benignScore += 2
            result.Reasons.Add("Debug directory present (symbols not stripped)")
        End If

        ' =========================
        ' Final verdict
        ' =========================
        If suspiciousScore >= 5 AndAlso benignScore = 0 Then
            result.ProbablyPacked = True
            result.PackerName = "Unknown/custom packer"
            result.Confidence = Math.Min(90, 55 + suspiciousScore * 8)
            result.DetectionType = If(result.Confidence >= 80, "Strong", "Medium")

        ElseIf suspiciousScore >= 5 AndAlso benignScore <= 1 Then
            result.ProbablyPacked = True
            result.PackerName = "Possibly packed/protected"
            result.Confidence = Math.Min(80, 45 + suspiciousScore * 6)
            result.DetectionType = "Medium"

        ElseIf suspiciousScore >= 3 AndAlso benignScore = 0 Then
            result.ProbablyPacked = True
            result.PackerName = "Possibly packed/protected"
            result.Confidence = Math.Min(72, 40 + suspiciousScore * 6)
            result.DetectionType = "Heuristic"

        Else
            result.ProbablyPacked = False
            result.PackerName = "No packer signature detected"
            result.Confidence = If(suspiciousScore = 0, 70, 60)

            If result.Confidence >= 90 Then
                result.DetectionType = "Strong"
            ElseIf result.Confidence >= 70 Then
                result.DetectionType = "Medium"
            Else
                result.DetectionType = "Heuristic"
            End If

            If result.Reasons.Count = 0 Then
                result.Reasons.Add("No strong signature or heuristic indicated packing.")
            End If
        End If

        Return result
    End Function

    ' =========================================================
    ' Compiler detection
    ' =========================================================
    Public Function DetectCompiler(pe As PeFileInfo) As CompilerDetectionResult
        Dim result As New CompilerDetectionResult()
        result.IsValidPe = pe.IsValidPe

        If Not pe.IsValidPe Then
            result.CompilerName = "Not a valid PE"
            result.Confidence = 0
            result.DetectionType = "Invalid"
            result.Evidence.Add(pe.ParseError)
            Return result
        End If

        Dim text = AppUtils.BytesToAscii(pe.FileBytes, 65536, " "c).ToLowerInvariant()
        Dim sectionNames = pe.Sections.
            Select(Function(s) If(s.Name, String.Empty).Trim().ToLowerInvariant()).
            ToList()

        ' Compute Rust and Go signals early; both are needed before the Rich header
        ' block to correctly handle the MSVC-linker target case where the Rich header
        ' is present but the language is actually Rust or Go.
        Dim hasRustc As Boolean = text.Contains("rustc")
        Dim hasRustRuntime As Boolean = text.Contains("std::rt") OrElse
                                        text.Contains("panic_unwind") OrElse
                                        text.Contains("core::panicking") OrElse
                                        text.Contains("rust_begin_unwind") OrElse
                                        text.Contains("rust_panic")
        Dim hasCargo As Boolean = text.Contains("cargo")

        Dim hasGoSection As Boolean = sectionNames.Contains(".gopclntab") OrElse
                                      sectionNames.Contains(".go.buildinfo")
        Dim hasGoStrings As Boolean = text.Contains("go build") OrElse
                                      text.Contains("golang") OrElse
                                      text.Contains("runtime.main") OrElse
                                      text.Contains("go:buildinfo")

        ' PDB path from debug entries — present in many release builds, reveals
        ' build-system paths that are compiler-specific even without full symbols.
        Dim pdbPath As String = Nothing
        If pe.DebugEntries IsNot Nothing Then
            Dim pdbEntry = pe.DebugEntries.FirstOrDefault(Function(d) Not String.IsNullOrEmpty(d.PdbPath))
            If pdbEntry IsNot Nothing Then pdbPath = pdbEntry.PdbPath.ToLowerInvariant()
        End If

        ' =========================
        ' Visual Basic 6
        ' =========================
        ' MSVBVM60 import is unambiguous — VB6 runtime is not used by any other toolchain.
        If pe.ImportDescriptors.Any(Function(d) d.DllName.ToLowerInvariant().Contains("msvbvm60") OrElse
                                                d.DllName.ToLowerInvariant().Contains("vba6")) Then
            result.CompilerName = "Visual Basic 6"
            result.Confidence = 97
            result.DetectionType = "Strong"
            result.Evidence.Add("Imports MSVBVM60.DLL / VBA6.DLL (VB6 runtime)")
            Return result
        End If

        ' =========================
        ' .NET / Managed
        ' =========================
        If pe.IsDotNet Then
            result.CompilerName = ".NET managed assembly"
            result.Confidence = 85
            result.DetectionType = "Strong"
            result.Evidence.Add("CLR Runtime Header is present in the PE data directories.")

            ' Sub-classify the .NET source language where possible.
            If text.Contains("microsoft.fsharp") Then
                result.CompilerName = ".NET managed assembly (F#)"
                result.Evidence.Add("Found Microsoft.FSharp reference — indicates F# source.")
            ElseIf text.Contains("microsoft.visualbasic.compilerservices") Then
                result.CompilerName = ".NET managed assembly (VB.NET)"
                result.Evidence.Add("Found Microsoft.VisualBasic.CompilerServices — strong VB.NET indicator.")
            ElseIf text.Contains("microsoft.visualbasic") Then
                result.CompilerName = ".NET managed assembly (likely VB.NET)"
                result.Evidence.Add("Found Microsoft.VisualBasic reference.")
                result.Notes.Add("This may suggest VB.NET usage, but it is not definitive proof of original source language.")
            ElseIf text.Contains("system.management.automation") Then
                result.CompilerName = ".NET managed assembly (PowerShell host)"
                result.Evidence.Add("Found System.Management.Automation — PowerShell engine reference.")
            Else
                result.Notes.Add("Original source language (C#, VB.NET, F#, etc.) is usually not reliably recoverable from the PE alone.")
            End If

            Return result
        End If

        ' =========================
        ' Microsoft toolchain / MSVC
        ' (or Rust/Go compiled with the MSVC linker — check those first)
        ' =========================
        If pe.RichHeaderEntries IsNot Nothing AndAlso pe.RichHeaderEntries.Count > 0 Then
            ' Derive VS version from linker version + Rich header build numbers.
            Dim linkerMajor = CInt(pe.OptionalHeader.MajorLinkerVersion)
            Dim vsVersion As String
            Select Case linkerMajor
                Case 6 : vsVersion = "VS6 or earlier"
                Case 7 : vsVersion = "VS2002/2003"
                Case 8 : vsVersion = "VS2005"
                Case 9 : vsVersion = "VS2008"
                Case 10 : vsVersion = "VS2010"
                Case 11 : vsVersion = "VS2012"
                Case 12 : vsVersion = "VS2013"
                Case 14
                    ' VS2015–VS2022 all report linker 14.x; differentiate via Rich header build numbers.
                    Dim maxBuild = pe.RichHeaderEntries.Max(Function(e) CInt(e.BuildNumber))
                    If maxBuild >= 30000 Then
                        vsVersion = "VS2022"
                    ElseIf maxBuild >= 27500 Then
                        vsVersion = "VS2019"
                    ElseIf maxBuild >= 25000 Then
                        vsVersion = "VS2017"
                    Else
                        vsVersion = "VS2015"
                    End If
                Case Else
                    vsVersion = $"linker v{linkerMajor}.{pe.OptionalHeader.MinorLinkerVersion}"
            End Select

            If hasRustc OrElse hasRustRuntime Then
                result.CompilerName = $"Rust (MSVC linker — {vsVersion})"
                result.Confidence = If(hasRustc, 88, 82)
                result.DetectionType = "Strong"
                result.Evidence.Add("Rich header present (MSVC linker used).")
                If hasRustc Then result.Evidence.Add("Found rustc string.")
                If hasCargo Then result.Evidence.Add("Found cargo string.")
                If hasRustRuntime Then result.Evidence.Add("Found Rust runtime/panic strings.")
                result.Notes.Add("Rust targeting x86_64-pc-windows-msvc uses the MSVC linker and produces a Rich header.")
                Return result
            End If

            If hasGoSection OrElse hasGoStrings Then
                result.CompilerName = $"Go (MSVC linker — {vsVersion})"
                result.Confidence = 85
                result.DetectionType = "Strong"
                result.Evidence.Add("Rich header present (MSVC linker used).")
                If sectionNames.Contains(".gopclntab") Then result.Evidence.Add("Found .gopclntab section.")
                If sectionNames.Contains(".go.buildinfo") Then result.Evidence.Add("Found .go.buildinfo section.")
                If text.Contains("runtime.main") Then result.Evidence.Add("Found Go runtime strings.")
                Return result
            End If

            result.CompilerName = $"Microsoft Visual C++ / MSVC ({vsVersion})"
            result.Confidence = 95
            result.DetectionType = "Strong"
            result.Evidence.Add("Rich header is present.")
            result.Evidence.Add($"PE linker version: {pe.OptionalHeader.MajorLinkerVersion}.{pe.OptionalHeader.MinorLinkerVersion}")
            result.Notes.Add("Rich headers strongly indicate a Microsoft linker/toolchain.")
            If pdbPath IsNot Nothing Then result.Evidence.Add($"PDB path: {pdbPath}")
            Return result
        End If

        ' =========================
        ' Go
        ' =========================
        If hasGoSection OrElse hasGoStrings Then
            result.CompilerName = "Go (Golang)"
            result.Confidence = If(hasGoSection, 92, 80)
            result.DetectionType = "Strong"
            If sectionNames.Contains(".gopclntab") Then result.Evidence.Add("Found .gopclntab section.")
            If sectionNames.Contains(".go.buildinfo") Then result.Evidence.Add("Found .go.buildinfo section.")
            If text.Contains("runtime.main") Then result.Evidence.Add("Found Go runtime symbol/runtime string.")
            If text.Contains("go build") OrElse text.Contains("golang") OrElse text.Contains("go:buildinfo") Then
                result.Evidence.Add("Found Go build-related strings.")
            End If
            Return result
        End If

        ' =========================
        ' Rust
        ' =========================
        ' "cargo" is too common a word on its own; require rustc or a runtime symbol
        ' as the primary signal, with other markers reinforcing confidence.
        If hasRustc OrElse hasRustRuntime Then
            Dim rustSignals = (If(hasRustc, 1, 0)) + (If(hasRustRuntime, 1, 0)) + (If(hasCargo, 1, 0))
            result.CompilerName = "Rust"
            result.Confidence = If(rustSignals >= 2, 88, If(hasRustc, 82, 78))
            result.DetectionType = If(rustSignals >= 2, "Strong", "Medium")
            If hasRustc Then result.Evidence.Add("Found rustc string.")
            If hasCargo Then result.Evidence.Add("Found cargo string.")
            If hasRustRuntime Then result.Evidence.Add("Found Rust runtime/panic strings.")
            Return result
        End If

        ' =========================
        ' Nim
        ' =========================
        ' Require at least two distinct Nim signals to avoid false positives
        ' from binaries that happen to contain the substring "nim".
        Dim nimSignals As Integer = 0
        If text.Contains("fatal.nim") Then nimSignals += 1
        If text.Contains("system.nim") Then nimSignals += 1
        If text.Contains("nimframe") Then nimSignals += 1
        If text.Contains(".nim") Then nimSignals += 1

        If nimSignals >= 2 Then
            result.CompilerName = "Nim"
            result.Confidence = 75
            result.DetectionType = "Medium"
            If text.Contains("fatal.nim") Then result.Evidence.Add("Found fatal.nim string.")
            If text.Contains("system.nim") Then result.Evidence.Add("Found system.nim string.")
            If text.Contains("nimframe") Then result.Evidence.Add("Found Nim runtime-related string.")
            If text.Contains(".nim") Then result.Evidence.Add("Found .nim file reference.")
            Return result
        End If

        ' =========================
        ' D language
        ' =========================
        If text.Contains("phobos") OrElse
           text.Contains("druntime") Then

            result.CompilerName = "D language (DMD / LDC / GDC)"
            result.Confidence = 75
            result.DetectionType = "Medium"
            If text.Contains("phobos") Then result.Evidence.Add("Found Phobos runtime string.")
            If text.Contains("druntime") Then result.Evidence.Add("Found druntime string.")
            Return result
        End If

        ' =========================
        ' Delphi / Borland
        ' =========================
        If text.Contains("borland") OrElse
           text.Contains("embarcadero") OrElse
           text.Contains("system.pas") OrElse
           text.Contains("vcl") OrElse
           (text.Contains("rtl") AndAlso text.Contains("delphi")) Then

            result.CompilerName = "Delphi / Borland / Embarcadero"
            result.Confidence = 78
            result.DetectionType = "Medium"
            If text.Contains("borland") Then result.Evidence.Add("Found Borland string.")
            If text.Contains("embarcadero") Then result.Evidence.Add("Found Embarcadero string.")
            If text.Contains("system.pas") Then result.Evidence.Add("Found Pascal/Delphi unit reference.")
            If text.Contains("vcl") Then result.Evidence.Add("Found VCL-related string.")
            Return result
        End If

        ' =========================
        ' Free Pascal / Lazarus
        ' =========================
        Dim fpSignals As Integer = 0
        If text.Contains("freepascal") OrElse text.Contains("free pascal") Then fpSignals += 2
        If text.Contains("lazarus") Then fpSignals += 1
        If text.Contains("fpc_") Then fpSignals += 1

        If fpSignals >= 2 Then
            result.CompilerName = "Free Pascal / Lazarus"
            result.Confidence = 80
            result.DetectionType = "Medium"
            If text.Contains("freepascal") OrElse text.Contains("free pascal") Then result.Evidence.Add("Found Free Pascal string.")
            If text.Contains("lazarus") Then result.Evidence.Add("Found Lazarus IDE string.")
            If text.Contains("fpc_") Then result.Evidence.Add("Found FPC runtime symbol prefix.")
            Return result
        End If

        ' =========================
        ' GCC / MinGW
        ' =========================
        If text.Contains("mingw") OrElse
           text.Contains("libgcc") OrElse
           text.Contains("libstdc++") OrElse
           text.Contains("gcc:") Then

            result.CompilerName = "GCC / MinGW"
            result.Confidence = 80
            result.DetectionType = "Medium"
            If text.Contains("mingw") Then result.Evidence.Add("Found MinGW string.")
            If text.Contains("libgcc") Then result.Evidence.Add("Found libgcc reference.")
            If text.Contains("libstdc++") Then result.Evidence.Add("Found libstdc++ reference.")
            If text.Contains("gcc:") Then result.Evidence.Add("Found GCC marker/string.")
            Return result
        End If

        ' =========================
        ' Clang / LLVM
        ' =========================
        If text.Contains("clang") OrElse
           text.Contains("llvm") OrElse
           text.Contains("libc++") Then

            result.CompilerName = "Clang / LLVM"
            result.Confidence = 75
            result.DetectionType = "Medium"
            If text.Contains("clang") Then result.Evidence.Add("Found clang string.")
            If text.Contains("llvm") Then result.Evidence.Add("Found LLVM string.")
            If text.Contains("libc++") Then result.Evidence.Add("Found libc++ reference.")
            Return result
        End If

        ' =========================
        ' Swift
        ' =========================
        If text.Contains("swiftcore") OrElse
           text.Contains("_swift_stdlib_") OrElse
           text.Contains("swift.") Then

            result.CompilerName = "Swift"
            result.Confidence = 82
            result.DetectionType = "Medium"
            If text.Contains("swiftcore") Then result.Evidence.Add("Found SwiftCore string.")
            If text.Contains("_swift_stdlib_") Then result.Evidence.Add("Found Swift stdlib symbol.")
            If text.Contains("swift.") Then result.Evidence.Add("Found Swift module-qualified string.")
            Return result
        End If

        ' =========================
        ' Tiny C Compiler
        ' =========================
        ' "tcc" is only 3 characters and would match substrings like "stcc", "codec", etc.
        ' Require the full name as the primary signal.
        If text.Contains("tiny c compiler") Then
            result.CompilerName = "Tiny C Compiler (TCC)"
            result.Confidence = 75
            result.DetectionType = "Medium"
            result.Evidence.Add("Found 'Tiny C Compiler' string.")
            Return result
        End If

        ' =========================
        ' AutoIt
        ' =========================
        If text.Contains("autoit") OrElse text.Contains("au3!") Then
            result.CompilerName = "AutoIt"
            result.Confidence = 80
            result.DetectionType = "Medium"
            If text.Contains("autoit") Then result.Evidence.Add("Found AutoIt string.")
            If text.Contains("au3!") Then result.Evidence.Add("Found AU3 marker.")
            Return result
        End If

        ' =========================
        ' AutoHotkey
        ' =========================
        If text.Contains("autohotkey") OrElse text.Contains("ahk2exe") Then
            result.CompilerName = "AutoHotkey"
            result.Confidence = 82
            result.DetectionType = "Medium"
            If text.Contains("autohotkey") Then result.Evidence.Add("Found AutoHotkey string.")
            If text.Contains("ahk2exe") Then result.Evidence.Add("Found Ahk2Exe compiler string.")
            Return result
        End If

        ' =========================
        ' Electron / Node.js
        ' =========================
        If text.Contains("electron") OrElse
           text.Contains("node.dll") OrElse
           text.Contains("v8 javascript") Then

            result.CompilerName = "Electron / Node.js"
            result.Confidence = 75
            result.DetectionType = "Heuristic"
            If text.Contains("electron") Then result.Evidence.Add("Found Electron string.")
            If text.Contains("node.dll") Then result.Evidence.Add("Found Node.dll reference.")
            If text.Contains("v8 javascript") Then result.Evidence.Add("Found V8 JavaScript engine string.")
            result.Notes.Add("May indicate a bundled Electron application wrapping JavaScript/TypeScript code.")
            Return result
        End If

        ' =========================
        ' Inno Setup
        ' =========================
        If text.Contains("inno setup") OrElse text.Contains("jrsoftware") Then
            result.CompilerName = "Inno Setup installer"
            result.Confidence = 85
            result.DetectionType = "Strong"
            If text.Contains("inno setup") Then result.Evidence.Add("Found 'Inno Setup' string.")
            If text.Contains("jrsoftware") Then result.Evidence.Add("Found JRSoftware (Inno Setup author) string.")
            Return result
        End If

        ' =========================
        ' NSIS
        ' =========================
        If text.Contains("nullsoft") OrElse text.Contains("nsis") Then
            result.CompilerName = "NSIS installer"
            result.Confidence = 80
            result.DetectionType = "Medium"
            If text.Contains("nullsoft") Then result.Evidence.Add("Found Nullsoft string.")
            If text.Contains("nsis") Then result.Evidence.Add("Found NSIS string.")
            Return result
        End If

        ' =========================
        ' PyInstaller / Python bundle
        ' =========================
        If text.Contains("pyinstaller") OrElse
           text.Contains("pyi-archive_viewer") OrElse
           text.Contains("python") Then

            result.CompilerName = "Python bundle / PyInstaller"
            result.Confidence = 70
            result.DetectionType = "Heuristic"
            If text.Contains("pyinstaller") Then result.Evidence.Add("Found PyInstaller string.")
            If text.Contains("pyi-archive_viewer") Then result.Evidence.Add("Found PyInstaller archive string.")
            If text.Contains("python") Then result.Evidence.Add("Found Python string(s).")
            result.Notes.Add("This may indicate a bundled Python application rather than a traditional compiled native binary.")
            Return result
        End If

        ' =========================
        ' UPX present => compiler ambiguous
        ' =========================
        If text.Contains("upx!") Then
            result.CompilerName = "Packed with UPX (original compiler unknown)"
            result.Confidence = 65
            result.DetectionType = "Heuristic"
            result.Evidence.Add("Found UPX marker.")
            result.Notes.Add("The original compiler/toolchain may be obscured by packing.")
            Return result
        End If

        ' =========================
        ' PDB path hints (debug directory)
        ' =========================
        ' Check after all string-based passes so a PDB path only influences the
        ' result when nothing stronger matched — the path is a secondary signal.
        If pdbPath IsNot Nothing Then
            If pdbPath.Contains("\.cargo\") OrElse pdbPath.Contains("rustc-") Then
                result.CompilerName = "Rust (PDB path hint)"
                result.Confidence = 72
                result.DetectionType = "Heuristic"
                result.Evidence.Add($"PDB path contains Rust build-system markers: {pdbPath}")
                Return result
            End If
            If pdbPath.Contains("\go\") OrElse pdbPath.Contains("gopath") OrElse pdbPath.Contains("go/pkg") Then
                result.CompilerName = "Go (PDB path hint)"
                result.Confidence = 72
                result.DetectionType = "Heuristic"
                result.Evidence.Add($"PDB path contains Go build-system markers: {pdbPath}")
                Return result
            End If
            result.Evidence.Add($"PDB path: {pdbPath}")
        End If

        ' =========================
        ' Section layout heuristic
        ' =========================
        If sectionNames.Contains(".text") AndAlso
           sectionNames.Contains(".rdata") AndAlso
           sectionNames.Contains(".data") AndAlso
           sectionNames.Contains(".pdata") Then

            result.CompilerName = "Likely MSVC-style native layout"
            result.Confidence = 50
            result.DetectionType = "Heuristic"
            result.Evidence.Add("Found typical .text/.rdata/.data/.pdata section layout.")
            result.Notes.Add("This is only a layout heuristic and not definitive.")
            Return result
        End If

        If pe.Sections.Any(Function(s) s.Name.Equals(".pdata", StringComparison.OrdinalIgnoreCase)) Then
            ' .pdata is an MSVC exception-handling table; only apply when nothing
            ' stronger matched (CompilerName will be empty at this point).
            If String.IsNullOrEmpty(result.CompilerName) Then
                result.CompilerName = "Likely MSVC (x64)"
                result.Confidence = 60
                result.DetectionType = "Heuristic"
                result.Evidence.Add("Found .pdata (MSVC exception-handling table)")
            End If
        End If

        If pe.DebugEntries Is Nothing OrElse pe.DebugEntries.Count = 0 Then
            result.Notes.Add("No debug directory (likely stripped)")
        End If

        If pe.ImportDescriptors IsNot Nothing AndAlso pe.ImportDescriptors.Count < 3 Then
            result.Notes.Add("Very low imports (possible static linking)")
        End If

        ' =========================
        ' Fallback
        ' =========================
        result.CompilerName = "Unknown compiler"
        result.Confidence = 10
        result.DetectionType = "Unknown"
        result.Evidence.Add("No strong compiler fingerprints matched.")
        Return result
    End Function

    ' =========================================================
    ' Helpers
    ' =========================================================

    Private Function ShannonEntropy(data As Byte()) As Double
        If data Is Nothing OrElse data.Length = 0 Then Return 0.0

        Dim freq(255) As Integer
        For Each b In data
            freq(b) += 1
        Next

        Dim h As Double = 0.0
        Dim n As Double = data.Length

        For i As Integer = 0 To 255
            If freq(i) > 0 Then
                Dim p = freq(i) / n
                h -= p * (Math.Log(p) / Math.Log(2.0))
            End If
        Next

        Return h
    End Function

    Private Function SectionNameFromBytes(bytes As Byte()) As String
        Dim s = Encoding.ASCII.GetString(bytes)
        ' Truncate at the first null byte per PE spec (names use remaining bytes as padding).
        ' Use TrimEnd(ChrW(0)) only — do NOT trim spaces, because a leading space is
        ' technically a valid (if unusual) part of the name.
        Dim idx = s.IndexOf(ChrW(0))
        If idx >= 0 Then s = s.Substring(0, idx)
        Return s
    End Function

    Private Function ParseRichHeader(data As Byte(), peOffset As Integer) As RichHeader
        Dim header As New RichHeader()

        If peOffset < 128 OrElse peOffset > data.Length Then
            Return header
        End If

        ' Find the last Rich marker before peOffset
        Dim richPos As Integer = -1
        For i As Integer = 0 To peOffset - 8
            If data(i) = AscW("R"c) AndAlso
           data(i + 1) = AscW("i"c) AndAlso
           data(i + 2) = AscW("c"c) AndAlso
           data(i + 3) = AscW("h"c) Then
                richPos = i
            End If
        Next

        If richPos < 0 OrElse richPos + 8 > peOffset Then
            Return header
        End If

        Dim xorKey As UInteger = BitConverter.ToUInt32(data, richPos + 4)
        header.XorKey = xorKey
        header.RichOffset = richPos

        ' Walk backward from the Rich marker to find the DanS marker.
        ' Start at richPos - 4 (the entry immediately before Rich) so we don't
        ' accidentally skip the first candidate when it abuts the Rich marker.
        Dim dansPos As Integer = -1
        For i As Integer = richPos - 4 To 0 Step -4
            If i + 4 <= data.Length Then
                Dim d = BitConverter.ToUInt32(data, i) Xor xorKey
                If d = &H536E6144UI Then ' "DanS"
                    dansPos = i
                    Exit For
                End If
            End If
        Next

        If dansPos < 0 Then
            Return header
        End If

        header.DanSOffset = dansPos

        Dim p As Integer = dansPos + 16
        While p + 8 <= richPos
            Dim compIdEnc = BitConverter.ToUInt32(data, p)
            Dim countEnc = BitConverter.ToUInt32(data, p + 4)

            Dim compId = compIdEnc Xor xorKey
            Dim count = countEnc Xor xorKey

            If compId = 0UI AndAlso count = 0UI Then Exit While

            Dim buildNumber As UShort = CUShort(compId And &HFFFFUI)
            Dim productId As UShort = CUShort((compId >> 16) And &HFFFFUI)

            header.Entries.Add(New RichEntry With {
            .ProductId = productId,
            .BuildNumber = buildNumber,
            .Count = count
        })

            p += 8
        End While

        Return header
    End Function

    Public Function AnalyzeBinaryEntropy(filePath As String,
                                     Optional blockSize As Integer = 4096) As BinaryEntropyResult
        Dim result As New BinaryEntropyResult() With {
            .FilePath = filePath,
            .BlockSize = blockSize
        }

        Try
            If String.IsNullOrWhiteSpace(filePath) Then
                result.ErrorMessage = "File path is empty."
                Return result
            End If

            If Not file.Exists(filePath) Then
                result.ErrorMessage = "File does not exist."
                Return result
            End If

            If blockSize <= 0 Then
                result.ErrorMessage = "Block size must be greater than zero."
                Return result
            End If

            Dim data As Byte() = file.ReadAllBytes(filePath)
            Return AnalyzeBinaryEntropy(data, filePath, blockSize)

        Catch ex As Exception
            result.ErrorMessage = ex.Message
            Return result
        End Try
    End Function

    Public Function AnalyzeBinaryEntropy(data As Byte(),
                                         Optional filePath As String = "",
                                         Optional blockSize As Integer = 4096) As BinaryEntropyResult
        Dim result As New BinaryEntropyResult() With {
            .FilePath = filePath,
            .BlockSize = blockSize
        }

        Try
            If data Is Nothing Then
                result.ErrorMessage = "Input data is Nothing."
                Return result
            End If

            result.FileSize = data.LongLength

            If data.Length = 0 Then
                result.OverallEntropy = 0.0
                Return result
            End If

            If blockSize <= 0 Then
                result.ErrorMessage = "Block size must be greater than zero."
                Return result
            End If

            ' Overall file entropy
            result.OverallEntropy = ShannonEntropy(data)

            ' Per-block entropy points for charting
            Dim blockIndex As Integer = 0
            Dim offset As Integer = 0

            While offset < data.Length
                Dim chunkSize As Integer = Math.Min(blockSize, data.Length - offset)
                Dim chunk(chunkSize - 1) As Byte

                Buffer.BlockCopy(data, offset, chunk, 0, chunkSize)

                result.Points.Add(New EntropyPoint With {
                    .BlockIndex = blockIndex,
                    .Offset = CLng(offset),
                    .Size = chunkSize,
                    .Entropy = ShannonEntropy(chunk)
                })

                blockIndex += 1
                offset += chunkSize
            End While

            Return result

        Catch ex As Exception
            result.ErrorMessage = ex.Message
            Return result
        End Try
    End Function

    Public Function AnalyzePeEntropy(pe As PeFileInfo,
                                 Optional blockSize As Integer = 4096) As BinaryEntropyResult
        If pe Is Nothing Then
            Return New BinaryEntropyResult With {
                .ErrorMessage = "PE object is Nothing."
            }
        End If

        If pe.FileBytes Is Nothing OrElse pe.FileBytes.Length = 0 Then
            Return New BinaryEntropyResult With {
                .FilePath = pe.FilePath,
                .ErrorMessage = "PE file bytes are not loaded."
            }
        End If

        Return AnalyzeBinaryEntropy(pe.FileBytes, pe.FilePath, blockSize)
    End Function

    ' Returns the number of files successfully written to outputDir.
    ' Any per-file errors are skipped and reported via debugAction if supplied.
    Public Function ExtractResourcesAdvanced(pe As PeFileInfo,
                                             outputDir As String,
                                             Optional debugAction As Action(Of String) = Nothing) As Integer

        If pe Is Nothing OrElse Not pe.IsValidPe Then Return 0
        If pe.Resources Is Nothing OrElse pe.Resources.Count = 0 Then Return 0

        Try
            If Not Directory.Exists(outputDir) Then
                Directory.CreateDirectory(outputDir)
            End If
        Catch ex As Exception
            AppUtils.DebugLog("Resources", $"could not create output directory: {ex.Message}", debugAction)
            Return 0
        End Try

        ' Build RT_ICON / RT_CURSOR maps first so GROUP entries can reconstruct
        ' composite .ico / .cur files that reference individual image slots.
        Dim iconMap As Dictionary(Of UInteger, Byte()) = BuildIconImageMap(pe)
        Dim cursorMap As Dictionary(Of UInteger, Byte()) = BuildCursorMap(pe)

        Dim fileCount As Integer = 0

        For Each top In pe.Resources
            Dim topTypeId As UInteger = top.Id

            Select Case topTypeId
                Case RT_GROUP_ICON
                    fileCount += ExtractGroupIcons(pe, top, outputDir, iconMap, debugAction)

                Case RT_STRING
                    fileCount += ExtractStringTables(pe, top, outputDir, debugAction)

                Case RT_VERSION
                    fileCount += ExtractVersionResources(pe, top, outputDir, debugAction)

                Case RT_GROUP_CURSOR
                    fileCount += ExtractGroupCursors(pe, top, outputDir, cursorMap, debugAction)

                Case RT_MENU
                    fileCount += ExtractMenuResources(pe, top, outputDir, debugAction)

                Case RT_DIALOG
                    fileCount += ExtractDialogResources(pe, top, outputDir, debugAction)

                Case RT_ACCELERATOR
                    fileCount += ExtractAcceleratorResources(pe, top, outputDir, debugAction)

                Case RT_MESSAGETABLE
                    fileCount += ExtractMessageTableResources(pe, top, outputDir, debugAction)

                Case RT_FONT, RT_FONTDIR
                    ' Raw fallback — font blobs are not a standard standalone format outside the PE
                    fileCount += ExtractRawResourceTree(pe, top, outputDir, topTypeId, debugAction)

                Case Else
                    ' Raw fallback for all other resource types
                    fileCount += ExtractRawResourceTree(pe, top, outputDir, topTypeId, debugAction)
            End Select
        Next

        Return fileCount
    End Function

    Private Function AddBmpHeaderIfMissing(data() As Byte) As Byte()

        ' Already has BMP file header?
        If data IsNot Nothing AndAlso data.Length >= 2 AndAlso data(0) = &H42 AndAlso data(1) = &H4D Then
            Return data
        End If

        If data Is Nothing OrElse data.Length < 40 Then
            Return data
        End If

        ' First DWORD of DIB = header size (usually 40 for BITMAPINFOHEADER)
        Dim dibHeaderSize As Integer = BitConverter.ToInt32(data, 0)
        If dibHeaderSize < 40 OrElse dibHeaderSize > data.Length Then
            Return data
        End If

        Dim bitCount As Integer = BitConverter.ToInt16(data, 14)

        ' Determine palette size
        Dim colorsUsed As Integer = BitConverter.ToInt32(data, 32)
        Dim paletteEntries As Integer = 0

        If bitCount <= 8 Then
            If colorsUsed > 0 Then
                paletteEntries = colorsUsed
            Else
                paletteEntries = 1 << bitCount
            End If
        End If

        Dim paletteSize As Integer = paletteEntries * 4
        Dim pixelOffset As Integer = 14 + dibHeaderSize + paletteSize
        Dim fileSize As Integer = 14 + data.Length

        Dim fileHeader(13) As Byte

        ' BITMAPFILEHEADER
        fileHeader(0) = &H42 ' B
        fileHeader(1) = &H4D ' M
        BitConverter.GetBytes(fileSize).CopyTo(fileHeader, 2)
        BitConverter.GetBytes(CUShort(0)).CopyTo(fileHeader, 6)
        BitConverter.GetBytes(CUShort(0)).CopyTo(fileHeader, 8)
        BitConverter.GetBytes(pixelOffset).CopyTo(fileHeader, 10)

        Dim result(fileSize - 1) As Byte
        Buffer.BlockCopy(fileHeader, 0, result, 0, 14)
        Buffer.BlockCopy(data, 0, result, 14, data.Length)

        Return result
    End Function

    Private Function ExtractGroupCursors(pe As PeFileInfo,
                                          top As ResourceEntry,
                                          outputDir As String,
                                          cursorMap As Dictionary(Of UInteger, Byte()),
                                          debugAction As Action(Of String)) As Integer

        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim groupData = GetResourceBytes(pe, item.leaf)
            If groupData.Length < 6 Then Continue For

            Dim curBytes = BuildCurFromGroupCursor(groupData, cursorMap)
            If curBytes.Length = 0 Then Continue For

            Dim fileName = $"CURSOR_id{item.resId}_lang{item.langId}.cur"
            Dim apath = Path.Combine(outputDir, fileName)
            Try
                file.WriteAllBytes(apath, curBytes)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractGroupCursors:failed to write '{fileName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    ' Rebuilds a .cur file from a GROUP_CURSOR resource + the RT_CURSOR image
    ' slots referenced by it.
    '
    ' The tricky bit is that the in-resource layout does NOT match the on-disk
    ' .cur layout:
    '
    '   GROUP_CURSOR (NEWHEADER + CURSORRESDIR[]) — per-entry fields are:
    '     WORD wWidth    (0..1)   pixel width
    '     WORD wHeight   (2..3)   pixel height *2 (XOR + AND mask rows, same
    '                             convention the embedded DIB's biHeight uses)
    '     WORD wPlanes   (4..5)   ← NOT hotspot
    '     WORD wBitCount (6..7)   ← NOT hotspot
    '     DWORD lBytesInRes
    '     WORD wResourceId        matches the RT_CURSOR's numeric Id
    '
    '   RT_CURSOR blob = { WORD hotspotX; WORD hotspotY; <DIB bytes...> }
    '
    ' The real hotspot lives in the RT_CURSOR blob's first 4 bytes, and the
    ' image payload for the .cur is the DIB *after* those 4 bytes.  Previously
    ' this code (a) read wPlanes/wBitCount as hotspot, and (b) wrote the raw
    ' RT_CURSOR bytes — hotspot prefix and all — as the image payload, which
    ' shifted every DIB header by 4 bytes and produced unreadable .cur files.
    Private Function BuildCurFromGroupCursor(groupData As Byte(),
                                         cursorMap As Dictionary(Of UInteger, Byte())) As Byte()

        Try
            If groupData.Length < 6 Then Return Array.Empty(Of Byte)()

            Dim reserved As UShort = BitConverter.ToUInt16(groupData, 0)
            Dim resType As UShort = BitConverter.ToUInt16(groupData, 2)
            Dim count As UShort = BitConverter.ToUInt16(groupData, 4)

            ' resType == 2 means "cursor group"; guard against a GROUP_ICON blob
            ' being routed here by accident.
            If reserved <> 0US OrElse resType <> 2US OrElse count = 0US Then
                Return Array.Empty(Of Byte)()
            End If

            Const entrySize As Integer = 14 ' CURSORRESDIR

            Dim validEntries As New List(Of (bWidth As Byte, bHeight As Byte,
                                             hotspotX As UShort, hotspotY As UShort,
                                             dibBytes As Byte()))()

            For i As Integer = 0 To count - 1
                Dim pos = 6 + i * entrySize
                If pos + entrySize > groupData.Length Then Continue For

                Dim wWidth As UShort = BitConverter.ToUInt16(groupData, pos)
                Dim wHeight As UShort = BitConverter.ToUInt16(groupData, pos + 2)
                Dim id As UShort = BitConverter.ToUInt16(groupData, pos + 12)

                Dim raw As Byte() = Nothing
                cursorMap.TryGetValue(id, raw)
                ' Need at least the hotspot header + one DIB byte to be useful.
                If raw Is Nothing OrElse raw.Length <= 4 Then Continue For

                Dim hotspotX As UShort = BitConverter.ToUInt16(raw, 0)
                Dim hotspotY As UShort = BitConverter.ToUInt16(raw, 2)
                Dim dib(raw.Length - 4 - 1) As Byte
                Buffer.BlockCopy(raw, 4, dib, 0, raw.Length - 4)

                ' .cur ICONDIRENTRY.bWidth / bHeight are BYTEs; 0 encodes 256.
                ' Truncating the low byte of wWidth / wHeight matches how the
                ' RC compiler and Windows itself emit these fields.
                validEntries.Add((
                    CByte(wWidth And &HFFUS),
                    CByte(wHeight And &HFFUS),
                    hotspotX,
                    hotspotY,
                    dib))
            Next

            If validEntries.Count = 0 Then Return Array.Empty(Of Byte)()

            Dim validCount As UShort = CUShort(validEntries.Count)
            Dim dirSize As Integer = 6 + (validCount * 16)
            Dim imageOffset As Integer = dirSize

            Using ms As New MemoryStream()
                Using bw As New BinaryWriter(ms)

                    ' CUR file header — same shape as ICO with type=2.
                    bw.Write(CUShort(0))
                    bw.Write(CUShort(2))
                    bw.Write(validCount)

                    ' ICONDIRENTRY[] — for .cur, the wPlanes / wBitCount slots
                    ' (bytes 4..7) are reused as wHotspotX / wHotspotY.
                    For Each entry In validEntries
                        bw.Write(entry.bWidth)
                        bw.Write(entry.bHeight)
                        bw.Write(CByte(0))                  ' bColorCount
                        bw.Write(CByte(0))                  ' bReserved
                        bw.Write(entry.hotspotX)            ' wHotspotX
                        bw.Write(entry.hotspotY)            ' wHotspotY
                        bw.Write(CUInt(entry.dibBytes.Length))
                        bw.Write(CUInt(imageOffset))
                        imageOffset += entry.dibBytes.Length
                    Next

                    ' Pure DIB payloads — hotspot prefix already stripped above.
                    For Each entry In validEntries
                        bw.Write(entry.dibBytes)
                    Next
                End Using

                Return ms.ToArray()
            End Using

        Catch ex As Exception
            Return Array.Empty(Of Byte)()
        End Try
    End Function

    Private Function BuildCursorMap(pe As PeFileInfo) As Dictionary(Of UInteger, Byte())
        Dim map As New Dictionary(Of UInteger, Byte())()

        Dim top = pe.Resources.FirstOrDefault(Function(r) r.Id = RT_CURSOR)
        If top Is Nothing Then Return map

        For Each item In EnumerateLeafResources(top)
            If Not map.ContainsKey(item.resId) Then
                map(item.resId) = GetResourceBytes(pe, item.leaf)
            End If
        Next

        Return map
    End Function

    Private Function GetResourceBytes(pe As PeFileInfo, leaf As ResourceEntry) As Byte()
        If pe Is Nothing OrElse leaf Is Nothing Then Return Array.Empty(Of Byte)()
        If leaf.DataRva = 0UI OrElse leaf.DataSize = 0UI Then Return Array.Empty(Of Byte)()
        If leaf.DataSize > Integer.MaxValue Then Return Array.Empty(Of Byte)()

        Dim offset As Integer = pe.RvaToOffset(leaf.DataRva)
        If offset < 0 Then Return Array.Empty(Of Byte)()

        Dim size As Integer = CInt(leaf.DataSize)
        If offset + size > pe.FileBytes.Length Then Return Array.Empty(Of Byte)()

        Dim data(size - 1) As Byte
        Buffer.BlockCopy(pe.FileBytes, offset, data, 0, size)
        Return data
    End Function

    Private Iterator Function EnumerateLeafResources(node As ResourceEntry) _
    As IEnumerable(Of (resId As UInteger, langId As UInteger, leaf As ResourceEntry))

        If node Is Nothing Then Return

        ' Standard resource tree: top-level type -> id -> lang -> leaf
        For Each resNode In node.Children
            Dim resId As UInteger = resNode.Id

            If resNode.Children Is Nothing OrElse resNode.Children.Count = 0 Then
                Yield (resId, 0UI, resNode)
            Else
                For Each langNode In resNode.Children
                    Yield (resId, langNode.Id, langNode)
                Next
            End If
        Next
    End Function

    Private Function BuildIconImageMap(pe As PeFileInfo) As Dictionary(Of UInteger, Byte())
        Dim map As New Dictionary(Of UInteger, Byte())()

        Dim iconTop = pe.Resources.FirstOrDefault(Function(r) r.Id = RT_ICON)
        If iconTop Is Nothing Then Return map

        For Each item In EnumerateLeafResources(iconTop)
            If Not map.ContainsKey(item.resId) Then
                map(item.resId) = GetResourceBytes(pe, item.leaf)
            End If
        Next

        Return map
    End Function

    Private Function ExtractGroupIcons(pe As PeFileInfo,
                                        top As ResourceEntry,
                                        outputDir As String,
                                        iconMap As Dictionary(Of UInteger, Byte()),
                                        debugAction As Action(Of String)) As Integer

        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim groupData = GetResourceBytes(pe, item.leaf)
            If groupData.Length < 6 Then Continue For

            Dim icoBytes = BuildIcoFromGroupIcon(groupData, iconMap)
            If icoBytes.Length = 0 Then Continue For

            Dim fileName = $"GROUP_ICON_id{item.resId}_lang{item.langId}.ico"
            Dim apath = Path.Combine(outputDir, fileName)
            Try
                file.WriteAllBytes(apath, icoBytes)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractGroupIcons:failed to write '{fileName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    Private Function BuildIcoFromGroupIcon(groupData As Byte(),
                                       iconMap As Dictionary(Of UInteger, Byte())) As Byte()

        Try
            If groupData.Length < 6 Then Return Array.Empty(Of Byte)()

            Dim reserved As UShort = BitConverter.ToUInt16(groupData, 0)
            Dim iconType As UShort = BitConverter.ToUInt16(groupData, 2)
            Dim count As UShort = BitConverter.ToUInt16(groupData, 4)

            If reserved <> 0US OrElse iconType <> 1US OrElse count = 0US Then
                Return Array.Empty(Of Byte)()
            End If

            Dim entrySize As Integer = 14 ' GRPICONDIRENTRY

            ' Collect only the entries that have image data available
            Dim validEntries As New List(Of (bWidth As Byte, bHeight As Byte, bColorCount As Byte,
                                             bReserved As Byte, wPlanes As UShort, wBitCount As UShort,
                                             img As Byte()))()

            For i As Integer = 0 To count - 1
                Dim pos As Integer = 6 + i * entrySize
                If pos + entrySize > groupData.Length Then Continue For

                Dim nID As UShort = BitConverter.ToUInt16(groupData, pos + 12)
                Dim img As Byte() = Nothing
                iconMap.TryGetValue(nID, img)
                If img Is Nothing OrElse img.Length = 0 Then Continue For ' skip missing images

                validEntries.Add((
                    groupData(pos),                              ' bWidth
                    groupData(pos + 1),                          ' bHeight
                    groupData(pos + 2),                          ' bColorCount
                    groupData(pos + 3),                          ' bReserved
                    BitConverter.ToUInt16(groupData, pos + 4),   ' wPlanes
                    BitConverter.ToUInt16(groupData, pos + 6),   ' wBitCount
                    img))
            Next

            If validEntries.Count = 0 Then Return Array.Empty(Of Byte)()

            Dim validCount As UShort = CUShort(validEntries.Count)
            Dim dirSize As Integer = 6 + (validCount * 16) ' ICONDIR + ICONDIRENTRY[]
            Dim imageOffset As Integer = dirSize

            Using ms As New MemoryStream()
                Using bw As New BinaryWriter(ms)
                    ' ICONDIR
                    bw.Write(CUShort(0))
                    bw.Write(CUShort(1))
                    bw.Write(validCount)

                    ' Write directory entries
                    For Each entry In validEntries
                        bw.Write(entry.bWidth)
                        bw.Write(entry.bHeight)
                        bw.Write(entry.bColorCount)
                        bw.Write(entry.bReserved)
                        bw.Write(entry.wPlanes)
                        bw.Write(entry.wBitCount)
                        bw.Write(CUInt(entry.img.Length))
                        bw.Write(CUInt(imageOffset))
                        imageOffset += entry.img.Length
                    Next

                    ' Write image payloads
                    For Each entry In validEntries
                        bw.Write(entry.img)
                    Next
                End Using

                Return ms.ToArray()
            End Using
        Catch ex As Exception
            Return Array.Empty(Of Byte)()
        End Try
    End Function

    Private Function ExtractStringTables(pe As PeFileInfo,
                                          top As ResourceEntry,
                                          outputDir As String,
                                          debugAction As Action(Of String)) As Integer

        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim raw = GetResourceBytes(pe, item.leaf)
            If raw.Length = 0 Then Continue For

            Dim decoded = DecodeStringTableBlock(raw, item.resId)
            If decoded.Count = 0 Then Continue For

            Dim fileName = $"STRING_block{item.resId}_lang{item.langId}.txt"
            Dim apath = Path.Combine(outputDir, fileName)
            Try
                file.WriteAllLines(apath, decoded, Encoding.UTF8)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractStringTables:failed to write '{fileName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    Private Function DecodeStringTableBlock(data As Byte(), blockId As UInteger) As List(Of String)
        Dim lines As New List(Of String)()

        Try
            Dim pos As Integer = 0

            For i As Integer = 0 To 15
                If pos + 2 > data.Length Then Exit For

                Dim charCount As UShort = BitConverter.ToUInt16(data, pos)
                pos += 2

                Dim value As String = ""
                If charCount > 0 Then
                    Dim byteLen As Integer = CInt(charCount) * 2
                    If pos + byteLen > data.Length Then Exit For
                    value = Encoding.Unicode.GetString(data, pos, byteLen)
                    pos += byteLen
                End If

                Dim stringId As UInteger = ((blockId - 1UI) * 16UI) + CUInt(i) + 1UI
                lines.Add($"{stringId}: {value}")
            Next
        Catch ex As Exception
        End Try

        Return lines
    End Function

    Private Function ExtractVersionResources(pe As PeFileInfo,
                                              top As ResourceEntry,
                                              outputDir As String,
                                              debugAction As Action(Of String)) As Integer

        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim raw = GetResourceBytes(pe, item.leaf)
            If raw.Length = 0 Then Continue For

            ' Save raw version blob
            Dim rawName = $"VERSION_id{item.resId}_lang{item.langId}.bin"
            Try
                file.WriteAllBytes(Path.Combine(outputDir, rawName), raw)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractVersionResources:failed to write '{rawName}': {ex.Message}", debugAction)
                Continue For
            End Try

            ' Save parsed text alongside
            Dim txtName = $"VERSION_id{item.resId}_lang{item.langId}.txt"
            Dim txtPath = Path.Combine(outputDir, txtName)
            Dim sb As New StringBuilder()
            ParseVersionResource(raw, sb)
            Try
                file.WriteAllText(txtPath, sb.ToString(), Encoding.UTF8)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractVersionResources:failed to write '{txtName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    Private Sub ParseVersionResource(data As Byte(), sb As StringBuilder)
        Try
            ParseVersionNode(data, 0, 0, sb)
        Catch ex As Exception
            sb.AppendLine("Failed to parse version resource.")
            sb.AppendLine(ex.Message)
        End Try
    End Sub

    Private Sub ParseVersionNode(data As Byte(),
                             startOffset As Integer,
                             indent As Integer,
                             sb As StringBuilder)

        If startOffset + 6 > data.Length Then Exit Sub

        Dim wLength As UShort = BitConverter.ToUInt16(data, startOffset)
        Dim wValueLength As UShort = BitConverter.ToUInt16(data, startOffset + 2)
        Dim wType As UShort = BitConverter.ToUInt16(data, startOffset + 4)

        If wLength = 0 OrElse startOffset + wLength > data.Length Then Exit Sub

        Dim pos As Integer = startOffset + 6

        ' Read UTF-16 key string
        Dim key As String = ReadUnicodeZ(data, pos)
        sb.AppendLine(New String(" "c, indent * 2) & $"[{key}]")

        pos += (key.Length + 1) * 2
        pos = Align4(pos)

        ' Read value
        If wValueLength > 0 Then
            If key = "VS_VERSION_INFO" AndAlso pos + 52 <= data.Length Then
                ' VS_FIXEDFILEINFO is 52 bytes
                Dim sig As UInteger = BitConverter.ToUInt32(data, pos)
                If sig = &HFEEF04BDUI Then
                    Dim fileVerMS As UInteger = BitConverter.ToUInt32(data, pos + 8)
                    Dim fileVerLS As UInteger = BitConverter.ToUInt32(data, pos + 12)
                    Dim prodVerMS As UInteger = BitConverter.ToUInt32(data, pos + 16)
                    Dim prodVerLS As UInteger = BitConverter.ToUInt32(data, pos + 20)

                    sb.AppendLine(New String(" "c, (indent + 1) * 2) &
                              $"FileVersion = {HiWord(fileVerMS)}.{LoWord(fileVerMS)}.{HiWord(fileVerLS)}.{LoWord(fileVerLS)}")

                    sb.AppendLine(New String(" "c, (indent + 1) * 2) &
                              $"ProductVersion = {HiWord(prodVerMS)}.{LoWord(prodVerMS)}.{HiWord(prodVerLS)}.{LoWord(prodVerLS)}")
                End If
            ElseIf wType = 1US Then
                ' Unicode text value
                Dim textByteLen As Integer = CInt(wValueLength) * 2
                If pos + textByteLen <= data.Length Then
                    Dim value = Encoding.Unicode.GetString(data, pos, textByteLen).TrimEnd(ChrW(0))
                    If value.Length > 0 Then
                        sb.AppendLine(New String(" "c, (indent + 1) * 2) & value)
                    End If
                End If
            End If
        End If

        ' Children
        Dim childPos As Integer
        If key = "VS_VERSION_INFO" AndAlso wValueLength > 0US Then
            ' VS_FIXEDFILEINFO is 52 bytes; advance past it.
            childPos = Align4(pos + 52)
        ElseIf wType = 1US Then
            childPos = Align4(pos + (CInt(wValueLength) * 2))
        Else
            childPos = Align4(pos + CInt(wValueLength))
        End If

        Dim endPos As Integer = startOffset + wLength
        While childPos + 6 <= endPos AndAlso childPos < data.Length
            Dim childLen As UShort = BitConverter.ToUInt16(data, childPos)
            If childLen = 0 Then Exit While
            ParseVersionNode(data, childPos, indent + 1, sb)
            childPos += childLen
            childPos = Align4(childPos)
        End While
    End Sub

    Private Function ReadUnicodeZ(data As Byte(), offset As Integer) As String
        If offset < 0 OrElse offset >= data.Length Then Return ""

        Dim sb As New StringBuilder()
        Dim pos As Integer = offset

        While pos + 1 < data.Length
            Dim ch As UShort = BitConverter.ToUInt16(data, pos)
            If ch = 0US Then Exit While
            sb.Append(ChrW(ch))
            pos += 2
        End While

        Return sb.ToString()
    End Function

    Private Function Align4(value As Integer) As Integer
        Return (value + 3) And Not 3
    End Function

    Private Function HiWord(value As UInteger) As UShort
        Return CUShort((value >> 16) And &HFFFFUI)
    End Function

    Private Function LoWord(value As UInteger) As UShort
        Return CUShort(value And &HFFFFUI)
    End Function

    ' ── RT_MENU ─────────────────────────────────────────────────────────────────
    ' Saves raw menu resource bytes as .menu.bin (binary template; not a standard
    ' parseable format outside of RC compiler tooling).
    Private Function ExtractMenuResources(pe As PeFileInfo,
                                          top As ResourceEntry,
                                          outputDir As String,
                                          debugAction As Action(Of String)) As Integer
        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim raw = GetResourceBytes(pe, item.leaf)
            If raw.Length = 0 Then Continue For

            Dim fileName = $"MENU_id{item.resId}_lang{item.langId}.menu.bin"
            Dim apath = Path.Combine(outputDir, fileName)
            Try
                file.WriteAllBytes(apath, raw)
                count += 1
                AppUtils.DebugLog("Resources", $"ExtractMenuResources:wrote '{fileName}' ({raw.Length} bytes)", debugAction)
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractMenuResources:failed to write '{fileName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    ' ── RT_DIALOG ────────────────────────────────────────────────────────────────
    ' Saves raw dialog template bytes as .dlg.bin.
    Private Function ExtractDialogResources(pe As PeFileInfo,
                                             top As ResourceEntry,
                                             outputDir As String,
                                             debugAction As Action(Of String)) As Integer
        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim raw = GetResourceBytes(pe, item.leaf)
            If raw.Length = 0 Then Continue For

            Dim fileName = $"DIALOG_id{item.resId}_lang{item.langId}.dlg.bin"
            Dim apath = Path.Combine(outputDir, fileName)
            Try
                file.WriteAllBytes(apath, raw)
                count += 1
                AppUtils.DebugLog("Resources", $"ExtractDialogResources:wrote '{fileName}' ({raw.Length} bytes)", debugAction)
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractDialogResources:failed to write '{fileName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    ' ── RT_ACCELERATOR ───────────────────────────────────────────────────────────
    ' Each ACCEL entry is 8 bytes: fVirt(1), pad(1), key(2), cmd(2), pad(2).
    ' Saves both the raw .accel.bin and a decoded human-readable .accel.txt.
    Private Function ExtractAcceleratorResources(pe As PeFileInfo,
                                                  top As ResourceEntry,
                                                  outputDir As String,
                                                  debugAction As Action(Of String)) As Integer
        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim raw = GetResourceBytes(pe, item.leaf)
            If raw.Length = 0 Then Continue For

            ' Save raw bytes
            Dim binName = $"ACCELERATOR_id{item.resId}_lang{item.langId}.accel.bin"
            Dim binPath = Path.Combine(outputDir, binName)
            Try
                file.WriteAllBytes(binPath, raw)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractAcceleratorResources:failed to write '{binName}': {ex.Message}", debugAction)
                Continue For
            End Try

            ' Decode to text
            Dim txtName = $"ACCELERATOR_id{item.resId}_lang{item.langId}.accel.txt"
            Dim txtPath = Path.Combine(outputDir, txtName)
            Dim sb As New StringBuilder()
            sb.AppendLine($"Accelerator table ID={item.resId} LangID={item.langId}")
            sb.AppendLine("fVirt  Key   CmdID")

            Dim pos As Integer = 0
            While pos + 8 <= raw.Length
                Dim fVirt As Byte = raw(pos)
                Dim key As UShort = BitConverter.ToUInt16(raw, pos + 2)
                Dim cmd As UShort = BitConverter.ToUInt16(raw, pos + 4)
                sb.AppendLine($"0x{fVirt:X2}   0x{key:X4}  {cmd}")
                pos += 8
                ' Last entry has FVIRTKEY|0x80 (0x81) set in high bit of fVirt
                If (fVirt And &H80) <> 0 Then Exit While
            End While

            Try
                file.WriteAllText(txtPath, sb.ToString(), Encoding.UTF8)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractAcceleratorResources:failed to write '{txtName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    ' ── RT_MESSAGETABLE ──────────────────────────────────────────────────────────
    ' Saves raw .msg.bin and a decoded .msg.txt with MessageId -> text mappings.
    Private Function ExtractMessageTableResources(pe As PeFileInfo,
                                                   top As ResourceEntry,
                                                   outputDir As String,
                                                   debugAction As Action(Of String)) As Integer
        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)
            Dim raw = GetResourceBytes(pe, item.leaf)
            If raw.Length = 0 Then Continue For

            ' Save raw bytes
            Dim binName = $"MESSAGETABLE_id{item.resId}_lang{item.langId}.msg.bin"
            Try
                file.WriteAllBytes(Path.Combine(outputDir, binName), raw)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractMessageTableResources:failed to write '{binName}': {ex.Message}", debugAction)
                Continue For
            End Try

            ' Decode to text
            Dim txtName = $"MESSAGETABLE_id{item.resId}_lang{item.langId}.msg.txt"
            Dim sb As New StringBuilder()
            sb.AppendLine($"MessageTable ID={item.resId} LangID={item.langId}")

            Try
                ' MESSAGE_RESOURCE_DATA: NumberOfBlocks(4) + BLOCK[](8 each)
                If raw.Length >= 4 Then
                    Dim numBlocks As UInteger = BitConverter.ToUInt32(raw, 0)

                    For b As Integer = 0 To CInt(numBlocks) - 1
                        Dim blockOff As Integer = 4 + b * 12
                        If blockOff + 12 > raw.Length Then Exit For

                        Dim lowId As UInteger = BitConverter.ToUInt32(raw, blockOff)
                        Dim highId As UInteger = BitConverter.ToUInt32(raw, blockOff + 4)
                        Dim entryOffset As UInteger = BitConverter.ToUInt32(raw, blockOff + 8)

                        Dim id As UInteger = lowId
                        Dim pos As Integer = CInt(entryOffset)

                        While id <= highId AndAlso pos + 4 <= raw.Length
                            Dim entryLen As UShort = BitConverter.ToUInt16(raw, pos)
                            Dim flags As UShort = BitConverter.ToUInt16(raw, pos + 2)

                            If entryLen < 4 OrElse pos + entryLen > raw.Length Then Exit While

                            Dim msgBytes As Integer = entryLen - 4
                            Dim msgText As String

                            If flags = 0US Then
                                ' ANSI
                                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance)
                                Dim ansi = Encoding.GetEncoding(1252)
                                msgText = ansi.GetString(raw, pos + 4, msgBytes).TrimEnd(ChrW(0), ChrW(13), ChrW(10))
                            Else
                                ' Unicode
                                msgText = Encoding.Unicode.GetString(raw, pos + 4, msgBytes).TrimEnd(ChrW(0))
                            End If

                            sb.AppendLine($"0x{id:X8}: {msgText}")
                            pos += entryLen
                            id += 1UI
                        End While
                    Next
                End If
            Catch ex As Exception
                sb.AppendLine($"(decode error: {ex.Message})")
            End Try

            Try
                file.WriteAllText(Path.Combine(outputDir, txtName), sb.ToString(), Encoding.UTF8)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractMessageTableResources:failed to write '{txtName}': {ex.Message}", debugAction)
            End Try
        Next

        Return count
    End Function

    Private Function ExtractRawResourceTree(pe As PeFileInfo,
                                             top As ResourceEntry,
                                             outputDir As String,
                                             topTypeId As UInteger,
                                             debugAction As Action(Of String)) As Integer

        Dim count As Integer = 0

        For Each item In EnumerateLeafResources(top)

            Dim raw = GetResourceBytes(pe, item.leaf)
            If raw Is Nothing OrElse raw.Length = 0 Then Continue For

            Dim ext As String

            ' ===== Special handling by resource type =====
            If topTypeId = RT_CURSOR Then
                ext = ".cur.bin"

            ElseIf topTypeId = RT_BITMAP Then
                raw = AddBmpHeaderIfMissing(raw)
                ext = ".bmp"

            ElseIf topTypeId = RT_MANIFEST Then
                ext = ".manifest.xml"

            ElseIf topTypeId = RT_HTML Then
                ext = ".html"

            ElseIf topTypeId = RT_ANICURSOR OrElse topTypeId = RT_ANIICON Then
                ext = ".ani"

            Else
                ext = DetectResourceExtension(raw)
            End If

            ' Resolve resource type name
            Dim typeName As String = GetResourceTypeName(topTypeId)
            If String.IsNullOrWhiteSpace(typeName) Then
                typeName = $"TYPE{topTypeId}"
            End If

            Dim fileName As String

            If topTypeId = RT_RCDATA Then
                fileName = $"{typeName}_id{item.resId}_lang{item.langId}_embedded{ext}"

            ElseIf ext = ".bin" Then
                fileName = $"{typeName}_id{item.resId}_lang{item.langId}_raw.bin"

            Else
                fileName = $"{typeName}_id{item.resId}_lang{item.langId}{ext}"
            End If

            Dim apath = Path.Combine(outputDir, fileName)
            Try
                file.WriteAllBytes(apath, raw)
                count += 1
            Catch ex As Exception
                AppUtils.DebugLog("Resources", $"ExtractRawResourceTree:failed to write '{fileName}': {ex.Message}", debugAction)
            End Try

        Next

        Return count
    End Function

    Private Function DetectResourceExtension(data() As Byte) As String
        If data Is Nothing OrElse data.Length < 4 Then
            Return ".bin"
        End If

        ' PNG
        If data(0) = &H89 AndAlso data(1) = &H50 AndAlso data(2) = &H4E AndAlso data(3) = &H47 Then
            Return ".png"
        End If

        ' ICO
        If data.Length >= 4 AndAlso data(0) = 0 AndAlso data(1) = 0 AndAlso data(2) = 1 AndAlso data(3) = 0 Then
            Return ".ico"
        End If

        ' BMP
        If data(0) = &H42 AndAlso data(1) = &H4D Then
            Return ".bmp"
        End If

        ' JPEG
        If data(0) = &HFF AndAlso data(1) = &HD8 Then
            Return ".jpg"
        End If

        ' GIF
        If data(0) = &H47 AndAlso data(1) = &H49 AndAlso data(2) = &H46 Then
            Return ".gif"
        End If

        ' WEBP  (RIFF....WEBP)
        If data.Length >= 12 AndAlso
           data(0) = &H52 AndAlso data(1) = &H49 AndAlso data(2) = &H46 AndAlso data(3) = &H46 AndAlso
           data(8) = &H57 AndAlso data(9) = &H45 AndAlso data(10) = &H42 AndAlso data(11) = &H50 Then
            Return ".webp"
        End If

        ' TIFF (little-endian II or big-endian MM)
        If data.Length >= 4 Then
            If (data(0) = &H49 AndAlso data(1) = &H49 AndAlso data(2) = &H2A AndAlso data(3) = 0) OrElse
               (data(0) = &H4D AndAlso data(1) = &H4D AndAlso data(2) = 0 AndAlso data(3) = &H2A) Then
                Return ".tif"
            End If
        End If

        ' MZ family — walk into the PE headers to determine the real file type
        If data(0) = &H4D AndAlso data(1) = &H5A Then
            Return DetectMzExtension(data)
        End If

        ' PDF
        If data.Length >= 4 AndAlso data(0) = &H25 AndAlso data(1) = &H50 AndAlso data(2) = &H44 AndAlso data(3) = &H46 Then
            Return ".pdf"
        End If

        ' ZIP / JAR / DOCX etc.
        If data(0) = &H50 AndAlso data(1) = &H4B AndAlso data(2) = &H3 AndAlso data(3) = &H4 Then
            Return ".zip"
        End If

        ' 7-Zip
        If data.Length >= 6 AndAlso
           data(0) = &H37 AndAlso data(1) = &H7A AndAlso data(2) = &HBC AndAlso data(3) = &HAF AndAlso
           data(4) = &H27 AndAlso data(5) = &H1C Then
            Return ".7z"
        End If

        ' CAB
        If data(0) = &H4D AndAlso data(1) = &H53 AndAlso data(2) = &H43 AndAlso data(3) = &H46 Then
            Return ".cab"
        End If

        ' WAV  (RIFF....WAVE)
        If data.Length >= 12 AndAlso
           data(0) = &H52 AndAlso data(1) = &H49 AndAlso data(2) = &H46 AndAlso data(3) = &H46 AndAlso
           data(8) = &H57 AndAlso data(9) = &H41 AndAlso data(10) = &H56 AndAlso data(11) = &H45 Then
            Return ".wav"
        End If

        ' MP3 (ID3 tag or sync frame FF FB / FF FA / FF F3)
        If data(0) = &H49 AndAlso data(1) = &H44 AndAlso data(2) = &H33 Then Return ".mp3"
        If data(0) = &HFF AndAlso (data(1) = &HFB OrElse data(1) = &HFA OrElse data(1) = &HF3) Then Return ".mp3"

        ' OGG
        If data(0) = &H4F AndAlso data(1) = &H67 AndAlso data(2) = &H67 AndAlso data(3) = &H53 Then
            Return ".ogg"
        End If

        ' Text/structured detection on small sample
        Dim sampleLength As Integer = Math.Min(512, data.Length)
        Dim txt As String = Text.Encoding.ASCII.GetString(data, 0, sampleLength).ToLowerInvariant()

        If txt.Contains("<?xml") Then Return ".xml"
        If txt.Contains("<html") OrElse txt.Contains("<!doctype html") Then Return ".html"
        ' Tighten JSON heuristic: require printable ASCII start, { or [ opener, and a colon
        If (data(0) = &H7B OrElse data(0) = &H5B) AndAlso txt.Contains(":") AndAlso txt.Contains("""") Then Return ".json"
        If txt.Contains("vs_version_info") Then Return ".bin"
        If txt.Contains("<assembly") Then Return ".manifest.xml"

        Return ".bin"
    End Function

    ' Walks the PE headers inside an embedded MZ blob to return the most accurate
    ' file extension.  Falls back to ".exe" when the headers cannot be parsed.
    '
    ' Decision tree:
    '   1. No valid PE signature              → ".exe"   (DOS stub / ancient MZ)
    '   2. IMAGE_FILE_DLL flag set            → check Subsystem for .cpl / .scr / .ocx,
    '                                           otherwise .drv (kernel) / .sys (native)
    '                                           or plain .dll
    '   3. Subsystem = EFI*                   → .efi
    '   4. Subsystem = Native (1)             → .sys  (kernel drivers, NT executables)
    '   5. Everything else                    → .exe
    Private Function DetectMzExtension(data As Byte()) As String

        Try
            ' Need at least 64 bytes for the DOS header
            If data.Length < 64 Then Return ".exe"

            ' e_lfanew is at offset 0x3C
            Dim lfanew As Integer = BitConverter.ToInt32(data, &H3C)

            ' Sanity-check: must be within the blob and leave room for
            ' the 4-byte PE signature + 20-byte COFF header + 2-byte Magic
            If lfanew < 0 OrElse lfanew + 26 > data.Length Then Return ".exe"

            ' PE signature "PE\0\0"
            If data(lfanew) <> &H50 OrElse data(lfanew + 1) <> &H45 OrElse
               data(lfanew + 2) <> 0 OrElse data(lfanew + 3) <> 0 Then
                Return ".exe"   ' valid MZ but no PE signature → DOS/stub binary
            End If

            ' COFF header immediately follows the 4-byte signature
            Dim coffOff As Integer = lfanew + 4
            ' Characteristics is at COFF offset 18 (2 bytes)
            Dim characteristics As UShort = BitConverter.ToUInt16(data, coffOff + 18)

            Const IMAGE_FILE_DLL As UShort = &H2000US
            Const IMAGE_FILE_SYSTEM As UShort = &H1000US  ' driver/sys

            ' Optional header starts at COFF offset 20; Magic at optional offset 0
            Dim optOff As Integer = coffOff + 20
            Dim subsystem As UShort = 0US

            If optOff + 2 <= data.Length Then
                Dim magic As UShort = BitConverter.ToUInt16(data, optOff)

                ' Subsystem is at optional offset 68 (PE32) or 68 (PE32+) — same offset
                Dim subsystemOff As Integer = optOff + 68
                If subsystemOff + 2 <= data.Length Then
                    subsystem = BitConverter.ToUInt16(data, subsystemOff)
                End If
            End If

            ' ── EFI family ──────────────────────────────────────────────────────
            ' Subsystem values 10-13 are EFI application / boot service /
            ' runtime driver / ROM image
            If subsystem >= 10US AndAlso subsystem <= 13US Then
                Return ".efi"
            End If

            ' ── DLL flag set ────────────────────────────────────────────────────
            If (characteristics And IMAGE_FILE_DLL) <> 0US Then

                ' Subsystem = Native (1) → kernel-mode driver
                If subsystem = 1US Then Return ".sys"

                ' ActiveX / COM in-process server typically uses .ocx
                ' Heuristic: check the export name table for DllRegisterServer
                If ContainsAscii(data, "DllRegisterServer") Then Return ".ocx"

                ' Control Panel applet
                If ContainsAscii(data, "CPlApplet") Then Return ".cpl"

                ' Screen saver  (exports ScreenSaverProc or ScreenSaverConfigureDialog)
                If ContainsAscii(data, "ScreenSaverProc") Then Return ".scr"

                ' Kernel / NDIS / miniport driver heuristic (IMAGE_FILE_SYSTEM flag)
                If (characteristics And IMAGE_FILE_SYSTEM) <> 0US Then Return ".drv"

                Return ".dll"
            End If

            ' ── No DLL flag ─────────────────────────────────────────────────────
            ' Subsystem = Native → NT native executable or kernel driver
            If subsystem = 1US Then Return ".sys"

            ' Subsystem = Windows CUI screen saver is unusual, but guard anyway
            If subsystem = 3US Then
                If ContainsAscii(data, "ScreenSaverProc") Then Return ".scr"
            End If

            Return ".exe"

        Catch ex As Exception
            Return ".exe"
        End Try
    End Function

    ' Fast case-sensitive scan for a short ASCII literal anywhere in a byte array.
    ' Used by DetectMzExtension to check export-name hints without a full PE parse.
    Private Function ContainsAscii(data As Byte(), needle As String) As Boolean
        If data Is Nothing OrElse needle Is Nothing OrElse needle.Length = 0 Then Return False
        If needle.Length > data.Length Then Return False

        Dim first As Byte = CByte(AscW(needle(0)))
        Dim last As Integer = data.Length - needle.Length

        For i As Integer = 0 To last
            If data(i) <> first Then Continue For

            Dim match As Boolean = True
            For j As Integer = 1 To needle.Length - 1
                If data(i + j) <> CByte(AscW(needle(j))) Then
                    match = False
                    Exit For
                End If
            Next

            If match Then Return True
        Next

        Return False
    End Function

    Private ReadOnly ResourceTypeNames As New Dictionary(Of UInteger, String) From {
        {1UI, "CURSOR"}, {2UI, "BITMAP"}, {3UI, "ICON"}, {4UI, "MENU"}, {5UI, "DIALOG"},
        {6UI, "STRING"}, {7UI, "FONTDIR"}, {8UI, "FONT"}, {9UI, "ACCELERATOR"}, {10UI, "RCDATA"},
        {11UI, "MESSAGETABLE"}, {12UI, "GROUP_CURSOR"}, {14UI, "GROUP_ICON"}, {16UI, "VERSION"},
        {17UI, "DLGINCLUDE"}, {19UI, "PLUGPLAY"}, {20UI, "VXD"}, {21UI, "ANICURSOR"},
        {22UI, "ANIICON"}, {23UI, "HTML"}, {24UI, "MANIFEST"}
    }

    Public Function GetResourceTypeName(id As UInteger) As String
        Dim name As String = Nothing
        If ResourceTypeNames.TryGetValue(id, name) Then Return name
        Return ""
    End Function

    Private ReadOnly LangNames As New Dictionary(Of UInteger, String) From {
        {1033UI, "English (US)"}, {1031UI, "German"}, {1036UI, "French"}, {1041UI, "Japanese"},
        {1042UI, "Korean"}, {2052UI, "Chinese (Simplified)"}, {1028UI, "Chinese (Traditional)"}
    }

    Public Function GetLangName(id As UInteger) As String
        Dim name As String = Nothing
        If LangNames.TryGetValue(id, name) Then Return name
        Return "UnknownLang"
    End Function

    ' ── Iced disassembly integration ────────────────────────────────────────────
    ' Requires NuGet: Iced (by 0xd4d)

    ' Value type on purpose — a whole-section sweep of a large binary can
    ' produce 40M+ of these, and a reference-type class pays a 24-byte object
    ' header per instance on x64 (so ~1 GB of pure overhead for Discord.exe-sized
    ' inputs). As a Structure the fields live inline in the backing List(Of T)
    ' array, so the backing store is just the fields themselves plus the string
    ' refs — no per-row object header, no per-row GC root. The field names and
    ' property surface are identical to the previous class so no caller changes.
    '
    ' Note on Is Nothing: a value-typed instance is never Nothing. All producers
    ' and consumers in this module and in DisassemblerForm/DebuggerForm check
    ' Offset = -1 as the separator-row sentinel instead; the pre-existing
    ' "If di Is Nothing" guards against list elements were dead code (the list
    ' never contained a null element) and have been removed where they would
    ' have become unreachable.
    Public Structure DisassembledInstruction
        Public Property RVA As ULong          ' file RVA (not rebased)
        Public Property Offset As Long        ' file offset (-1 marks a separator row)
        Public Property Bytes As String       ' raw hex bytes of the instruction — Nothing on big-sweep rows (format on demand from Offset + Length against the kept FileBytes buffer)
        Public Property Mnemonic As String    ' e.g. "mov"
        Public Property Operands As String    ' e.g. "rax, rcx"
        Public Property Text As String        ' full formatted line (separator rows only)
        ' For branch instructions: the numeric target RVA (0 if not a direct branch).
        ' Stored separately so consumers never need to reverse-engineer it from the
        ' display label in Operands (which may be a named export, ord_N, sub_XXXX etc.)
        Public Property TargetRva As ULong
        ' Instruction byte count (0..15). Always populated by DisassembleBytes even
        ' when .Bytes is Nothing, so viewers can reconstruct the hex string from the
        ' kept file buffer on demand and callers that only need the length (e.g.
        ' DebuggerForm's "how many bytes did this instruction consume?" check) don't
        ' have to Split a hex string just to count entries.
        Public Property Length As Byte
    End Structure

    ' Compact replacement for the Dictionary(Of ULong, Integer) the disassembler
    ' used to carry around for RVA -> row index lookups. On a 47M-instruction
    ' .text sweep the dictionary alone cost ~1.4 GB (entry struct + buckets);
    ' two parallel arrays sorted by RVA do the same job in ~565 MB and with
    ' comparable lookup cost (binary search over 47M entries is ~26 compares
    ' vs. one hashed probe — well below the DGV paint latency floor).
    '
    ' The arrays are sorted by RVA. The producer (BuildRvaIndex) walks the
    ' instruction list in order; RVA is monotonic in a linear sweep so the
    ' arrays come out pre-sorted and we never call Array.Sort.
    Public NotInheritable Class RvaIndex
        Private ReadOnly _rvas As ULong()
        Private ReadOnly _rows As Integer()

        Public Sub New(rvas As ULong(), rows As Integer())
            _rvas = rvas
            _rows = rows
        End Sub

        Public ReadOnly Property Count As Integer
            Get
                Return If(_rvas IsNot Nothing, _rvas.Length, 0)
            End Get
        End Property

        Public Function TryGetValue(rva As ULong, ByRef rowIndex As Integer) As Boolean
            If _rvas Is Nothing OrElse _rvas.Length = 0 Then
                rowIndex = -1
                Return False
            End If
            Dim idx As Integer = Array.BinarySearch(_rvas, rva)
            If idx < 0 Then
                rowIndex = -1
                Return False
            End If
            rowIndex = _rows(idx)
            Return True
        End Function

        Public Function ContainsKey(rva As ULong) As Boolean
            If _rvas Is Nothing OrElse _rvas.Length = 0 Then Return False
            Return Array.BinarySearch(_rvas, rva) >= 0
        End Function
    End Class

    ' =========================================================
    ' RVA index builder — lives here so it can be reused by any
    ' consumer of DisassembledInstruction lists without pulling in
    ' DisassemblerForm as a dependency.
    '
    ' Returns an RvaIndex: two parallel sorted arrays (RVA, rowIndex)
    ' backing an Array.BinarySearch lookup, replacing the earlier
    ' Dictionary(Of ULong, Integer) that cost ~1.4 GB on a 47M-row
    ' sweep. The jump-map pairs (source,target row index) are no
    ' longer produced: the visible-arrow overlay was removed, and
    ' DisassemblerForm uses the per-instruction TargetRva field plus
    ' this RvaIndex for the one remaining consumer (CellDoubleClick
    ' navigation). Dropping the jump pass alone saves another couple
    ' hundred MB per million jump instructions.
    ' =========================================================
    Public Function BuildRvaIndex(instrs As List(Of DisassembledInstruction)) As RvaIndex
        If instrs Is Nothing OrElse instrs.Count = 0 Then
            Return New RvaIndex(Array.Empty(Of ULong)(), Array.Empty(Of Integer)())
        End If

        ' DisassembleBytes walks IP forward, so RVAs are monotonically
        ' increasing for the normal (non-separator) rows. We don't call
        ' Array.Sort — appending in walk order already produces a sorted
        ' sequence that BinarySearch can use directly. If a future producer
        ' ever violates that invariant the search still succeeds for exactly
        ' matching entries; only duplicate-RVA collisions would resolve to
        ' a different row than the first one encountered, which matches
        ' the pre-existing dictionary's "first write wins" behavior anyway.
        Dim n As Integer = instrs.Count
        Dim rvas(n - 1) As ULong
        Dim rows(n - 1) As Integer
        Dim write As Integer = 0
        Dim prevRva As ULong = 0UL
        Dim haveSeenOne As Boolean = False
        Dim needsSort As Boolean = False

        For i As Integer = 0 To n - 1
            Dim di = instrs(i)
            If di.Offset = -1 Then Continue For
            If haveSeenOne AndAlso di.RVA < prevRva Then
                ' Non-monotonic: a separator-with-followed-jump splice can
                ' legitimately produce a backward step. Fall back to a sort
                ' at the end rather than silently returning a broken index.
                needsSort = True
            End If
            rvas(write) = di.RVA
            rows(write) = i
            prevRva = di.RVA
            haveSeenOne = True
            write += 1
        Next

        If write = 0 Then
            Return New RvaIndex(Array.Empty(Of ULong)(), Array.Empty(Of Integer)())
        End If
        If write < n Then
            ReDim Preserve rvas(write - 1)
            ReDim Preserve rows(write - 1)
        End If

        If needsSort Then
            Array.Sort(rvas, rows)
        End If

        Return New RvaIndex(rvas, rows)
    End Function

    ' Formats raw instruction bytes as space-separated hex without the intermediate
    ' alloc that BitConverter.ToString + Replace("-", " ") requires.
    Private Function BytesToHexSpaced(code As Byte(), startIndex As Integer, length As Integer) As String
        If length = 0 Then Return ""
        Dim sb As New System.Text.StringBuilder(length * 3 - 1)
        For i As Integer = 0 To length - 1
            If i > 0 Then sb.Append(" "c)
            Dim b As Byte = code(startIndex + i)
            sb.Append(HexChars(b >> 4))
            sb.Append(HexChars(b And &HF))
        Next
        Return sb.ToString()
    End Function

    Private ReadOnly HexChars As Char() = "0123456789ABCDEF".ToCharArray()

    ' A binary's instruction stream has millions of instructions but only a
    ' few hundred distinct mnemonics ("mov", "call", "jmp", ...). Without this,
    ' every single instruction allocates its own separate "mov" string even
    ' though ten million other instructions in the same file already have an
    ' identical one sitting in memory. Caching collapses that down to one
    ' string instance per distinct mnemonic, reused for the rest of the file
    ' (and across files/forms, since this is a Module-level field). Concurrent
    ' so it stays safe if disassembly is ever kicked off from more than one
    ' background task at once.
    Private ReadOnly _mnemonicCache As New System.Collections.Concurrent.ConcurrentDictionary(Of String, String)()

    Private Function InternMnemonic(mnemonic As String) As String
        Return _mnemonicCache.GetOrAdd(mnemonic, mnemonic)
    End Function

    ' Per-call string dedupe. Same idea as _mnemonicCache but call-scoped: a
    ' whole-section sweep sees the exact same "48 89 CE" bytes string, or the
    ' exact same "rax, rax" operand string, millions of times — each occurrence
    ' is a separately-allocated String object (StringBuilder.ToString and
    ' String.Trim/Split do not share storage). Routing them through one
    ' dictionary per call collapses that to one String instance per distinct
    ' value for the rest of that call, so the per-row memory cost drops from
    ' "~40 bytes of string payload × N rows" to "~8 bytes of pointer × N rows
    ' + one copy of the value". Not module-level like _mnemonicCache because
    ' these two have unbounded cardinality (every unique instruction encoding
    ' and every unique operand expression) and a persistent cache would just
    ' leak those forever.
    '
    ' Returns the input unchanged when cache is Nothing, so callers that don't
    ' care about dedupe (per-function sweeps producing a handful of rows) can
    ' pass Nothing and skip the dictionary overhead.
    Private Function DedupeString(cache As Dictionary(Of String, String), s As String) As String
        If cache Is Nothing OrElse s Is Nothing OrElse s.Length = 0 Then Return s
        Dim existing As String = Nothing
        If cache.TryGetValue(s, existing) Then Return existing
        cache(s) = s
        Return s
    End Function

    ' Cached reference to Iced.Intel.Formatter.Format(in Instruction, FormatterOutput).
    ' Resolved once via reflection at first use; reused for every subsequent instruction.
    Private _icedFormatterFormat As Reflection.MethodInfo = Nothing

    Private Function GetIcedFormatterFormatMethod() As Reflection.MethodInfo
        If _icedFormatterFormat IsNot Nothing Then Return _icedFormatterFormat

        _icedFormatterFormat =
            GetType(Iced.Intel.Formatter).
            GetMethods(Reflection.BindingFlags.Instance Or Reflection.BindingFlags.Public).
            FirstOrDefault(Function(m)
                               If m.Name <> "Format" Then Return False
                               Dim ps = m.GetParameters()
                               If ps.Length <> 2 Then Return False
                               If Not ps(0).ParameterType.IsByRef Then Return False
                               If ps(0).ParameterType.GetElementType() IsNot GetType(Iced.Intel.Instruction) Then Return False
                               If ps(1).ParameterType IsNot GetType(Iced.Intel.FormatterOutput) Then Return False
                               Return True
                           End Function)

        If _icedFormatterFormat Is Nothing Then
            Throw New MissingMethodException("Could not find Formatter.Format(in Instruction, FormatterOutput)")
        End If

        Return _icedFormatterFormat
    End Function

    ' Picks the section a native disassembler should read as "the code".  Prefers
    ' the conventional ".text" name; when it's absent (UPX renames to UPX0/UPX1,
    ' some linkers use CODE, packed/protected binaries invent their own names)
    ' falls back to the section containing AddressOfEntryPoint, then to the first
    ' section with IMAGE_SCN_MEM_EXECUTE.  Returns Nothing when no executable
    ' section exists at all.  Callers that want the literal ".text" bytes should
    ' skip this helper and pass ".text" to DisassembleSection directly.
    Public Function PickCodeSectionName(pe As PeFileInfo) As String
        If pe Is Nothing OrElse pe.Sections Is Nothing OrElse pe.Sections.Count = 0 Then Return Nothing

        Dim dotText = pe.Sections.FirstOrDefault(Function(s) s.Name.TrimEnd(ChrW(0)).Equals(".text", StringComparison.OrdinalIgnoreCase))
        If dotText IsNot Nothing Then Return ".text"

        Dim epSec = pe.FindSectionForRva(pe.OptionalHeader.AddressOfEntryPoint)
        If epSec IsNot Nothing Then Return epSec.Name.TrimEnd(ChrW(0))

        Const IMAGE_SCN_MEM_EXECUTE As UInteger = &H20000000UI
        Dim exeSec = pe.Sections.FirstOrDefault(Function(s) (s.Characteristics And IMAGE_SCN_MEM_EXECUTE) <> 0UI)
        If exeSec IsNot Nothing Then Return exeSec.Name.TrimEnd(ChrW(0))

        Return Nothing
    End Function

    Public Function DisassembleSection(
                        pe As PeFileInfo,
                        sectionName As String,
                        Optional maxInstructions As Integer = 10000,
                        Optional debugAction As Action(Of String) = Nothing
                    ) As List(Of DisassembledInstruction)

        Dim result As New List(Of DisassembledInstruction)

        If pe Is Nothing OrElse Not pe.IsValidPe Then
            AppUtils.DebugLog("Disassemble", "DisassembleSection:invalid PE.", debugAction)
            Return result
        End If

        Dim section = pe.Sections.FirstOrDefault(
        Function(s) s.Name.TrimEnd(ChrW(0)).Equals(
            sectionName.TrimEnd(ChrW(0)),
            StringComparison.OrdinalIgnoreCase))

        If section Is Nothing Then
            AppUtils.DebugLog("Disassemble", $"DisassembleSection:section '{sectionName}' not found.", debugAction)
            Return result
        End If

        Dim bitness As Integer = If(pe.IsPe32Plus, 64, 32)
        Dim baseRva As ULong = CULng(section.VirtualAddress)
        Dim rawOffset As Long = CLng(section.PointerToRawData)
        Dim codeBytes As Byte() = pe.GetSectionBytes(section)

        AppUtils.DebugLog("Disassemble",
        $"section '{sectionName}' RVA=0x{baseRva:X8} size={codeBytes.Length} bytes {bitness}-bit",
        debugAction)

        Return DisassembleBytes(
        code:=codeBytes,
        startRva:=baseRva,
        bitness:=bitness,
        fileOffset:=rawOffset,
        maxInstructions:=maxInstructions,
        debugAction:=debugAction,
        pe:=pe,
        stopAtFunctionBoundary:=False,
        currentSection:=section
    )
    End Function

    Public Function DisassembleBytes(
                        code As Byte(),
                        startRva As ULong,
                        bitness As Integer,
                        fileOffset As Long,
                        Optional maxInstructions As Integer = 500,
                        Optional debugAction As Action(Of String) = Nothing,
                        Optional pe As PeFileInfo = Nothing,
                        Optional stopAtFunctionBoundary As Boolean = False,
                        Optional currentSection As SectionHeader = Nothing
                    ) As List(Of DisassembledInstruction)

        Dim result As New List(Of DisassembledInstruction)

        If code Is Nothing OrElse code.Length = 0 Then Return result

        If bitness <> 32 AndAlso bitness <> 64 Then
            AppUtils.DebugLog("Disassemble", "DisassembleBytes:invalid bitness.", debugAction)
            Return result
        End If

        Dim reader As New Iced.Intel.ByteArrayCodeReader(code)
        Dim decoder As Iced.Intel.Decoder = Iced.Intel.Decoder.Create(bitness, reader)
        decoder.IP = startRva

        ' Fixed-size ring buffer — only the last BacktrackWindow instructions are kept.
        ' ResolveRegisterJumpTargetName and IsLikelyTailJumpTermination backtrack at most
        ' 8 instructions, so 8 slots is sufficient.
        Const BacktrackWindow As Integer = 8
        Dim rawRing(BacktrackWindow - 1) As Iced.Intel.Instruction
        Dim rawRingCount As Integer = 0

        Dim formatter As New Iced.Intel.NasmFormatter()
        formatter.Options.DigitSeparator = ""
        formatter.Options.FirstOperandCharIndex = 10
        formatter.Options.UppercasePrefixes = False
        formatter.Options.UppercaseMnemonics = False

        Dim count As Integer = 0
        Dim consecutiveInt3Count As Integer = 0

        ' Per-call string dedupe for Bytes and Operands — only worth standing up
        ' for the whole-section sweep (unbounded AND not stopping at the first
        ' function boundary), which routinely produces tens of millions of
        ' near-duplicate strings.  Per-function sweeps and bounded sweeps bypass
        ' this (cache stays Nothing, DedupeString returns the input unchanged)
        ' so the common handful-of-rows callers pay no dict overhead AND keep
        ' their .Bytes string populated inline — DebuggerForm, SehChainForm,
        ' SyscallViewer and ShellcodeInput paths all route through here and
        ' rely on reading .Bytes directly without a backing file buffer.
        '
        ' The big-sweep flag drives TWO things:
        '   1. Dedupe caches get built (reused by DedupeString).
        '   2. The hex string is not materialized at all — .Bytes is left
        '      Nothing and the viewer formats it on demand from Offset + Length
        '      against the FileBytes buffer carried on DisassemblyResult.
        ' A "big sweep" is: unbounded instruction count AND not stopping at a
        ' function boundary AND decoding a large buffer. Only the whole-.text
        ' path from DisassembleDotTextAsync hits all three — live-process-memory
        ' peeks (DisplayForm's OpenTargetAddressInDisasm, SehChainForm's handler
        ' probe) also pass maxInstructions=-1 but with ~64–256 byte buffers,
        ' and single-function sweeps pass stopAtFunctionBoundary=True. Guarding
        ' on code.Length keeps those paths materializing .Bytes inline as
        ' before (they have no FileBytes buffer to format against anyway).
        Const BigSweepBufferThreshold As Integer = 1_000_000
        Dim isWholeSectionSweep As Boolean =
            (maxInstructions = -1 AndAlso
             Not stopAtFunctionBoundary AndAlso
             code.Length >= BigSweepBufferThreshold)
        Dim bytesCache As Dictionary(Of String, String) = Nothing
        Dim operandsCache As Dictionary(Of String, String) = Nothing
        If isWholeSectionSweep Then
            bytesCache = New Dictionary(Of String, String)(StringComparer.Ordinal)
            operandsCache = New Dictionary(Of String, String)(StringComparer.Ordinal)
        End If

        Do While reader.CanReadByte AndAlso (maxInstructions = -1 OrElse count < maxInstructions)

            Dim instr As Iced.Intel.Instruction
            decoder.Decode(instr)

            If instr.IsInvalid OrElse instr.Length = 0 Then
                'AppUtils.DebugLog("Disassemble", $"invalid instruction at RVA 0x{instr.IP:X}.", debugAction) 'uncomment for debugging

                ' When scanning a whole section (stopAtFunctionBoundary=False) an invalid byte
                ' is just data padding or a literal embedded in the stream — skip it and keep
                ' decoding.  Iced already advanced its internal IP by the invalid instruction
                ' length (always >= 1), so the next Decode() call resumes at the next byte.
                ' When tracing a single function (stopAtFunctionBoundary=True) an invalid byte
                ' means we have walked past the end of the real function body, so stop there.
                If stopAtFunctionBoundary Then
                    Exit Do
                Else
                    Continue Do
                End If
            End If

            Dim delta As Long = CLng(instr.IP - startRva)
            If delta < 0 OrElse delta > Integer.MaxValue Then Exit Do

            Dim instrIndex As Integer = CInt(delta)
            If instrIndex + instr.Length > code.Length Then Exit Do

            rawRing(rawRingCount Mod BacktrackWindow) = instr
            rawRingCount = If(rawRingCount < BacktrackWindow, rawRingCount + 1, BacktrackWindow)

            Dim instrOffset As Long = fileOffset + delta
            Dim instrLen As Byte = CByte(Math.Min(instr.Length, 15))

            ' For the whole-section sweep we skip materializing the hex string
            ' entirely — on a 47M-instruction binary the deduped-but-still-
            ' millions-unique Bytes strings cost ~2.5 GB on their own.  The
            ' viewer reconstructs the display string from the kept PE file
            ' buffer at paint time using Offset + Length, so skipping it here
            ' loses nothing for that caller.  Smaller sweeps still materialize
            ' it so DebuggerForm / SehChainForm / Syscall / Shellcode callers
            ' (which don't carry a persistent file buffer) are unaffected.
            Dim bytesHex As String
            If bytesCache Is Nothing Then
                bytesHex = BytesToHexSpaced(code, instrIndex, instr.Length)
            Else
                bytesHex = Nothing
            End If

            Dim formatted As String
            Try
                formatted = FormatInstructionIced(formatter, instr)
            Catch ex As Exception
                AppUtils.DebugLog("Disassemble", $"Failed to format instruction at RVA 0x{instr.IP:X}: {ex.Message}", debugAction)
                Exit Do
            End Try

            Dim parts = formatted.Split(New Char() {" "c}, 2, StringSplitOptions.RemoveEmptyEntries)
            Dim mnemonic As String = If(parts.Length > 0, InternMnemonic(parts(0)), "")
            Dim operands As String = If(parts.Length > 1, parts(1).Trim(), "")

            Dim displayOperands As String = operands
            Dim resolvedTargetName As String = ""

            Dim isCall As Boolean = mnemonic.Equals("call", StringComparison.OrdinalIgnoreCase)
            Dim isJmp As Boolean = mnemonic.Equals("jmp", StringComparison.OrdinalIgnoreCase)
            ' Conditional jumps: je/jne/jz/jnz/jl/jge/jb/ja/jle/jge/jcxz/jecxz/jrcxz etc.
            Dim isCondJmp As Boolean = Not isJmp AndAlso IsJumpInstruction(mnemonic)

            ' Resolve CALL/JMP/Jcc targets
            If pe IsNot Nothing Then
                If isCall OrElse isJmp OrElse isCondJmp Then
                    resolvedTargetName = ResolveAnyBranchTargetName(pe, instr, rawRing, rawRingCount - 1, BacktrackWindow)

                    If Not String.IsNullOrWhiteSpace(resolvedTargetName) Then
                        displayOperands = resolvedTargetName
                    End If
                End If
            End If

            ' String annotations
            If pe IsNot Nothing Then
                Dim comment = TryResolveOperandComment(pe, operands)
                If Not String.IsNullOrWhiteSpace(comment) Then
                    If String.IsNullOrWhiteSpace(displayOperands) Then
                        displayOperands = "; " & comment
                    Else
                        displayOperands &= " ; " & comment
                    End If
                End If
            End If

            Dim isNoReturnCall As Boolean = isCall AndAlso IsKnownNoReturnFunction(resolvedTargetName)

            If isNoReturnCall Then
                If Not String.IsNullOrWhiteSpace(displayOperands) Then
                    displayOperands &= " ; noreturn"
                End If
            End If

            ' Capture the raw branch target RVA directly from the decoded instruction
            ' before any display label replaces the operand string.  This is the
            ' authoritative value used by BuildRvaIndexAndJumpMap and the grid
            ' "Target RVA" column — it is never affected by how the label is formatted.
            Dim branchTargetRva As ULong = 0UL
            If isCall OrElse isJmp OrElse isCondJmp Then
                TryGetNearBranchTargetRva(instr, branchTargetRva)
            End If

            ' .Text is intentionally left Nothing for normal rows — the DGV reads
            ' .RVA / .Bytes / .Mnemonic / .Operands directly via CellValueNeeded.
            ' Only separator rows (Offset = -1) need .Text set, and the separator
            ' factory sets it explicitly. Leaving it Nothing here (instead of the
            ' empty string literal) saves one more string reference per row and
            ' the CellValueNeeded path never dereferences it on non-separator rows.
            Dim di As New DisassembledInstruction With {
            .RVA = instr.IP,
            .Offset = instrOffset,
            .Bytes = DedupeString(bytesCache, bytesHex),
            .Mnemonic = mnemonic,
            .Operands = DedupeString(operandsCache, displayOperands),
            .Text = Nothing,
            .TargetRva = branchTargetRva,
            .Length = instrLen
        }

            result.Add(di)
            count += 1

            ' =========================================================
            ' Function-boundary stop rules
            ' =========================================================
            If stopAtFunctionBoundary Then

                ' Rule 0: stop after known noreturn call
                If isNoReturnCall Then
                    AppUtils.DebugLog("Disassemble", $"Stopping after known noreturn call to {resolvedTargetName} at RVA 0x{instr.IP:X}.", debugAction)
                    Exit Do
                End If

                ' Rule 1: stop at RET
                If mnemonic.Equals("ret", StringComparison.OrdinalIgnoreCase) Then
                    Exit Do
                End If

                ' Rule 2: stop at 3 consecutive INT3s (padding)
                If mnemonic.Equals("int3", StringComparison.OrdinalIgnoreCase) Then
                    consecutiveInt3Count += 1

                    If consecutiveInt3Count >= 3 Then
                        ' Remove the INT3 padding from the output
                        If result.Count >= 3 Then
                            result.RemoveAt(result.Count - 1)
                            result.RemoveAt(result.Count - 1)
                            result.RemoveAt(result.Count - 1)
                        End If
                        Exit Do
                    End If
                Else
                    consecutiveInt3Count = 0
                End If

                ' Rule 3: stop at ANY unconditional JMP.
                '
                ' A jmp never falls through — whatever bytes sit right after it
                ' in the file are NOT guaranteed to be a reachable continuation
                ' of this function. They might be an unrelated basic block, a
                ' different function entirely, padding, or — as seen in
                ' practice — a block already covered earlier in this same
                ' sweep (e.g. two cold paths that both end with `jmp` to a
                ' shared epilogue, placed back-to-back in the file). Continuing
                ' past the jmp in that last case silently re-decodes and
                ' duplicates already-emitted code.
                '
                ' A same-section jmp is just as terminal as a cross-section
                ' one — neither falls through — so any unconditional jmp
                ' stops the sweep. The conditional-jump case (Jcc) is
                ' unaffected: its fall-through side IS real, reachable code
                ' that must continue to be decoded.
                If isJmp Then
                    AppUtils.DebugLog("Disassemble", $"Stopping at unconditional JMP at RVA 0x{instr.IP:X} (function boundary — jmp never falls through).", debugAction)
                    Exit Do
                End If

            End If

        Loop

        Return result

    End Function

    Private Function IsKnownNoReturnFunction(targetName As String) As Boolean
        If String.IsNullOrWhiteSpace(targetName) Then Return False

        Dim name As String = targetName.Trim()

        ' Full match
        If KnownNoReturnFunctions.Contains(name) Then Return True

        ' Strip DLL prefix (e.g. "kernel32!ExitProcess")
        Dim bangIndex As Integer = name.LastIndexOf("!"c)
        If bangIndex >= 0 AndAlso bangIndex < name.Length - 1 Then
            Dim shortName As String = name.Substring(bangIndex + 1)
            If KnownNoReturnFunctions.Contains(shortName) Then Return True
        End If

        Return False
    End Function

    ' Iced reports near-branch targets using an OpKind that reflects the
    ' DECODING MODE's bitness, not the displacement's encoded size — so in
    ' 64-bit mode (which is what every call site in this file uses),
    ' instr.NearBranch64 is hit for ALL near branches, including ordinary
    ' rel8/rel32 jmp/jcc/call. Iced computes that value as
    ' (IP immediately after the instruction) + sign-extended displacement,
    ' using unsigned 64-bit arithmetic.
    '
    ' We feed the decoder an RVA (e.g. 0x1182B0) as its IP, not a real
    ' loaded address. For most branches that's harmless — RVA arithmetic
    ' and real-address arithmetic agree on the result. But for a BACKWARD
    ' branch whose displacement magnitude exceeds the current RVA (only
    ' realistically possible very early in a section/module), the subtraction
    ' underflows past zero. Since ULong can't go negative, it wraps around to
    ' a huge value near ULong.MaxValue instead — garbage, but a "valid-looking"
    ' ULong. Passing that straight into CUInt() (UInteger only goes up to
    ' 0xFFFFFFFF) throws OverflowException.
    '
    ' Every call site that narrows a branch-target ULong down to UInteger for
    ' a section/RVA lookup should go through this instead of a bare CUInt(),
    ' so a garbage value is treated as "not a real RVA" rather than crashing.
    Private Function TryNarrowRvaToUInt32(rva As ULong, ByRef result As UInteger) As Boolean
        If rva > UInteger.MaxValue Then
            result = 0UI
            Return False
        End If
        result = CUInt(rva)
        Return True
    End Function

    Private Function TryGetNearBranchTargetRva(
    instr As Iced.Intel.Instruction,
    ByRef targetRva As ULong
) As Boolean

        targetRva = 0UL

        Select Case instr.Op0Kind
            Case Iced.Intel.OpKind.NearBranch16
                targetRva = instr.NearBranch16
                Return True

            Case Iced.Intel.OpKind.NearBranch32
                targetRva = instr.NearBranch32
                Return True

            Case Iced.Intel.OpKind.NearBranch64
                targetRva = instr.NearBranch64
                Return True

            Case Else
                Return False
        End Select

    End Function

    Private Function ResolveAnyBranchTargetName(pe As PeFileInfo,
                                            instr As Iced.Intel.Instruction,
                                            rawRing As Iced.Intel.Instruction(),
                                            currentLogicalIndex As Integer,
                                            ringCapacity As Integer) As String

        ' Direct call/jmp to export
        Dim name = ResolveBranchTargetName(pe, instr)
        If Not String.IsNullOrWhiteSpace(name) Then Return name

        ' RIP-based IAT
        name = ResolveIndirectBranchTargetName(pe, instr)
        If Not String.IsNullOrWhiteSpace(name) Then Return name

        ' Register-based
        If instr.Op0Kind = Iced.Intel.OpKind.Register Then
            name = ResolveRegisterCall(pe, instr.Op0Register, rawRing, currentLogicalIndex, ringCapacity)
            If Not String.IsNullOrWhiteSpace(name) Then Return name
        End If

        Return ""
    End Function

    Private Function FormatInstructionIced(formatter As Iced.Intel.Formatter,
                                       instr As Iced.Intel.Instruction) As String

        Dim output As New Iced.Intel.StringOutput()

        Dim mi As Reflection.MethodInfo = GetIcedFormatterFormatMethod()

        Dim args As Object() = {instr, output}
        mi.Invoke(formatter, args)

        Return output.ToStringAndReset()
    End Function

    Private Function ResolveBranchTargetName(pe As PeFileInfo,
                                         instr As Iced.Intel.Instruction) As String

        If pe Is Nothing Then Return ""

        Dim targetRva As ULong

        Select Case instr.Op0Kind
            Case Iced.Intel.OpKind.NearBranch16
                targetRva = instr.NearBranch16

            Case Iced.Intel.OpKind.NearBranch32
                targetRva = instr.NearBranch32

            Case Iced.Intel.OpKind.NearBranch64
                targetRva = instr.NearBranch64

            Case Else
                Return ""
        End Select

        ' 1) Prefer the exported name when the target is a known export
        Dim exportHit As ExportedFunction = Nothing
        If pe.GetExportRvaIndex().TryGetValue(targetRva, exportHit) Then
            If Not String.IsNullOrWhiteSpace(exportHit.Name) Then
                Return exportHit.Name
            End If
            Return $"ord_{exportHit.Ordinal}"
        End If

        ' 2) For any internal executable target, emit a sub_XXXX / entry_XXXX label
        '    so that the operand is always symbolic rather than a bare hex address.
        If IsExecutableRva(pe, targetRva) Then
            Return GetFunctionDisplayName(pe, targetRva)
        End If

        Return ""
    End Function

    Private Function ResolveIatByRva(pe As PeFileInfo,
                                 rva As ULong) As String

        If pe Is Nothing Then Return ""

        Dim entry As ImportThunkEntry = Nothing
        If Not pe.GetImportThunkIndex().TryGetValue(rva, entry) Then Return ""

        Dim funcName As String =
        If(Not String.IsNullOrWhiteSpace(entry.ImportFunction.Name),
           entry.ImportFunction.Name,
           $"ord_{entry.ImportFunction.Ordinal}")

        Dim dllName As String = entry.DllName

        If Not String.IsNullOrWhiteSpace(dllName) Then
            If dllName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) Then
                dllName = dllName.Substring(0, dllName.Length - 4)
            End If
            Return $"{dllName}!{funcName}"
        End If

        Return funcName
    End Function

    Private Function ResolveRegisterCall(pe As PeFileInfo,
                                     targetReg As Iced.Intel.Register,
                                     rawRing As Iced.Intel.Instruction(),
                                     currentLogicalIndex As Integer,
                                     ringCapacity As Integer) As String

        ' Iterative register-chain walk — eliminates the recursive call that caused
        ' StackOverflowException when the code contained a self-assignment or a cycle
        ' like "mov rax, rbx" / "mov rbx, rax".  A visited set caps the chain at the
        ' number of distinct GP registers (~16 on x64), so the loop is always bounded.
        Const MaxBacktrack As Integer = 8
        Dim visited As New HashSet(Of Iced.Intel.Register)()

        Dim reg As Iced.Intel.Register = targetReg
        Dim searchFrom As Integer = currentLogicalIndex

        Do
            If Not visited.Add(reg) Then Return ""   ' cycle detected

            For iStep As Integer = 1 To Math.Min(MaxBacktrack, searchFrom)
                Dim logicalIdx As Integer = searchFrom - iStep
                Dim ins As Iced.Intel.Instruction = rawRing(logicalIdx Mod ringCapacity)

                If ins.Mnemonic = Iced.Intel.Mnemonic.Mov Then

                    If ins.Op0Kind = Iced.Intel.OpKind.Register AndAlso
                   ins.Op0Register = reg Then

                        ' mov reg, [rip+xxxx] / [eip+xxxx]  -- IAT slot load
                        If ins.Op1Kind = Iced.Intel.OpKind.Memory AndAlso
                       (ins.MemoryBase = Iced.Intel.Register.RIP OrElse
                        ins.MemoryBase = Iced.Intel.Register.EIP) Then

                            Dim thunkRva As ULong =
                            If(ins.MemoryBase = Iced.Intel.Register.RIP,
                               ins.MemoryDisplacement64,
                               ins.MemoryDisplacement32)

                            Dim name = ResolveIatByRva(pe, thunkRva)
                            If Not String.IsNullOrWhiteSpace(name) Then
                                Return name
                            End If
                            ' Not in IAT -- no point following further
                            Return ""
                        End If

                        ' mov reg, reg  -- follow the source register next iteration
                        If ins.Op1Kind = Iced.Intel.OpKind.Register Then
                            reg = ins.Op1Register
                            searchFrom = logicalIdx
                            Exit For   ' restart outer loop with the new register
                        End If
                    End If
                End If
            Next iStep

            ' No matching mov found for current reg -- give up
            Return ""
        Loop
    End Function

    Private Function ResolveIndirectBranchTargetName(pe As PeFileInfo,
                                                 instr As Iced.Intel.Instruction) As String

        If pe Is Nothing Then Return ""

        ' We only handle memory-operand indirect calls/jumps here, e.g.:
        '   call qword [rip+1234h]
        '   jmp  qword [rip+1234h]
        If instr.Op0Kind <> Iced.Intel.OpKind.Memory Then
            Return ""
        End If

        Dim thunkSlotRva As ULong

        Select Case instr.MemoryBase
            Case Iced.Intel.Register.RIP
                thunkSlotRva = instr.MemoryDisplacement64

            Case Iced.Intel.Register.EIP
                thunkSlotRva = instr.MemoryDisplacement32

            Case Else
                Return ""
        End Select

        Dim entry As ImportThunkEntry = Nothing
        If Not pe.GetImportThunkIndex().TryGetValue(thunkSlotRva, entry) Then Return ""

        Dim importName As String =
        If(Not String.IsNullOrWhiteSpace(entry.ImportFunction.Name),
           entry.ImportFunction.Name,
           $"ord_{entry.ImportFunction.Ordinal}")

        If Not String.IsNullOrWhiteSpace(entry.DllName) Then
            Dim dllLabel As String = entry.DllName
            If dllLabel.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) Then
                dllLabel = dllLabel.Substring(0, dllLabel.Length - 4)
            End If
            Return $"{dllLabel}!{importName}"
        End If

        Return importName
    End Function

    Private Function TryResolveOperandComment(pe As PeFileInfo,
                                          operands As String) As String

        If pe Is Nothing OrElse String.IsNullOrWhiteSpace(operands) Then Return ""

        ' Looks for: [rel 178AE6h]
        Dim m = System.Text.RegularExpressions.Regex.Match(
            operands,
            "(?:\[)?rel\s+([0-9A-Fa-f]+)h(?:\])?",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase)

        If Not m.Success Then Return ""

        Dim rvaValue As UInteger
        If Not UInteger.TryParse(m.Groups(1).Value,
                                 Globalization.NumberStyles.HexNumber,
                                 Globalization.CultureInfo.InvariantCulture,
                                 rvaValue) Then
            Return ""
        End If

        Dim s = TryReadStringAtRva(pe, rvaValue)
        If String.IsNullOrWhiteSpace(s) Then Return ""

        If IsMostlyNumeric(s) Then
            Return $"(numeric string) ""{s}"""
        ElseIf s.Length > 20 Then
            Return $"(text) ""{s.Substring(0, 20)}..."""
        Else
            Return $"(text) ""{s}"""
        End If
    End Function

    Private Function IsMostlyNumeric(s As String) As Boolean
        If String.IsNullOrEmpty(s) Then Return False

        Dim count As Integer = s.Count(Function(c) Char.IsDigit(c) OrElse c = "."c OrElse c = "-"c)
        Return count >= s.Length * 0.7
    End Function

    Private Function TryReadStringAtRva(pe As PeFileInfo,
                                    rva As UInteger,
                                    Optional maxLen As Integer = 256) As String

        If pe Is Nothing OrElse pe.FileBytes Is Nothing Then Return ""

        Dim offset As Integer = pe.RvaToOffset(rva)
        If offset < 0 OrElse offset >= pe.FileBytes.Length Then Return ""

        Dim sec = pe.FindSectionForRva(rva)
        If sec Is Nothing Then Return ""

        ' Skip high entropy (likely packed / binary junk)
        If sec.Entropy > 7.3 Then Return ""

        ' Skip code sections entirely
        If Not IsLikelyStringSection(sec) AndAlso sec.Entropy > 6.8 Then
            Return ""
        End If

        Dim asciiValue As String = ReadAsciiString(pe.FileBytes, offset, maxLen)
        If IsUsefulPrintableString(asciiValue) Then Return asciiValue

        Dim unicodeValue As String = ReadUnicodeString(pe.FileBytes, offset, maxLen)
        If IsUsefulPrintableString(unicodeValue) Then Return unicodeValue

        Return ""
    End Function

    Private Function IsLikelyStringSection(sec As SectionHeader) As Boolean
        If sec Is Nothing Then Return False

        Dim name = sec.Name.ToLowerInvariant()

        Return name.Contains(".rdata") OrElse
           name.Contains(".data") OrElse
           name.Contains(".idata") OrElse
           name.Contains(".rsrc")
    End Function

    Private Function ReadUnicodeString(data As Byte(),
                                   offset As Integer,
                                   Optional maxChars As Integer = 256) As String

        If data Is Nothing OrElse offset < 0 OrElse offset >= data.Length - 1 Then Return ""

        Dim sb As New StringBuilder()
        Dim pos As Integer = offset
        Dim charsRead As Integer = 0

        While pos + 1 < data.Length AndAlso charsRead < maxChars
            Dim ch As UShort = BitConverter.ToUInt16(data, pos)
            If ch = 0US Then Exit While

            Dim c As Char = ChrW(ch)

            ' stop on obviously non-text control chars
            If Char.IsControl(c) AndAlso c <> vbTab AndAlso c <> vbCr AndAlso c <> vbLf Then Exit While

            sb.Append(c)
            pos += 2
            charsRead += 1
        End While

        Return sb.ToString()
    End Function

    Private Function IsUsefulPrintableString(value As String) As Boolean
        If String.IsNullOrWhiteSpace(value) Then Return False
        If value.Length < 4 Then Return False

        Dim printableCount As Integer = 0
        Dim weirdCount As Integer = 0

        For Each ch As Char In value
            If Char.IsControl(ch) Then Continue For

            printableCount += 1

            ' Reject high Unicode garbage
            If AscW(ch) > &H3000 Then
                weirdCount += 1
            End If
        Next

        If printableCount < 4 Then Return False

        Dim ratio As Double = printableCount / CDbl(value.Length)
        Dim weirdRatio As Double = weirdCount / CDbl(Math.Max(1, printableCount))

        Return ratio >= 0.85 AndAlso weirdRatio < 0.3
    End Function

    Public Function DisassembleFunctionAtRva(
    pe As PeFileInfo,
    funcRva As ULong,
    Optional maxInstructions As Integer = 1000,
    Optional debugAction As Action(Of String) = Nothing,
    Optional followTerminalJump As Boolean = True
) As List(Of DisassembledInstruction)

        Dim visited As New HashSet(Of ULong)()

        Return DisassembleFunctionAtRvaInternal(
        pe:=pe,
        funcRva:=funcRva,
        maxInstructions:=maxInstructions,
        debugAction:=debugAction,
        followTerminalJump:=followTerminalJump,
        visited:=visited
    )

    End Function

    Private Function DisassembleFunctionAtRvaInternal(
    pe As PeFileInfo,
    funcRva As ULong,
    maxInstructions As Integer,
    debugAction As Action(Of String),
    followTerminalJump As Boolean,
    visited As HashSet(Of ULong)
) As List(Of DisassembledInstruction)

        Dim result As New List(Of DisassembledInstruction)()

        If pe Is Nothing OrElse Not pe.IsValidPe Then
            AppUtils.DebugLog("Disassemble", "DisassembleFunctionAtRva:invalid PE.", debugAction)
            Return result
        End If

        If visited.Contains(funcRva) Then
            AppUtils.DebugLog("Disassemble", $"DisassembleFunctionAtRva:already visited RVA 0x{funcRva:X}, stopping recursion.", debugAction)
            Return result
        End If

        visited.Add(funcRva)

        ' Find section containing RVA
        Dim section = pe.Sections.FirstOrDefault(Function(s)
                                                     Dim startAddr = CULng(s.VirtualAddress)
                                                     Dim virtualLen = CULng(If(s.VirtualSize <> 0UI, s.VirtualSize, s.SizeOfRawData))
                                                     Dim endAddr = startAddr + virtualLen
                                                     Return funcRva >= startAddr AndAlso funcRva < endAddr
                                                 End Function)

        If section Is Nothing Then
            AppUtils.DebugLog("Disassemble", $"RVA 0x{funcRva:X} not found in any section.", debugAction)
            Return result
        End If

        Dim sectionBytes = pe.GetSectionBytes(section)
        If sectionBytes Is Nothing OrElse sectionBytes.Length = 0 Then
            AppUtils.DebugLog("Disassemble", "Section has no readable data.", debugAction)
            Return result
        End If

        Dim sectionBase As ULong = CULng(section.VirtualAddress)
        If funcRva < sectionBase Then
            AppUtils.DebugLog("Disassemble", "Function RVA is below section base.", debugAction)
            Return result
        End If

        Dim offsetInSection As Long = CLng(funcRva) - CLng(sectionBase)
        If offsetInSection < 0 OrElse offsetInSection > Integer.MaxValue Then
            AppUtils.DebugLog("Disassemble", "Invalid section offset.", debugAction)
            Return result
        End If

        If offsetInSection >= sectionBytes.Length Then
            AppUtils.DebugLog("Disassemble", "Function outside section.", debugAction)
            Return result
        End If

        Dim offsetInt As Integer = CInt(offsetInSection)

        Dim remaining As Integer = sectionBytes.Length - offsetInt
        If remaining <= 0 Then Return result

        Dim slice(remaining - 1) As Byte
        Array.Copy(sectionBytes, offsetInt, slice, 0, remaining)

        Dim bitness As Integer = If(pe.IsPe32Plus, 64, 32)
        Dim actualFileOffset As Long = CLng(section.PointerToRawData) + offsetInSection

        Dim stubBody = DisassembleBytes(
        code:=slice,
        startRva:=funcRva,
        bitness:=bitness,
        fileOffset:=actualFileOffset,
        maxInstructions:=maxInstructions,
        debugAction:=debugAction,
        pe:=pe,
        stopAtFunctionBoundary:=True,
        currentSection:=section
    )

        If stubBody Is Nothing OrElse stubBody.Count = 0 Then
            Return result
        End If

        result.AddRange(stubBody)

        ' Mark every individual instruction address in this sweep as visited —
        ' not just funcRva. Without this, a branch target that lands in the
        ' MIDDLE of a block we already swept (rather than exactly at a prior
        ' funcRva) looks "unvisited" and gets re-disassembled from scratch,
        ' which can cascade into large duplicated regions of output.
        For Each d In stubBody
            visited.Add(d.RVA)
        Next

        ' ---------------------------------------------------------
        ' Optional: auto-follow tiny wrapper JMP to real function
        ' ---------------------------------------------------------
        If followTerminalJump Then
            Dim lastInstr = stubBody(stubBody.Count - 1)

            If stubBody.Count <= 4 AndAlso
           lastInstr.Mnemonic.Equals("jmp", StringComparison.OrdinalIgnoreCase) Then

                Dim jumpTargetRva As ULong = lastInstr.TargetRva

                ' TargetRva is 0 for indirect/register jumps (no direct near target),
                ' and is already set correctly for all direct near jumps by DisassembleBytes.
                ' Also skip if the target is already covered by a previous sweep —
                ' otherwise a thunk that happens to redirect back into code we've
                ' already disassembled gets re-swept from scratch. And skip if the
                ' target doesn't even fit in a UInteger — Iced computes near-branch
                ' targets with unsigned 64-bit arithmetic, so a backward branch whose
                ' displacement magnitude exceeds the current RVA wraps around into a
                ' huge garbage value instead of going negative; that's not a real RVA.
                Dim jumpTargetRvaU32 As UInteger
                If jumpTargetRva <> 0UL AndAlso Not visited.Contains(jumpTargetRva) AndAlso
               TryNarrowRvaToUInt32(jumpTargetRva, jumpTargetRvaU32) Then

                    Dim targetSection = pe.FindSectionForRva(jumpTargetRvaU32)
                    If targetSection IsNot Nothing Then

                        Dim remainingBudget As Integer
                        If maxInstructions = -1 Then
                            remainingBudget = -1
                        Else
                            remainingBudget = Math.Max(0, maxInstructions - stubBody.Count)
                        End If

                        If remainingBudget <> 0 Then
                            result.Add(CreateDisassemblySeparator(
                            $"---- followed wrapper jump to 0x{jumpTargetRva:X} ----"
                        ))

                            Dim followedBody = DisassembleFunctionAtRvaInternal(
                            pe:=pe,
                            funcRva:=jumpTargetRva,
                            maxInstructions:=remainingBudget,
                            debugAction:=debugAction,
                            followTerminalJump:=followTerminalJump,
                            visited:=visited
                        )

                            If followedBody IsNot Nothing AndAlso followedBody.Count > 0 Then
                                result.AddRange(followedBody)
                            End If
                        End If
                    End If
                End If
            End If
        End If

        ' ---------------------------------------------------------
        ' Also follow any direct jmp/Jcc target reached inside this
        ' block that points OUTSIDE the range we've disassembled so far.
        '
        ' A plain linear sweep only ever decodes the FALL-THROUGH side of
        ' a conditional branch (and stops dead at the first RET it meets).
        ' That means the "taken" side of a Jcc — e.g. a guard-clause check
        ' that jumps over the real function body — is never visited, even
        ' though its address is sitting right there in TargetRva/the grid's
        ' "Target RVA" column. The same gap applies to an interior
        ' unconditional JMP that isn't the short leading wrapper-thunk case
        ' already handled above (e.g. a jump to a compiler-split cold/hot
        ' continuation block).
        '
        ' This pass closes that gap: for every branch in THIS sweep whose
        ' target hasn't already been emitted anywhere in the call tree,
        ' recursively disassemble starting at that target and splice the
        ' result in, clearly labeled with where it came from. `visited` is
        ' shared by reference across every recursive call and — since the
        ' block above now adds every individual instruction RVA to it, not
        ' just sweep-start addresses — a target that lands mid-way through
        ' a block we (or a sibling call) already swept is correctly seen
        ' as already covered instead of being re-disassembled from scratch.
        ' ---------------------------------------------------------
        If followTerminalJump Then
            For Each branchInstr In stubBody.ToList()
                If Not IsJumpInstruction(branchInstr.Mnemonic) Then Continue For
                If branchInstr.TargetRva = 0UL Then Continue For
                If visited.Contains(branchInstr.TargetRva) Then Continue For

                ' Iced computes near-branch targets with unsigned 64-bit
                ' arithmetic (decoder IP + sign-extended displacement). A
                ' backward branch whose displacement magnitude exceeds the
                ' current RVA underflows past zero and wraps around into a
                ' huge garbage ULong instead of going negative — nowhere
                ' close to a real RVA, but enough to overflow CUInt(). Skip
                ' it rather than crash; it was never a followable target.
                Dim branchTargetRvaU32 As UInteger
                If Not TryNarrowRvaToUInt32(branchInstr.TargetRva, branchTargetRvaU32) Then
                    AppUtils.DebugLog("Disassemble",
                $"Skipping branch follow: target 0x{branchInstr.TargetRva:X} from {branchInstr.Mnemonic} at RVA 0x{branchInstr.RVA:X} doesn't fit in a 32-bit RVA — treating as not a real target.",
                debugAction)
                    Continue For
                End If

                Dim branchTargetSection = pe.FindSectionForRva(branchTargetRvaU32)
                If branchTargetSection Is Nothing Then Continue For

                Dim remainingBudget As Integer
                If maxInstructions = -1 Then
                    remainingBudget = -1
                Else
                    remainingBudget = Math.Max(0, maxInstructions - result.Count)
                End If
                If remainingBudget = 0 Then Exit For

                result.Add(CreateDisassemblySeparator(
                $"---- followed {branchInstr.Mnemonic} target to 0x{branchInstr.TargetRva:X} ----"
            ))

                Dim branchBody = DisassembleFunctionAtRvaInternal(
                pe:=pe,
                funcRva:=branchInstr.TargetRva,
                maxInstructions:=remainingBudget,
                debugAction:=debugAction,
                followTerminalJump:=followTerminalJump,
                visited:=visited
            )

                If branchBody IsNot Nothing AndAlso branchBody.Count > 0 Then
                    result.AddRange(branchBody)
                End If
            Next
        End If

        Return result

    End Function

    Public Function CreateDisassemblySeparator(text As String) As DisassembledInstruction
        Return New DisassembledInstruction With {
        .RVA = 0UL,
        .Offset = -1,
        .Bytes = "",
        .Mnemonic = "",
        .Operands = "",
        .Text = text
    }
    End Function

    ' =========================================================
    ' Cached-instruction call-graph walk
    '
    ' When the caller already has a complete, already-resolved linear
    ' disassembly of the section a candidate function lives in (e.g. the
    ' whole-.text sweep done by DisassembleDotText before it builds the
    ' graph), these three functions replay the exact same function-boundary
    ' stop rules and follow-up passes as DisassembleFunctionAtRvaInternal,
    ' but by walking an index into the already-decoded list instead of
    ' decoding anything — so a node already covered by the cache costs
    ' array lookups, not a full Iced decode + resolve pass. Anything not
    ' covered by the cache (different section, or a byte offset that wasn't
    ' a decoded instruction boundary in it) transparently falls back to a
    ' fresh decode, so correctness doesn't depend on the cache being
    ' complete.
    ' =========================================================

    ' Entry point for one call-graph node: fresh `visited` set per node,
    ' mirroring DisassembleFunctionAtRva's own wrapper.
    Private Function WalkFunctionAtRvaCached(
        pe As PeFileInfo,
        instrs As List(Of DisassembledInstruction),
        rvaIndex As Dictionary(Of ULong, Integer),
        funcRva As ULong,
        maxInstructions As Integer,
        debugAction As Action(Of String)
    ) As List(Of DisassembledInstruction)

        Dim visited As New HashSet(Of ULong)()
        Return WalkFunctionOrFallback(
            pe, instrs, rvaIndex, funcRva, maxInstructions, debugAction, True, visited)
    End Function

    ' Tries the cache; on a miss, falls back to a fresh decode for just that
    ' one spot. `visited` is shared either way, so a target already covered
    ' by a prior cached or fallback sweep is still correctly skipped.
    Private Function WalkFunctionOrFallback(
        pe As PeFileInfo,
        instrs As List(Of DisassembledInstruction),
        rvaIndex As Dictionary(Of ULong, Integer),
        funcRva As ULong,
        maxInstructions As Integer,
        debugAction As Action(Of String),
        followTerminalJump As Boolean,
        visited As HashSet(Of ULong)
    ) As List(Of DisassembledInstruction)

        Dim cached = WalkFunctionFromCacheInternal(
            pe, instrs, rvaIndex, funcRva, maxInstructions, debugAction, followTerminalJump, visited)

        If cached IsNot Nothing Then Return cached

        Return DisassembleFunctionAtRvaInternal(
            pe, funcRva, maxInstructions, debugAction, followTerminalJump, visited)
    End Function

    ' Returns Nothing (not an empty list) specifically to mean "cache miss —
    ' funcRva isn't a decoded-instruction-start RVA in this cache", so the
    ' caller can tell that apart from "visited already / legitimately empty"
    ' and fall back correctly instead of silently dropping the node.
    Private Function WalkFunctionFromCacheInternal(
        pe As PeFileInfo,
        instrs As List(Of DisassembledInstruction),
        rvaIndex As Dictionary(Of ULong, Integer),
        funcRva As ULong,
        maxInstructions As Integer,
        debugAction As Action(Of String),
        followTerminalJump As Boolean,
        visited As HashSet(Of ULong)
    ) As List(Of DisassembledInstruction)

        If visited.Contains(funcRva) Then
            AppUtils.DebugLog("Disassemble", $"WalkFunctionFromCache:already visited RVA 0x{funcRva:X}, stopping recursion.", debugAction)
            Return New List(Of DisassembledInstruction)()
        End If

        Dim startIdx As Integer
        If Not rvaIndex.TryGetValue(funcRva, startIdx) Then
            Return Nothing ' cache miss — caller falls back to a fresh decode
        End If

        visited.Add(funcRva)

        Dim result As New List(Of DisassembledInstruction)()
        Dim consecutiveInt3Count As Integer = 0
        Dim idx As Integer = startIdx
        Dim count As Integer = 0

        ' Replays the same four function-boundary stop rules as
        ' DisassembleBytes(stopAtFunctionBoundary:=True), against instructions
        ' that are already decoded and resolved rather than live bytes.
        Do While idx < instrs.Count AndAlso (maxInstructions = -1 OrElse count < maxInstructions)

            Dim di = instrs(idx)
            result.Add(di)
            visited.Add(di.RVA)
            idx += 1
            count += 1

            Dim isCall As Boolean = di.Mnemonic.Equals("call", StringComparison.OrdinalIgnoreCase)
            Dim isJmp As Boolean = di.Mnemonic.Equals("jmp", StringComparison.OrdinalIgnoreCase)

            ' Rule 0: stop after a known noreturn call. The original sweep
            ' already appended "; noreturn" to Operands for these, so there's
            ' nothing to re-resolve.
            If isCall AndAlso di.Operands IsNot Nothing AndAlso di.Operands.Contains("noreturn") Then
                Exit Do
            End If

            ' Rule 1: stop at RET
            If di.Mnemonic.Equals("ret", StringComparison.OrdinalIgnoreCase) Then
                Exit Do
            End If

            ' Rule 2: stop at 3 consecutive INT3s (padding), stripping them
            ' from the output exactly as the live-decode path does.
            If di.Mnemonic.Equals("int3", StringComparison.OrdinalIgnoreCase) Then
                consecutiveInt3Count += 1
                If consecutiveInt3Count >= 3 Then
                    If result.Count >= 3 Then
                        result.RemoveAt(result.Count - 1)
                        result.RemoveAt(result.Count - 1)
                        result.RemoveAt(result.Count - 1)
                    End If
                    Exit Do
                End If
            Else
                consecutiveInt3Count = 0
            End If

            ' Rule 3: stop at any unconditional JMP — it never falls through
            If isJmp Then
                Exit Do
            End If

        Loop

        If result.Count = 0 Then Return result

        ' ---------------------------------------------------------
        ' Auto-follow tiny wrapper JMP to the real function — same shape as
        ' DisassembleFunctionAtRvaInternal's terminal-jump follow.
        ' ---------------------------------------------------------
        If followTerminalJump Then
            Dim lastInstr = result(result.Count - 1)

            If result.Count <= 4 AndAlso
               lastInstr.Mnemonic.Equals("jmp", StringComparison.OrdinalIgnoreCase) Then

                Dim jumpTargetRva As ULong = lastInstr.TargetRva
                Dim jumpTargetRvaU32 As UInteger

                If jumpTargetRva <> 0UL AndAlso Not visited.Contains(jumpTargetRva) AndAlso
                   TryNarrowRvaToUInt32(jumpTargetRva, jumpTargetRvaU32) Then

                    Dim targetSection = pe.FindSectionForRva(jumpTargetRvaU32)
                    If targetSection IsNot Nothing Then

                        Dim remainingBudget As Integer
                        If maxInstructions = -1 Then
                            remainingBudget = -1
                        Else
                            remainingBudget = Math.Max(0, maxInstructions - result.Count)
                        End If

                        If remainingBudget <> 0 Then
                            result.Add(CreateDisassemblySeparator(
                                $"---- followed wrapper jump to 0x{jumpTargetRva:X} ----"))

                            Dim followedBody = WalkFunctionOrFallback(
                                pe, instrs, rvaIndex, jumpTargetRva, remainingBudget,
                                debugAction, followTerminalJump, visited)

                            If followedBody IsNot Nothing AndAlso followedBody.Count > 0 Then
                                result.AddRange(followedBody)
                            End If
                        End If
                    End If
                End If
            End If
        End If

        ' ---------------------------------------------------------
        ' Follow any direct jmp/Jcc target reached inside this block that
        ' lands outside what's been visited so far — same shape as the
        ' "close the gap" pass in DisassembleFunctionAtRvaInternal.
        ' ---------------------------------------------------------
        If followTerminalJump Then
            For Each branchInstr In result.ToList()
                If Not IsJumpInstruction(branchInstr.Mnemonic) Then Continue For
                If branchInstr.TargetRva = 0UL Then Continue For
                If visited.Contains(branchInstr.TargetRva) Then Continue For

                Dim branchTargetRvaU32 As UInteger
                If Not TryNarrowRvaToUInt32(branchInstr.TargetRva, branchTargetRvaU32) Then
                    Continue For
                End If

                Dim branchTargetSection = pe.FindSectionForRva(branchTargetRvaU32)
                If branchTargetSection Is Nothing Then Continue For

                Dim remainingBudget As Integer
                If maxInstructions = -1 Then
                    remainingBudget = -1
                Else
                    remainingBudget = Math.Max(0, maxInstructions - result.Count)
                End If
                If remainingBudget = 0 Then Exit For

                result.Add(CreateDisassemblySeparator(
                    $"---- followed {branchInstr.Mnemonic} target to 0x{branchInstr.TargetRva:X} ----"))

                Dim branchBody = WalkFunctionOrFallback(
                    pe, instrs, rvaIndex, branchInstr.TargetRva, remainingBudget,
                    debugAction, followTerminalJump, visited)

                If branchBody IsNot Nothing AndAlso branchBody.Count > 0 Then
                    result.AddRange(branchBody)
                End If
            Next
        End If

        Return result
    End Function

    Public Function ExtractRvaFromOperand(op As String) As String
        If String.IsNullOrWhiteSpace(op) Then Return ""

        ' Strip inline comment ("; noreturn", "; (text) ...", etc.)
        Dim clean = op.Split(";"c)(0).Trim()

        ' 1) Symbolic label produced by Fix 5: "sub_XXXX" or "entry_XXXX"
        '    These come from GetFunctionDisplayName and are the common case
        '    for internal branch targets now that we emit labels.
        Dim symMatch = System.Text.RegularExpressions.Regex.Match(
            clean,
            "^(?:sub|entry)_([0-9A-Fa-f]+)$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase)

        If symMatch.Success Then
            Return "0x" & symMatch.Groups(1).Value.ToUpper()
        End If

        ' 2) Explicit numeric address: "0x1234ABCD", "1234ABCDh", or plain "1234ABCD".
        '    Require at least 2 hex digits so a stray single hex char (e.g. the 'b'
        '    inside "sub_") can never be mistaken for an RVA.
        Dim numMatch = System.Text.RegularExpressions.Regex.Match(
            clean,
            "(?:^|(?<=\s))(?:0x)?([0-9A-Fa-f]{2,})h?(?:$|(?=\s))",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase)

        If numMatch.Success Then
            Return "0x" & numMatch.Groups(1).Value.ToUpper()
        End If

        Return ""
    End Function

    Public Function IsJumpInstruction(mnemonic As String) As Boolean
        If String.IsNullOrWhiteSpace(mnemonic) Then Return False

        mnemonic = mnemonic.ToLowerInvariant()

        Return mnemonic = "jmp" OrElse
               mnemonic.StartsWith("j") ' je, jne, jl, jge, etc.
    End Function

    Private Function IsExecutableRva(pe As PeFileInfo, rva As ULong) As Boolean
        If pe Is Nothing Then Return False
        If rva > UInteger.MaxValue Then Return False

        Dim sec = pe.FindSectionForRva(CUInt(rva))
        If sec Is Nothing Then Return False

        ' IMAGE_SCN_MEM_EXECUTE = 0x20000000
        Return (sec.Characteristics And &H20000000UI) <> 0UI
    End Function

    Private Function NormalizeCallOperand(op As String) As String
        If String.IsNullOrWhiteSpace(op) Then Return ""

        Dim clean = op
        Dim semiIndex As Integer = clean.IndexOf(";"c)
        If semiIndex >= 0 Then
            clean = clean.Substring(0, semiIndex)
        End If

        Return clean.Trim()
    End Function

    Private Function TryExtractExternalCallTargetName(operand As String,
                                                      ByRef targetName As String) As Boolean
        targetName = ""

        If String.IsNullOrWhiteSpace(operand) Then Return False

        Dim clean As String = NormalizeCallOperand(operand)

        ' Resolved imports/API names typically contain !
        If clean.Contains("!"c) Then
            targetName = clean
            Return True
        End If

        ' Reject all symbolic labels produced internally by GetFunctionDisplayName /
        ' ResolveIatByRva so they are never mistaken for external call targets:
        '   sub_XXXX   — internal non-exported function
        '   entry_XXXX — module entry point
        '   ord_N      — ordinal-only export (internal) or ordinal-only import
        For Each prefix As String In {"sub_", "entry_", "ord_"}
            If clean.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) Then
                Return False
            End If
        Next

        ' Pure numeric address — also not an external name
        Dim m = System.Text.RegularExpressions.Regex.Match(
            clean,
            "^(?:0x)?[0-9A-Fa-f]+h?$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase)

        If m.Success Then Return False

        ' Anything else (bare API name, DLL!Func already handled above via !) is external
        targetName = clean
        Return True
    End Function

    Private Function GetFunctionDisplayName(pe As PeFileInfo, rva As ULong) As String
        If pe Is Nothing Then Return $"sub_{rva:X}"

        ' Exported name first
        Dim exportHit As ExportedFunction = Nothing
        If pe.GetExportRvaIndex().TryGetValue(rva, exportHit) Then
            If Not String.IsNullOrWhiteSpace(exportHit.Name) Then
                Return exportHit.Name
            End If
            Return $"ord_{exportHit.Ordinal}"
        End If

        If rva = pe.OptionalHeader.AddressOfEntryPoint Then
            Return $"entry_{rva:X}"
        End If

        Return $"sub_{rva:X}"
    End Function

    Public Function FindFunctionCandidates(pe As PeFileInfo,
                                       Optional debugAction As Action(Of String) = Nothing,
                                       Optional scanTextForCalls As Boolean = True,
                                       Optional maxTextInstructions As Integer = -1,
                                       Optional maxCandidateCount As Integer = 5000) As SortedSet(Of ULong)

        Dim candidates As New SortedSet(Of ULong)()

        If pe Is Nothing OrElse Not pe.IsValidPe Then
            Return candidates
        End If

        Dim TryAddCandidate As Action(Of ULong) =
        Sub(rva As ULong)
            If candidates.Count >= maxCandidateCount Then Exit Sub
            If Not IsReadableExecutableRva(pe, rva) Then Exit Sub

            ' When a .text section exists, only accept candidates that live in
            ' *some* recognised executable section (not just .text) so that
            ' helpers in .textbss / .code / compiler-generated sections are not
            ' silently dropped.  The IsReadableExecutableRva check above already
            ' ensures the section has IMAGE_SCN_MEM_EXECUTE set.
            Dim sec = pe.FindSectionForRva(CUInt(rva))
            If sec Is Nothing Then Exit Sub

            candidates.Add(rva)
        End Sub

        ' 1) Entry point
        If pe.OptionalHeader.AddressOfEntryPoint <> 0UI Then
            TryAddCandidate(pe.OptionalHeader.AddressOfEntryPoint)
        End If

        ' 2) Exports
        If pe.ExportDirectory IsNot Nothing AndAlso pe.ExportDirectory.Functions IsNot Nothing Then
            For Each fn In pe.ExportDirectory.Functions
                If fn Is Nothing Then Continue For
                If fn.FunctionRva <> 0UI Then
                    TryAddCandidate(fn.FunctionRva)
                    If candidates.Count >= maxCandidateCount Then Exit For
                End If
            Next
        End If

        ' 3) Runtime functions (.pdata) — excellent seeds on x64
        If pe.RuntimeFunctions IsNot Nothing Then
            For Each rf In pe.RuntimeFunctions
                If rf Is Nothing Then Continue For
                If rf.BeginAddress <> 0UI Then
                    TryAddCandidate(rf.BeginAddress)
                    If candidates.Count >= maxCandidateCount Then Exit For
                End If
            Next
        End If

        ' 4) Heuristic scan of the primary code section to discover internal call
        ' targets.  Uses PickCodeSectionName so packed/renamed binaries (UPX etc.)
        ' still get scanned via their entry-point section instead of silently
        ' skipping this seed source.
        If scanTextForCalls AndAlso candidates.Count < maxCandidateCount Then

            Dim codeSectionName As String = PickCodeSectionName(pe)
            Dim textInstrs As List(Of DisassembledInstruction) =
                If(codeSectionName Is Nothing,
                   New List(Of DisassembledInstruction)(),
                   DisassembleSection(pe, codeSectionName, maxTextInstructions, debugAction))

            For Each di In textInstrs
                If di.Offset = -1 Then Continue For

                If di.Mnemonic.Equals("call", StringComparison.OrdinalIgnoreCase) Then
                    ' Use the pre-computed TargetRva — reliable for all direct near calls
                    ' regardless of how the display label is formatted.
                    If di.TargetRva <> 0UL Then
                        TryAddCandidate(di.TargetRva)
                        If candidates.Count >= maxCandidateCount Then Exit For
                    End If
                End If
            Next
        End If

        AppUtils.DebugLog("PE", $"FindFunctionCandidates:discovered {candidates.Count} candidate function(s).", debugAction)
        Return candidates
    End Function

    Public Function BuildModuleCallGraph(pe As PeFileInfo,
                                     Optional debugAction As Action(Of String) = Nothing,
                                     Optional startRva As ULong? = Nothing,
                                     Optional maxPerFunctionInstructions As Integer = 1000,
                                     Optional maxNodes As Integer = 5000,
                                     Optional scanTextForSeeds As Boolean = True,
                                     Optional cachedInstrs As List(Of DisassembledInstruction) = Nothing) As ModuleCallGraph

        Dim graph As New ModuleCallGraph()

        If pe Is Nothing OrElse Not pe.IsValidPe Then
            Return graph
        End If

        ' When the caller already has a full linear disassembly covering the
        ' relevant section (e.g. the whole-.text sweep in DisassembleDotText),
        ' reuse it instead of re-decoding and re-resolving every candidate
        ' function from scratch. Every field on these instructions — Mnemonic,
        ' Operands (including the "; noreturn" suffix), TargetRva — was already
        ' computed once during that sweep, so walking a function here becomes
        ' array indexing instead of a fresh Iced decode plus branch/import
        ' resolution per instruction. Building this index is a single O(n)
        ' pass done once, not once per function.
        Dim cachedRvaIndex As Dictionary(Of ULong, Integer) = Nothing
        If cachedInstrs IsNot Nothing AndAlso cachedInstrs.Count > 0 Then
            cachedRvaIndex = New Dictionary(Of ULong, Integer)()
            For i As Integer = 0 To cachedInstrs.Count - 1
                Dim d = cachedInstrs(i)
                If d.Offset = -1 Then Continue For
                If Not cachedRvaIndex.ContainsKey(d.RVA) Then
                    cachedRvaIndex(d.RVA) = i
                End If
            Next
            AppUtils.DebugLog("CallGraph",
                $"reusing {cachedInstrs.Count} cached instruction(s) ({cachedRvaIndex.Count} unique RVA(s)) instead of re-disassembling per function.",
                debugAction)
        End If

        Dim discovered As New HashSet(Of ULong)()
        Dim processed As New HashSet(Of ULong)()
        Dim inbound As New HashSet(Of ULong)()
        Dim pending As New Queue(Of ULong)()

        ' Seed set
        Dim seeds As SortedSet(Of ULong)

        If startRva.HasValue Then
            seeds = New SortedSet(Of ULong) From {startRva.Value}
        Else
            seeds = FindFunctionCandidates(pe, debugAction, scanTextForSeeds, -1)
        End If

        For Each rva In seeds
            If Not discovered.Contains(rva) Then
                discovered.Add(rva)
                pending.Enqueue(rva)
            End If
        Next

        While pending.Count > 0
            ' -1 means unbounded, matching the maxInstructions=-1 convention
            ' used everywhere else in this module. Without this check,
            ' graph.Nodes.Count (starting at 0) is always >= -1, so the loop
            ' exited before processing a single node — every call graph built
            ' with maxNodes:=-1 (e.g. FunctionMenu_Disassemble's single-function
            ' view) came back completely empty.
            If maxNodes <> -1 AndAlso graph.Nodes.Count >= maxNodes Then Exit While

            Dim funcRva As ULong = pending.Dequeue()

            If processed.Contains(funcRva) Then Continue While
            processed.Add(funcRva)

            Dim nodeInstrs As List(Of DisassembledInstruction)

            If cachedRvaIndex IsNot Nothing Then
                nodeInstrs = WalkFunctionAtRvaCached(
                    pe, cachedInstrs, cachedRvaIndex, funcRva,
                    maxPerFunctionInstructions, debugAction)
            Else
                nodeInstrs = DisassembleFunctionAtRva(
                    pe,
                    funcRva,
                    maxPerFunctionInstructions,
                    debugAction,
                    True)
            End If

            If nodeInstrs Is Nothing OrElse nodeInstrs.Count = 0 Then
                Continue While
            End If

            Dim node As CallGraphNodeEx = Nothing

            If Not graph.Nodes.TryGetValue(funcRva, node) Then
                node = New CallGraphNodeEx With {
                    .RVA = funcRva,
                    .Name = GetFunctionDisplayName(pe, funcRva)
                }
                graph.Nodes(funcRva) = node
            End If

            For Each di In nodeInstrs

                If di.Offset = -1 Then Continue For

                If di.Mnemonic.Equals("call", StringComparison.OrdinalIgnoreCase) Then

                    ' Direct near call: TargetRva is set by DisassembleBytes from the
                    ' raw Iced instruction and is always correct regardless of how the
                    ' display label in Operands is formatted (named export, sub_XXXX,
                    ' ord_N, entry_XXXX, etc.).  Use it directly so named exports like
                    ' "DllMain" are correctly classified as internal, not external.
                    If di.TargetRva <> 0UL Then

                        If di.TargetRva <> funcRva AndAlso IsExecutableRva(pe, di.TargetRva) Then
                            node.AddInternalCallee(di.TargetRva)
                            inbound.Add(di.TargetRva)

                            If Not discovered.Contains(di.TargetRva) Then
                                discovered.Add(di.TargetRva)
                                pending.Enqueue(di.TargetRva)
                            End If
                        End If

                        Continue For
                    End If

                    ' TargetRva = 0 means the call is indirect (register/memory) or
                    ' cross-section — resolve the display label for external API names.
                    ' Only accept operands that contain "!" (resolved import format) to
                    ' avoid adding raw register names ("rax") or memory expressions
                    ' ("qword [rip+1234h]") as phantom external callees.
                    Dim externalName As String = ""
                    If TryExtractExternalCallTargetName(di.Operands, externalName) Then
                        If Not String.IsNullOrWhiteSpace(externalName) AndAlso
                           externalName.Contains("!"c) Then
                            node.AddExternalCallee(externalName, graph)
                        End If
                    End If

                End If
            Next
        End While

        ' Determine roots
        If startRva.HasValue Then
            graph.RootFunctions.Add(startRva.Value)
        Else
            For Each kvp In graph.Nodes
                If Not inbound.Contains(kvp.Key) Then
                    graph.RootFunctions.Add(kvp.Key)
                End If
            Next

            ' fallback if everything has inbound edges (cycles / dense graph)
            If graph.RootFunctions.Count = 0 Then
                For Each kvp In graph.Nodes
                    graph.RootFunctions.Add(kvp.Key)
                Next
            End If
        End If

        ' Freeze the graph: externalize the shared name table, convert each
        ' node's edge builders into sorted immutable arrays, wire up every
        ' node's ParentGraph back-reference.  Must happen before Return so
        ' downstream consumers see the compact layout, not the half-built
        ' HashSet state.
        graph.Compact()

        AppUtils.DebugLog("CallGraph",
            $"built graph with {graph.Nodes.Count} function node(s), {graph.ExternalNames.Length} distinct external callee name(s).",
            debugAction)

        Return graph
    End Function

    Private Function IsReadableExecutableRva(pe As PeFileInfo, rva As ULong) As Boolean
        If pe Is Nothing Then Return False
        If rva > UInteger.MaxValue Then Return False

        Dim off As Integer = pe.RvaToOffset(CUInt(rva))
        If off < 0 Then Return False

        Dim sec = pe.FindSectionForRva(CUInt(rva))
        If sec Is Nothing Then Return False

        ' Must be executable
        If (sec.Characteristics And &H20000000UI) = 0UI Then Return False

        ' Must be inside raw bytes actually available
        Dim secStart As ULong = sec.VirtualAddress
        Dim rawLen As ULong = sec.SizeOfRawData
        If rawLen = 0UI Then Return False

        Return rva >= secStart AndAlso rva < (secStart + rawLen)
    End Function

    ' =========================================================
    ' String extraction
    ' =========================================================

    ' Sentinel used as the Optional default for the maxStrings parameter —
    ' VB.NET requires that default to be a compile-time constant, so the
    ' live cap can't be read directly off AppSettings here.  When a caller
    ' leaves maxStrings at this value, the extractor resolves it against
    ' AppSettings.MaxStrings (user-configurable via Includes\settings.json,
    ' key `max_strings`; built-in default is 250 000).  Any explicit value
    ' a caller passes wins — 0 or negative means "no limit", positive is
    ' used verbatim.  Integer.MinValue is used because 0 and negative are
    ' already meaningful inputs.
    Public Const UseConfiguredMaxStrings As Integer = Integer.MinValue

    ' A single printable string found inside a binary file.
    Public Class StringEntry
        ' File offset (raw byte position) where the string begins.
        Public Property Offset As Long
        ' The string value.
        Public Property Value As String = ""
        ' Encoding used: "ASCII" or "Unicode".
        Public Property Encoding As String = ""
        ' PE section the string lives in, e.g. ".rdata". Empty for non-PE or header region.
        Public Property Section As String = ""
    End Class

    Public Class StringExtractionResult
        Public Property FilePath As String = ""
        Public Property Strings As New List(Of StringEntry)
        Public Property ErrorMessage As String = ""
        ' True when the scan stopped early because the maxStrings cap (see
        ' ExtractStrings) was reached. The Strings list is then a partial,
        ' not complete, result.
        Public Property Truncated As Boolean = False

        Public ReadOnly Property Success As Boolean
            Get
                Return String.IsNullOrWhiteSpace(ErrorMessage)
            End Get
        End Property
    End Class

    ' Resolve the sentinel UseConfiguredMaxStrings against the live
    ' AppSettings value; any other value is passed through verbatim so
    ' explicit caller overrides (including 0/negative = "no limit") win.
    Private Function ResolveMaxStrings(maxStrings As Integer) As Integer
        If maxStrings = UseConfiguredMaxStrings Then Return AppSettings.MaxStrings
        Return maxStrings
    End Function

    ' Extracts printable ASCII and UTF-16LE strings from an already-parsed
    ' Works directly on the in-memory byte array so
    ' no extra I/O is needed.
    ' maxStrings caps how many entries will be collected before the scan stops
    ' early (pass 0 or a negative number for no limit). Defaults to
    ' AppSettings.MaxStrings (user-configurable via settings.json; built-in
    ' 250 000) to protect callers from pathological files that contain an
    ' enormous number of matches. Check result.Truncated to see whether the
    ' cap was hit.
    Public Function ExtractStrings(pe As PeFileInfo,
                                   Optional minLength As Integer = 4,
                                   Optional debugAction As Action(Of String) = Nothing,
                                   Optional maxStrings As Integer = UseConfiguredMaxStrings) As StringExtractionResult

        Dim result As New StringExtractionResult()

        If pe Is Nothing Then
            result.ErrorMessage = "PeFileInfo argument is Nothing."
            Return result
        End If

        result.FilePath = pe.FilePath

        If pe.FileBytes Is Nothing OrElse pe.FileBytes.Length = 0 Then
            result.ErrorMessage = "PeFileInfo contains no file bytes."
            Return result
        End If

        Dim effectiveMax As Integer = ResolveMaxStrings(maxStrings)
        Try
            AppUtils.DebugLog("Strings", $"(PE):scanning {pe.FileBytes.Length} bytes, minLength={minLength}, maxStrings={effectiveMax}.", debugAction)
            result.Truncated = ScanBytesForStrings(pe.FileBytes, minLength, result.Strings, pe, effectiveMax)
            AppUtils.DebugLog("Strings", $"(PE):found {result.Strings.Count} string(s)." & If(result.Truncated, " (truncated at limit)", ""), debugAction)
        Catch ex As Exception
            result.ErrorMessage = $"ExtractStrings: {ex.Message}"
        End Try

        Return result
    End Function

    ' Extracts printable ASCII and UTF-16LE strings from any file on disk,
    ' without requiring it to be a valid PE.  Useful for arbitrary binaries,
    ' data files, firmware images, etc.
    ' maxStrings caps how many entries will be collected before the scan stops
    ' early (pass 0 or a negative number for no limit). Defaults to
    ' AppSettings.MaxStrings (user-configurable via settings.json; built-in
    ' 250 000) to protect callers from pathological files that contain an
    ' enormous number of matches. Check result.Truncated to see whether the
    ' cap was hit.
    Public Function ExtractStrings(filePath As String,
                                   Optional minLength As Integer = 4,
                                   Optional debugAction As Action(Of String) = Nothing,
                                   Optional maxStrings As Integer = UseConfiguredMaxStrings) As StringExtractionResult

        Dim result As New StringExtractionResult()
        result.FilePath = filePath

        Try
            If Not file.Exists(filePath) Then
                result.ErrorMessage = "File does not exist."
                Return result
            End If

            Dim data As Byte() = file.ReadAllBytes(filePath)
            Dim effectiveMax As Integer = ResolveMaxStrings(maxStrings)
            AppUtils.DebugLog("Strings", $"(path):loaded {data.Length} bytes from '{filePath}', minLength={minLength}, maxStrings={effectiveMax}.", debugAction)

            result.Truncated = ScanBytesForStrings(data, minLength, result.Strings, Nothing, effectiveMax)
            AppUtils.DebugLog("Strings", $"(path):found {result.Strings.Count} string(s)." & If(result.Truncated, " (truncated at limit)", ""), debugAction)

        Catch ex As Exception
            result.ErrorMessage = $"ExtractStrings: {ex.Message}"
        End Try

        Return result
    End Function

    ' Core scanner: walks <paramref name="data"/> once looking for ASCII and
    ' UTF-16LE runs of at least <paramref name="minLength"/> printable characters.
    ' When <paramref name="pe"/> is supplied the section name is annotated on
    ' each entry; pass Nothing for non-PE files.
    ' maxStrings caps how many entries will be added to <paramref name="results"/>;
    ' once that many have been collected, scanning stops immediately instead of
    ' continuing to walk the rest of the (possibly huge) buffer. Pass 0 or a
    ' negative value to disable the cap. Returns True if the cap was hit and the
    ' scan was stopped early (i.e. results may be incomplete).
    Private Function ScanBytesForStrings(data As Byte(),
                                    minLength As Integer,
                                    results As List(Of StringEntry),
                                    pe As PeFileInfo,
                                    Optional maxStrings As Integer = UseConfiguredMaxStrings) As Boolean

        ' Private helper — in-process callers pass an already-resolved cap,
        ' but honor the sentinel too so a future call path can rely on the
        ' same default without reaching for AppSettings first.
        If maxStrings = UseConfiguredMaxStrings Then maxStrings = AppSettings.MaxStrings

        If minLength < 1 Then minLength = 1
        Dim hasLimit As Boolean = maxStrings > 0
        Dim truncated As Boolean = False

        ' ── ASCII pass ──────────────────────────────────────────────────────────
        Dim sb As New StringBuilder(64)
        Dim runStart As Integer = -1

        Dim FlushAscii As Action =
            Sub()
                If sb.Length >= minLength Then
                    Dim entry As New StringEntry With {
                        .Offset = runStart,
                        .Value = sb.ToString(),
                        .Encoding = "ASCII",
                        .Section = GetSectionName(pe, runStart)
                    }
                    results.Add(entry)
                    If hasLimit AndAlso results.Count >= maxStrings Then truncated = True
                End If
                sb.Clear()
                runStart = -1
            End Sub

        For i As Integer = 0 To data.Length - 1
            If truncated Then Exit For
            Dim b As Byte = data(i)
            ' Printable ASCII: 0x20–0x7E, plus common whitespace (tab, CR, LF)
            If (b >= &H20 AndAlso b <= &H7E) OrElse b = 9 OrElse b = 13 OrElse b = 10 Then
                If runStart = -1 Then runStart = i
                sb.Append(ChrW(b))
            Else
                FlushAscii()
            End If
        Next
        If Not truncated Then FlushAscii()   ' flush any trailing run

        ' If the ASCII pass already hit the cap, skip the UTF-16LE pass entirely —
        ' there's no point walking the buffer twice more when the result is
        ' already as large as the caller wants.
        If truncated Then Return True

        ' ── UTF-16LE pass ───────────────────────────────────────────────────────
        ' Walk every 2-byte boundary that could start a UTF-16LE sequence.
        ' We try both even and odd starting offsets so no string is missed.
        For startMod As Integer = 0 To 1
            If truncated Then Exit For
            Dim wsb As New StringBuilder(64)
            Dim wRunStart As Integer = -1

            Dim FlushUnicode As Action =
                Sub()
                    If wsb.Length >= minLength Then
                        Dim entry As New StringEntry With {
                            .Offset = wRunStart,
                            .Value = wsb.ToString(),
                            .Encoding = "Unicode",
                            .Section = GetSectionName(pe, wRunStart)
                        }
                        results.Add(entry)
                        If hasLimit AndAlso results.Count >= maxStrings Then truncated = True
                    End If
                    wsb.Clear()
                    wRunStart = -1
                End Sub

            Dim i As Integer = startMod
            While i + 1 < data.Length
                If truncated Then Exit While
                Dim lo As Byte = data(i)
                Dim hi As Byte = data(i + 1)

                ' Valid UTF-16LE printable: high byte 0x00, low byte printable ASCII
                ' or common whitespace — identical criterion to ASCII pass above.
                If hi = 0 AndAlso ((lo >= &H20 AndAlso lo <= &H7E) OrElse lo = 9 OrElse lo = 13 OrElse lo = 10) Then
                    If wRunStart = -1 Then wRunStart = i
                    wsb.Append(ChrW(lo))
                    i += 2
                Else
                    FlushUnicode()
                    i += 1  ' slide by one byte so we catch strings at any alignment
                End If
            End While
            If Not truncated Then FlushUnicode()
        Next

        Return truncated
    End Function

    ' Returns the PE section name for a given raw file offset, or an
    ' empty string when the offset falls in the headers or no PE is available.</summary>
    Private Function GetSectionName(pe As PeFileInfo, fileOffset As Integer) As String
        If pe Is Nothing OrElse pe.Sections Is Nothing Then Return ""
        For Each sec In pe.Sections
            Dim start As Integer = CInt(sec.PointerToRawData)
            Dim [end] As Integer = start + CInt(sec.SizeOfRawData)
            If fileOffset >= start AndAlso fileOffset < [end] Then
                Return If(sec.Name, "")
            End If
        Next
        Return ""
    End Function

End Module
