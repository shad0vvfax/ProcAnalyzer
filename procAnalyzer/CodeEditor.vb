Option Strict Off
Option Infer On

Imports System.Drawing
Imports ScintillaNET

' Shared factory that returns a preconfigured ScintillaNET.Scintilla control
' set up as a read-only C-family code viewer.  DecompilerForm consumes it
' for its decompiled-C pane; anything else that wants a similarly-styled
' code viewer can too.
'
' Why a factory rather than a subclass:
'   * ScintillaNET's setup is all method calls on a Control instance —
'     there's no clean base-class hook, and inheritance would drag the
'     WinForms designer into every consumer with no upside.
'   * Both call sites just want "make me one" and then dock it into an
'     existing container.
'
' Keeping the styling minimal on purpose — a Notepad++-ish light theme
' that matches the previous white/black TextBox look but adds keyword
' color, folding, line numbers, and (crucially) the ability to display
' many-MB text without freezing the UI.
Public Module CodeEditor

    ' Primary keywords — control-flow / modifiers / declarations.
    ' Covers both C/C++ (what the Snippet tab and other native viewers
    ' show) AND C# (what the .NET decompiler emits), since the Cpp
    ' lexer feeds both and the two keyword sets overlap heavily.  The
    ' order of the groups below is: C/C++ core, MS-specific native
    ' extensions, C# declarations, C# modifiers, C# parameter
    ' directions, C# exception handling, C# literals/self-refs, C#
    ' accessor contextual keywords, C# runtime operators and misc.
    ' Case-sensitive — Scintilla's Cpp lexer matches exactly.
    Private Const CKeywords As String =
        "if else while for do switch case default break continue return goto " &
        "sizeof typedef struct union enum extern static const volatile register " &
        "inline restrict auto " &
        "__asm __inline __stdcall __cdecl __fastcall __vectorcall __forceinline " &
        "__declspec __pragma __based __single_inheritance __multiple_inheritance " &
        "__virtual_inheritance " &
        "using namespace class interface delegate event record " &
        "public private protected internal readonly abstract virtual override " &
        "sealed partial new unsafe async await yield explicit implicit " &
        "foreach in out ref params " &
        "try catch finally throw " &
        "this base null true false is as " &
        "get set init add remove value " &
        "typeof nameof default checked unchecked stackalloc fixed lock " &
        "operator where when with scoped required global file"

    ' Type names — the C standard, the common Windows-header set
    ' (BYTE, DWORD, HANDLE, ...) that appears in decompiled Win32/
    ' native code, AND the C# built-in type aliases + the handful of
    ' core BCL types that show up constantly in decompiled .NET
    ' (Task, Action, Func, String, Object, IntPtr, ...).  Lands in
    ' the Word2 keyword set so it colours distinct from control-flow
    ' words above.  Groups in order: C/C++ scalar primitives, C/C++
    ' sized integer aliases, Win32 primitives + handles, C# built-in
    ' aliases, core BCL value types + common framework types + the
    ' generic collection / span surface.
    Private Const CTypes As String =
        "void bool char short int long float double signed unsigned wchar_t " &
        "size_t ssize_t ptrdiff_t intptr_t uintptr_t " &
        "int8 int16 int32 int64 uint8 uint16 uint32 uint64 " &
        "__int8 __int16 __int32 __int64 " &
        "BYTE WORD DWORD QWORD UCHAR USHORT ULONG ULONGLONG LONGLONG " &
        "BOOL LONG SHORT INT UINT LPVOID PVOID LPCSTR LPCWSTR LPSTR LPWSTR " &
        "HANDLE HWND HINSTANCE HMODULE HKEY HDC HGDIOBJ HBITMAP HICON HCURSOR " &
        "NTSTATUS HRESULT " &
        "NULL TRUE FALSE " &
        "byte sbyte ushort uint ulong decimal string object dynamic var " &
        "nint nuint " &
        "Boolean Byte SByte Int16 UInt16 Int32 UInt32 Int64 UInt64 " &
        "Single Double Decimal Char String Object IntPtr UIntPtr Void " &
        "Guid DateTime TimeSpan DateTimeOffset Exception Type " &
        "Task ValueTask Action Func Lazy Nullable Tuple ValueTuple " &
        "Marshal GCHandle SafeHandle CriticalHandle Buffer " &
        "List Dictionary HashSet Queue Stack IEnumerable ICollection " &
        "IList IDictionary IReadOnlyList IReadOnlyDictionary IReadOnlyCollection " &
        "KeyValuePair Span ReadOnlySpan Memory ReadOnlyMemory"

    ' x86/x64 mnemonics for the "asm" Lexilla lexer's CpuInstruction
    ' keyword set (index 0).  Coverage: integer / control-flow / string
    ' / bit / system / x87 / MMX / SSE-SSE4.2 / AVX-AVX2 / AES-NI / SHA
    ' / BMI-BMI2 / CET / TSX / VMX / SVM — the mnemonics Iced can emit
    ' when it decodes real Windows shellcode plus the surrounding data
    ' misinterpreted as code.  Not literally every AVX-512 EVEX form,
    ' but every common one; anything unknown falls back to Identifier
    ' styling and is still readable.
    ' Groups roughly (in order below): integer / data-movement, control
    ' flow, prefixes+string+IO, system+privileged, CET, TSX, VMX+SVM,
    ' x87 FPU, MMX, SSE/SSE2/SSE3/SSSE3/SSE4, AVX/AVX2, AES-NI+SHA,
    ' BMI1/BMI2/ADX/MOVBE, and stragglers.
    Private Const X86Mnemonics As String =
        "mov movabs movzx movsx movsxd lea xchg xadd cmpxchg cmpxchg8b cmpxchg16b " &
        "push pop pushad pushfd popad popfd pushfq popfq pusha popa pushf popf " &
        "add adc sub sbb mul imul div idiv inc dec neg cmp test " &
        "and or xor not shl shr sar sal rol ror rcl rcr shld shrd " &
        "bt bts btr btc bsf bsr popcnt lzcnt tzcnt bswap " &
        "daa das aaa aas aam aad salc arpl bound " &
        "call ret retn retf iret iretd iretq leave enter int int1 int3 into " &
        "jmp je jne jz jnz jg jge jl jle ja jae jb jbe jc jnc jo jno " &
        "js jns jp jnp jpe jpo jcxz jecxz jrcxz loop loope loopne loopz loopnz " &
        "seta setae setb setbe setc setnc sete setne setg setge setl setle " &
        "seto setno setp setnp setpe setpo sets setns setz setnz " &
        "cmova cmovae cmovb cmovbe cmovc cmovnc cmove cmovne cmovg cmovge " &
        "cmovl cmovle cmovo cmovno cmovp cmovnp cmovs cmovns cmovz cmovnz " &
        "lock rep repe repz repne repnz bnd notrack " &
        "movsb movsw movsd movsq stosb stosw stosd stosq " &
        "lodsb lodsw lodsd lodsq scasb scasw scasd scasq cmpsb cmpsw cmpsq " &
        "insb insw insd outsb outsw outsd " &
        "cbw cwde cdqe cwd cdq cqo cld std stc clc cmc sti cli hlt nop pause " &
        "syscall sysenter sysexit sysret swapgs " &
        "rdtsc rdtscp rdpmc rdpid rdrand rdseed cpuid rdmsr wrmsr " &
        "xsave xsaveopt xsaves xrstor xrstors xsavec xsetbv xgetbv " &
        "fxsave fxrstor fxsave64 fxrstor64 " &
        "lgdt sgdt lidt sidt lldt sldt ltr str lmsw smsw " &
        "invd wbinvd invlpg invpcid clflush clflushopt clwb " &
        "prefetch prefetchw prefetchnta prefetcht0 prefetcht1 prefetcht2 " &
        "monitor mwait ud0 ud1 ud2 " &
        "endbr32 endbr64 rdssp incsspd incsspq saveprevssp rstorssp wrss wruss setssbsy clrssbsy " &
        "xbegin xend xabort xtest " &
        "vmcall vmlaunch vmresume vmxoff vmxon vmread vmwrite vmclear vmptrld vmptrst invept invvpid " &
        "vmrun vmload vmsave vmmcall clgi stgi skinit " &
        "fadd faddp fiadd fsub fsubp fisub fsubr fsubrp fisubr fmul fmulp fimul fdiv fdivp fidiv fdivr fdivrp fidivr " &
        "fld fst fstp fild fist fistp fisttp fbld fbstp fxch " &
        "fabs fchs fsqrt fsin fcos fsincos fptan fpatan fyl2x fyl2xp1 f2xm1 fscale fprem fprem1 frndint fxam ftst " &
        "fcom fcomp fcompp ficom ficomp fucom fucomp fucompp fcomi fcomip fucomi fucomip " &
        "fcmovb fcmovbe fcmove fcmovnb fcmovnbe fcmovne fcmovnu fcmovu " &
        "fldz fld1 fldpi fldl2e fldl2t fldlg2 fldln2 fincstp fdecstp fnop fwait wait " &
        "fldcw fnstcw fstcw fldenv fnstenv fstenv fsave fnsave frstor fclex fnclex finit fninit fnstsw fstsw " &
        "emms movd movq packssdw packsswb packuswb paddb paddw paddd paddq paddsb paddsw paddusb paddusw " &
        "psubb psubw psubd psubq psubsb psubsw psubusb psubusw pmullw pmulhw pmulhuw pmuludq pmaddwd psadbw " &
        "pand pandn por pxor pcmpeqb pcmpeqw pcmpeqd pcmpgtb pcmpgtw pcmpgtd " &
        "psllw pslld psllq psrlw psrld psrlq psraw psrad pslldq psrldq " &
        "punpckhbw punpckhwd punpckhdq punpckhqdq punpcklbw punpcklwd punpckldq punpcklqdq " &
        "pshufb pshufd pshufw pshufhw pshuflw pmovmskb pextrb pextrw pextrd pextrq pinsrb pinsrw pinsrd pinsrq " &
        "pmaxub pmaxsb pmaxsw pmaxsd pmaxud pmaxuw pminub pminsb pminsw pminsd pminud pminuw pavgb pavgw " &
        "movnti movntq movntdq movntdqa movntps movntpd " &
        "movss movsd movaps movapd movups movupd movhps movlps movhpd movlpd movhlps movlhps movmskps movmskpd " &
        "addss addsd addps addpd subss subsd subps subpd mulss mulsd mulps mulpd divss divsd divps divpd " &
        "sqrtss sqrtsd sqrtps sqrtpd rsqrtss rsqrtps rcpss rcpps maxss maxsd maxps maxpd minss minsd minps minpd " &
        "cmpss cmpsd cmpps cmppd cmpeqss cmpltss cmpless cmpunordss cmpneqss cmpnltss cmpnless cmpordss " &
        "comiss comisd ucomiss ucomisd andps andpd andnps andnpd orps orpd xorps xorpd " &
        "cvtss2si cvtsi2ss cvtsd2si cvtsi2sd cvttss2si cvttsd2si cvtss2sd cvtsd2ss " &
        "cvtps2pi cvtpi2ps cvtpi2pd cvtdq2ps cvtdq2pd cvtpd2dq cvtpd2ps cvtps2pd cvtps2dq cvttps2dq cvttpd2dq " &
        "unpckhps unpckhpd unpcklps unpcklpd shufps shufpd " &
        "haddps haddpd hsubps hsubpd addsubps addsubpd movddup movshdup movsldup lddqu " &
        "phaddw phaddd phaddsw phsubw phsubd phsubsw pmaddubsw palignr psignb psignw psignd pabsb pabsw pabsd " &
        "blendps blendpd blendvps blendvpd pblendw pblendvb dpps dppd " &
        "roundps roundpd roundss roundsd insertps extractps ptest " &
        "pcmpeqq pcmpgtq pcmpestri pcmpestrm pcmpistri pcmpistrm crc32 " &
        "pmovsxbw pmovsxbd pmovsxbq pmovsxwd pmovsxwq pmovsxdq " &
        "pmovzxbw pmovzxbd pmovzxbq pmovzxwd pmovzxwq pmovzxdq " &
        "pmuldq pmulld phminposuw mpsadbw packusdw " &
        "vmovss vmovsd vmovaps vmovapd vmovups vmovupd vmovhps vmovhpd vmovlps vmovlpd vmovhlps vmovlhps " &
        "vmovdqa vmovdqu vmovntdq vmovntdqa vmovmskps vmovmskpd vmovddup vmovshdup vmovsldup vlddqu " &
        "vaddss vaddsd vaddps vaddpd vsubss vsubsd vsubps vsubpd vmulss vmulsd vmulps vmulpd vdivss vdivsd vdivps vdivpd " &
        "vsqrtss vsqrtsd vsqrtps vsqrtpd vmaxss vmaxsd vmaxps vmaxpd vminss vminsd vminps vminpd " &
        "vandps vandpd vandnps vandnpd vorps vorpd vxorps vxorpd vcmpps vcmppd vcmpss vcmpsd " &
        "vcvtss2si vcvtsi2ss vcvtsd2si vcvtsi2sd vcvttss2si vcvttsd2si vcvtss2sd vcvtsd2ss " &
        "vcvtdq2ps vcvtdq2pd vcvtpd2dq vcvtpd2ps vcvtps2pd vcvtps2dq vcvttps2dq vcvttpd2dq " &
        "vunpckhps vunpckhpd vunpcklps vunpcklpd vshufps vshufpd vpermilps vpermilpd vperm2f128 vperm2i128 " &
        "vbroadcastss vbroadcastsd vbroadcastf128 vbroadcasti128 vpbroadcastb vpbroadcastw vpbroadcastd vpbroadcastq " &
        "vextractf128 vextracti128 vinsertf128 vinserti128 vmaskmovps vmaskmovpd vpmaskmovd vpmaskmovq " &
        "vgatherdps vgatherqps vgatherdpd vgatherqpd vpgatherdd vpgatherqd vpgatherdq vpgatherqq " &
        "vpaddb vpaddw vpaddd vpaddq vpsubb vpsubw vpsubd vpsubq vpmullw vpmulld vpmuldq vpmuludq " &
        "vpand vpandn vpor vpxor vpcmpeqb vpcmpeqw vpcmpeqd vpcmpeqq vpcmpgtb vpcmpgtw vpcmpgtd vpcmpgtq " &
        "vpshufb vpshufd vpshufhw vpshuflw vptest vpblendw vpblendd vpblendvb vpalignr vzeroall vzeroupper " &
        "vfmadd132ps vfmadd132pd vfmadd132ss vfmadd132sd vfmadd213ps vfmadd213pd vfmadd213ss vfmadd213sd " &
        "vfmadd231ps vfmadd231pd vfmadd231ss vfmadd231sd vfmsub132ps vfmsub213ps vfmsub231ps " &
        "vfnmadd132ps vfnmadd213ps vfnmadd231ps vfnmsub132ps vfnmsub213ps vfnmsub231ps " &
        "aesenc aesenclast aesdec aesdeclast aeskeygenassist aesimc pclmulqdq " &
        "sha1msg1 sha1msg2 sha1nexte sha1rnds4 sha256msg1 sha256msg2 sha256rnds2 " &
        "andn bextr blsi blsmsk blsr bzhi mulx pdep pext rorx sarx shlx shrx " &
        "adcx adox movbe " &
        "les lds lss lfs lgs verr verw lar lsl syscall64"

    ' Register file: GPRs (64/32/16/8-bit), segment/control/debug regs,
    ' x87 stack, MMX, SSE/AVX/AVX-512 vector + mask + tile regs, plus
    ' the size-hint / operand-decoration keywords Iced prints inside
    ' address expressions (byte/word/dword/qword/ptr/short/near/rel/abs).
    Private Const X86Registers As String =
        "rax rbx rcx rdx rsi rdi rbp rsp rip " &
        "r8 r9 r10 r11 r12 r13 r14 r15 " &
        "eax ebx ecx edx esi edi ebp esp eip " &
        "r8d r9d r10d r11d r12d r13d r14d r15d " &
        "ax bx cx dx si di bp sp " &
        "r8w r9w r10w r11w r12w r13w r14w r15w " &
        "ah al bh bl ch cl dh dl sil dil bpl spl " &
        "r8b r9b r10b r11b r12b r13b r14b r15b " &
        "cs ds es fs gs ss " &
        "cr0 cr1 cr2 cr3 cr4 cr5 cr6 cr7 cr8 cr9 cr10 cr11 cr12 cr13 cr14 cr15 " &
        "dr0 dr1 dr2 dr3 dr4 dr5 dr6 dr7 dr8 dr9 dr10 dr11 dr12 dr13 dr14 dr15 " &
        "st st0 st1 st2 st3 st4 st5 st6 st7 " &
        "mm0 mm1 mm2 mm3 mm4 mm5 mm6 mm7 " &
        "xmm0 xmm1 xmm2 xmm3 xmm4 xmm5 xmm6 xmm7 " &
        "xmm8 xmm9 xmm10 xmm11 xmm12 xmm13 xmm14 xmm15 " &
        "xmm16 xmm17 xmm18 xmm19 xmm20 xmm21 xmm22 xmm23 " &
        "xmm24 xmm25 xmm26 xmm27 xmm28 xmm29 xmm30 xmm31 " &
        "ymm0 ymm1 ymm2 ymm3 ymm4 ymm5 ymm6 ymm7 " &
        "ymm8 ymm9 ymm10 ymm11 ymm12 ymm13 ymm14 ymm15 " &
        "ymm16 ymm17 ymm18 ymm19 ymm20 ymm21 ymm22 ymm23 " &
        "ymm24 ymm25 ymm26 ymm27 ymm28 ymm29 ymm30 ymm31 " &
        "zmm0 zmm1 zmm2 zmm3 zmm4 zmm5 zmm6 zmm7 " &
        "zmm8 zmm9 zmm10 zmm11 zmm12 zmm13 zmm14 zmm15 " &
        "zmm16 zmm17 zmm18 zmm19 zmm20 zmm21 zmm22 zmm23 " &
        "zmm24 zmm25 zmm26 zmm27 zmm28 zmm29 zmm30 zmm31 " &
        "k0 k1 k2 k3 k4 k5 k6 k7 " &
        "tmm0 tmm1 tmm2 tmm3 tmm4 tmm5 tmm6 tmm7 " &
        "byte word dword qword tword tbyte oword xword yword zword ptr short near far rel abs"

    ' Optional flags:
    '   editable  — if True, the control is writable (default is
    '               read-only for the decompiler viewer path).
    '   darkTheme — if True, use a dark palette (matches the snippet
    '               editor's original TextBox look on SnippetCallForm).
    Public Function Create(Optional editable As Boolean = False,
                           Optional darkTheme As Boolean = False) As Scintilla
        Dim s As New Scintilla() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = Not editable,
            .WrapMode = WrapMode.None,
            .BorderStyle = BorderStyle.None
        }

        ' Base font for every style — StyleClearAll copies Default's
        ' font/size to every other style so we only set it once.  Anything
        ' we tweak per-style below (colour, bold) applies on top.
        s.StyleResetDefault()
        s.Styles(Style.Default).Font = "Consolas"
        s.Styles(Style.Default).Size = 10
        If darkTheme Then
            s.Styles(Style.Default).ForeColor = Color.FromArgb(220, 220, 220)
            s.Styles(Style.Default).BackColor = Color.FromArgb(20, 20, 20)
        End If
        s.StyleClearAll()

        ' Scintilla 5 dropped the numeric Lexer enum setter in favour
        ' of the string-keyed Lexilla name.  "cpp" is the C/C++ lexer.
        s.LexerName = "cpp"

        If darkTheme Then
            ' Dark palette — VS Code "Dark+"-ish, tuned against the
            ' #141414 default background above.
            s.Styles(Style.Cpp.Default).ForeColor = Color.FromArgb(220, 220, 220)
            s.Styles(Style.Cpp.Comment).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.CommentLine).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.CommentDoc).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.CommentLineDoc).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.Number).ForeColor = Color.FromArgb(181, 206, 168)
            s.Styles(Style.Cpp.Word).ForeColor = Color.FromArgb(86, 156, 214)
            s.Styles(Style.Cpp.Word).Bold = True
            s.Styles(Style.Cpp.Word2).ForeColor = Color.FromArgb(78, 201, 176)
            s.Styles(Style.Cpp.String).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Cpp.Character).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Cpp.StringEol).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Cpp.Preprocessor).ForeColor = Color.FromArgb(155, 155, 155)
            s.Styles(Style.Cpp.Operator).ForeColor = Color.FromArgb(212, 212, 212)
            s.Styles(Style.Cpp.Identifier).ForeColor = Color.FromArgb(220, 220, 220)
        Else
            ' Colour palette — mild "Visual Studio-y" light theme.
            s.Styles(Style.Cpp.Default).ForeColor = Color.Black
            s.Styles(Style.Cpp.Comment).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.CommentLine).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.CommentDoc).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.CommentLineDoc).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.Number).ForeColor = Color.FromArgb(200, 100, 0)
            s.Styles(Style.Cpp.Word).ForeColor = Color.FromArgb(0, 0, 200)
            s.Styles(Style.Cpp.Word).Bold = True
            s.Styles(Style.Cpp.Word2).ForeColor = Color.FromArgb(43, 145, 175)
            s.Styles(Style.Cpp.String).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Cpp.Character).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Cpp.StringEol).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Cpp.Preprocessor).ForeColor = Color.FromArgb(128, 128, 128)
            s.Styles(Style.Cpp.Operator).ForeColor = Color.FromArgb(0, 0, 128)
            s.Styles(Style.Cpp.Identifier).ForeColor = Color.Black
        End If

        s.SetKeywords(0, CKeywords)
        s.SetKeywords(1, CTypes)

        ' ── Margins ────────────────────────────────────────────────────
        ' 0 = line numbers, 1 = symbols (bookmarks, breakpoints — unused
        ' for now but reserved so folding lives in margin 2 as everyone
        ' expects), 2 = folding markers.
        s.Margins(0).Type = MarginType.Number
        s.Margins(0).Width = 44
        s.Margins(0).Sensitive = False

        s.Margins(1).Type = MarginType.Symbol
        s.Margins(1).Width = 0

        ' Enable folding at the lexer level and hook the fold-marker
        ' margin.  Without SetProperty("fold","1") the Cpp lexer doesn't
        ' emit fold level info and the margin stays empty.
        s.SetProperty("fold", "1")
        s.SetProperty("fold.compact", "1")
        s.SetProperty("fold.preprocessor", "1")

        s.Margins(2).Type = MarginType.Symbol
        s.Margins(2).Mask = Marker.MaskFolders
        s.Margins(2).Sensitive = True
        s.Margins(2).Width = 14

        ' Standard fold marker glyphs (boxed plus/minus with T/L
        ' connectors).  Colours chosen to be visible without being loud.
        For Each idx In New Integer() {Marker.Folder, Marker.FolderOpen, Marker.FolderEnd,
                                       Marker.FolderOpenMid, Marker.FolderMidTail,
                                       Marker.FolderTail, Marker.FolderSub}
            s.Markers(idx).SetForeColor(Color.White)
            s.Markers(idx).SetBackColor(Color.FromArgb(96, 96, 96))
        Next
        s.Markers(Marker.Folder).Symbol = MarkerSymbol.BoxPlus
        s.Markers(Marker.FolderOpen).Symbol = MarkerSymbol.BoxMinus
        s.Markers(Marker.FolderEnd).Symbol = MarkerSymbol.BoxPlusConnected
        s.Markers(Marker.FolderOpenMid).Symbol = MarkerSymbol.BoxMinusConnected
        s.Markers(Marker.FolderMidTail).Symbol = MarkerSymbol.TCorner
        s.Markers(Marker.FolderTail).Symbol = MarkerSymbol.LCorner
        s.Markers(Marker.FolderSub).Symbol = MarkerSymbol.VLine

        ' Automatic fold expand on click in the fold margin — otherwise
        ' clicking a fold marker does nothing without extra event wiring.
        s.AutomaticFold = AutomaticFold.Click Or AutomaticFold.Show Or AutomaticFold.Change

        ' Indentation guides help readability of Reko's heavily-nested
        ' output and cost nothing.
        s.IndentationGuides = IndentView.LookBoth

        If darkTheme Then
            ' Line-number margin — dim glyphs on a nearly-black gutter
            ' so the strip reads as furniture, not content.
            s.Styles(Style.LineNumber).ForeColor = Color.FromArgb(140, 140, 140)
            s.Styles(Style.LineNumber).BackColor = Color.FromArgb(30, 30, 30)
            s.CaretForeColor = Color.FromArgb(220, 220, 220)
            s.SelectionBackColor = Color.FromArgb(60, 60, 90)
        Else
            ' Selection colours picked to match the WinForms default so the
            ' visual jump from TextBox → Scintilla isn't jarring.
            s.SelectionBackColor = SystemColors.Highlight
            s.SelectionTextColor = SystemColors.HighlightText
        End If

        Return s
    End Function

    ' Convenience for consumers that want to blit text into a Scintilla
    ' control the way they used to blit into a TextBox — resets the
    ' scroll position and clears the selection, both of which stick
    ' around otherwise and confuse a "loaded a new type" feel.
    Public Sub SetText(s As Scintilla, text As String)
        If s Is Nothing Then Return
        Dim wasReadOnly = s.ReadOnly
        s.ReadOnly = False
        Try
            s.Text = If(text, "")
        Finally
            s.ReadOnly = wasReadOnly
        End Try
        s.EmptyUndoBuffer()
        s.GotoPosition(0)
    End Sub

    ' Factory for an append-only "log pane" Scintilla — no lexer, no
    ' folding, just a fast monospace surface with line numbers.  Consumers
    ' that were driving multi-MB text through TextBox.AppendText (main
    ' app log, debugger event log, capture streams) get virtualized
    ' rendering here without giving up the AppendText call shape.
    '
    ' darkTheme flips the palette for the debugger-style dark surfaces
    ' (TxtLog on DebuggerForm) so the switch is visually transparent.
    Public Function CreateLogView(Optional darkTheme As Boolean = False) As Scintilla
        Dim s As New Scintilla() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .WrapMode = WrapMode.None,
            .BorderStyle = BorderStyle.None
        }

        Dim fg = If(darkTheme, Color.FromArgb(220, 220, 220), Color.Black)
        Dim bg = If(darkTheme, Color.FromArgb(20, 20, 20), Color.White)
        Dim marginFg = If(darkTheme, Color.FromArgb(140, 140, 140), Color.FromArgb(90, 90, 90))
        Dim marginBg = If(darkTheme, Color.FromArgb(30, 30, 30), Color.FromArgb(240, 240, 240))

        s.StyleResetDefault()
        s.Styles(Style.Default).Font = "Consolas"
        s.Styles(Style.Default).Size = 9
        s.Styles(Style.Default).ForeColor = fg
        s.Styles(Style.Default).BackColor = bg
        s.StyleClearAll()

        ' No syntax lexer — plain text.  StyleClearAll above already
        ' propagated the default palette so line-number margin styling
        ' below is the only per-style tweak we need.
        s.LexerName = ""

        s.Styles(Style.LineNumber).ForeColor = marginFg
        s.Styles(Style.LineNumber).BackColor = marginBg

        ' 60px fits ~6 digits — plenty for logs that grow into the
        ' hundreds of thousands of lines without margin resize churn.
        s.Margins(0).Type = MarginType.Number
        s.Margins(0).Width = 60
        s.Margins(0).Sensitive = False
        s.Margins(1).Width = 0
        s.Margins(2).Width = 0

        If darkTheme Then
            s.CaretForeColor = fg
            s.SelectionBackColor = Color.FromArgb(60, 60, 90)
        Else
            s.SelectionBackColor = SystemColors.Highlight
            s.SelectionTextColor = SystemColors.HighlightText
        End If

        Return s
    End Function

    ' Factory for a disassembly view — read-only Scintilla with the
    ' Lexilla "asm" lexer wired up and x86/x64 mnemonics + registers
    ' pre-loaded so mnemonics, registers, numbers, and comments each
    ' get their own colour.  Used by the shellcode inspector; the
    ' debugger's own DgvDisasm stays a grid for now because it needs
    ' per-row breakpoint/RIP styling that would want margin markers
    ' rather than lexer styles to reproduce.
    Public Function CreateAsmView(Optional darkTheme As Boolean = False) As Scintilla
        Dim s As New Scintilla() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .WrapMode = WrapMode.None,
            .BorderStyle = BorderStyle.None
        }

        Dim fg = If(darkTheme, Color.FromArgb(220, 220, 220), Color.Black)
        Dim bg = If(darkTheme, Color.FromArgb(20, 20, 20), Color.White)
        Dim marginFg = If(darkTheme, Color.FromArgb(140, 140, 140), Color.FromArgb(90, 90, 90))
        Dim marginBg = If(darkTheme, Color.FromArgb(30, 30, 30), Color.FromArgb(240, 240, 240))

        s.StyleResetDefault()
        s.Styles(Style.Default).Font = "Consolas"
        s.Styles(Style.Default).Size = 9
        s.Styles(Style.Default).ForeColor = fg
        s.Styles(Style.Default).BackColor = bg
        s.StyleClearAll()

        s.LexerName = "asm"

        ' Asm keyword sets per Lexilla LexAsm.cxx:
        '   0 = CPU instructions (mnemonics)
        '   1 = FPU / math instructions
        '   2 = Registers
        '   3 = Directives
        '   4 = Directive operands
        '   5 = Extended instructions
        s.SetKeywords(0, X86Mnemonics)
        s.SetKeywords(2, X86Registers)

        If darkTheme Then
            s.Styles(Style.Asm.Default).ForeColor = fg
            s.Styles(Style.Asm.Comment).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Asm.CommentBlock).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Asm.Number).ForeColor = Color.FromArgb(181, 206, 168)
            s.Styles(Style.Asm.String).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Asm.Character).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Asm.StringEol).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Asm.Operator).ForeColor = Color.FromArgb(212, 212, 212)
            s.Styles(Style.Asm.Identifier).ForeColor = fg
            s.Styles(Style.Asm.CpuInstruction).ForeColor = Color.FromArgb(86, 156, 214)
            s.Styles(Style.Asm.CpuInstruction).Bold = True
            s.Styles(Style.Asm.MathInstruction).ForeColor = Color.FromArgb(78, 201, 176)
            s.Styles(Style.Asm.Register).ForeColor = Color.FromArgb(220, 170, 100)
            s.Styles(Style.Asm.Directive).ForeColor = Color.FromArgb(197, 134, 192)
            s.Styles(Style.Asm.DirectiveOperand).ForeColor = Color.FromArgb(78, 201, 176)
            s.Styles(Style.Asm.ExtInstruction).ForeColor = Color.FromArgb(86, 156, 214)
        Else
            s.Styles(Style.Asm.Default).ForeColor = fg
            s.Styles(Style.Asm.Comment).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Asm.CommentBlock).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Asm.Number).ForeColor = Color.FromArgb(200, 100, 0)
            s.Styles(Style.Asm.String).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Asm.Character).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Asm.StringEol).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Asm.Operator).ForeColor = Color.FromArgb(0, 0, 128)
            s.Styles(Style.Asm.Identifier).ForeColor = Color.Black
            s.Styles(Style.Asm.CpuInstruction).ForeColor = Color.FromArgb(0, 0, 200)
            s.Styles(Style.Asm.CpuInstruction).Bold = True
            s.Styles(Style.Asm.MathInstruction).ForeColor = Color.FromArgb(43, 145, 175)
            s.Styles(Style.Asm.Register).ForeColor = Color.FromArgb(140, 40, 100)
            s.Styles(Style.Asm.Directive).ForeColor = Color.FromArgb(128, 0, 128)
            s.Styles(Style.Asm.DirectiveOperand).ForeColor = Color.FromArgb(43, 145, 175)
            s.Styles(Style.Asm.ExtInstruction).ForeColor = Color.FromArgb(0, 0, 200)
        End If

        s.Styles(Style.LineNumber).ForeColor = marginFg
        s.Styles(Style.LineNumber).BackColor = marginBg

        s.Margins(0).Type = MarginType.Number
        s.Margins(0).Width = 44
        s.Margins(0).Sensitive = False
        s.Margins(1).Width = 0
        s.Margins(2).Width = 0

        If darkTheme Then
            s.CaretForeColor = fg
            s.SelectionBackColor = Color.FromArgb(60, 60, 90)
        Else
            s.SelectionBackColor = SystemColors.Highlight
            s.SelectionTextColor = SystemColors.HighlightText
        End If

        Return s
    End Function

    ' Factory for an editable hex-blob view — writable Scintilla with no
    ' lexer, monospace font, and a line-number gutter.  Used by the
    ' shellcode editor's left pane so pasted / loaded \xNN streams get
    ' virtualized rendering (TextBox's 32,767-char MaxLength would ding
    ' and truncate at ~8 KB) and visually match the CreateAsmView pane
    ' on the right.
    Public Function CreateHexView(Optional darkTheme As Boolean = False) As Scintilla
        Dim s As New Scintilla() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = False,
            .WrapMode = WrapMode.Word,
            .BorderStyle = BorderStyle.None
        }

        Dim fg = If(darkTheme, Color.FromArgb(220, 220, 220), Color.Black)
        Dim bg = If(darkTheme, Color.FromArgb(20, 20, 20), Color.White)
        Dim marginFg = If(darkTheme, Color.FromArgb(140, 140, 140), Color.FromArgb(90, 90, 90))
        Dim marginBg = If(darkTheme, Color.FromArgb(30, 30, 30), Color.FromArgb(240, 240, 240))

        s.StyleResetDefault()
        s.Styles(Style.Default).Font = "Consolas"
        s.Styles(Style.Default).Size = 9
        s.Styles(Style.Default).ForeColor = fg
        s.Styles(Style.Default).BackColor = bg
        s.StyleClearAll()

        s.LexerName = ""

        s.Styles(Style.LineNumber).ForeColor = marginFg
        s.Styles(Style.LineNumber).BackColor = marginBg

        s.Margins(0).Type = MarginType.Number
        s.Margins(0).Width = 44
        s.Margins(0).Sensitive = False
        s.Margins(1).Width = 0
        s.Margins(2).Width = 0

        If darkTheme Then
            s.CaretForeColor = fg
            s.SelectionBackColor = Color.FromArgb(60, 60, 90)
        Else
            s.SelectionBackColor = SystemColors.Highlight
            s.SelectionTextColor = SystemColors.HighlightText
        End If

        Return s
    End Function

    ' Factory for a read-only XML view — the Lexilla "xml" lexer with
    ' Style.Xml colours and lightweight folding. Used by TaskSchedulerForm's
    ' XML tab so task definitions render with tag/attribute/string colouring
    ' and collapsible subtrees instead of as flat Consolas text.
    Public Function CreateXmlView(Optional darkTheme As Boolean = False) As Scintilla
        Dim s As New Scintilla() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .WrapMode = WrapMode.None,
            .BorderStyle = BorderStyle.None
        }

        Dim fg = If(darkTheme, Color.FromArgb(220, 220, 220), Color.Black)
        Dim bg = If(darkTheme, Color.FromArgb(20, 20, 20), Color.White)
        Dim marginFg = If(darkTheme, Color.FromArgb(140, 140, 140), Color.FromArgb(90, 90, 90))
        Dim marginBg = If(darkTheme, Color.FromArgb(30, 30, 30), Color.FromArgb(240, 240, 240))

        s.StyleResetDefault()
        s.Styles(Style.Default).Font = "Consolas"
        s.Styles(Style.Default).Size = 9
        s.Styles(Style.Default).ForeColor = fg
        s.Styles(Style.Default).BackColor = bg
        s.StyleClearAll()

        s.LexerName = "xml"

        ' The xml lexer actually drives Style.Xml / Style.Html bucket shared
        ' with the HTML lexer; the Style.Xml constants are the canonical
        ' names and we colour both tag families so <?xml ...?> and <!-- -->
        ' render the way a reader expects.
        If darkTheme Then
            s.Styles(Style.Xml.Default).ForeColor = fg
            s.Styles(Style.Xml.Tag).ForeColor = Color.FromArgb(86, 156, 214)        ' <Tag>
            s.Styles(Style.Xml.TagUnknown).ForeColor = Color.FromArgb(86, 156, 214)
            s.Styles(Style.Xml.TagEnd).ForeColor = Color.FromArgb(86, 156, 214)
            s.Styles(Style.Xml.Attribute).ForeColor = Color.FromArgb(156, 220, 254) ' attr=
            s.Styles(Style.Xml.AttributeUnknown).ForeColor = Color.FromArgb(156, 220, 254)
            s.Styles(Style.Xml.DoubleString).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Xml.SingleString).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Xml.Value).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Xml.Number).ForeColor = Color.FromArgb(181, 206, 168)
            s.Styles(Style.Xml.Comment).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Xml.XcComment).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Xml.Entity).ForeColor = Color.FromArgb(197, 134, 192)   ' &amp;
            s.Styles(Style.Xml.CData).ForeColor = Color.FromArgb(220, 170, 100)
            s.Styles(Style.Xml.XmlStart).ForeColor = Color.FromArgb(150, 150, 150)  ' <?xml
            s.Styles(Style.Xml.XmlEnd).ForeColor = Color.FromArgb(150, 150, 150)    '  ?>
            s.Styles(Style.Xml.Question).ForeColor = Color.FromArgb(150, 150, 150)
            s.Styles(Style.Xml.Other).ForeColor = fg
        Else
            s.Styles(Style.Xml.Default).ForeColor = fg
            s.Styles(Style.Xml.Tag).ForeColor = Color.FromArgb(0, 0, 180)
            s.Styles(Style.Xml.TagUnknown).ForeColor = Color.FromArgb(0, 0, 180)
            s.Styles(Style.Xml.TagEnd).ForeColor = Color.FromArgb(0, 0, 180)
            s.Styles(Style.Xml.Attribute).ForeColor = Color.FromArgb(170, 60, 0)
            s.Styles(Style.Xml.AttributeUnknown).ForeColor = Color.FromArgb(170, 60, 0)
            s.Styles(Style.Xml.DoubleString).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Xml.SingleString).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Xml.Value).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Xml.Number).ForeColor = Color.FromArgb(200, 100, 0)
            s.Styles(Style.Xml.Comment).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Xml.XcComment).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Xml.Entity).ForeColor = Color.FromArgb(128, 0, 128)
            s.Styles(Style.Xml.CData).ForeColor = Color.FromArgb(140, 90, 0)
            s.Styles(Style.Xml.XmlStart).ForeColor = Color.FromArgb(128, 128, 128)
            s.Styles(Style.Xml.XmlEnd).ForeColor = Color.FromArgb(128, 128, 128)
            s.Styles(Style.Xml.Question).ForeColor = Color.FromArgb(128, 128, 128)
            s.Styles(Style.Xml.Other).ForeColor = fg
        End If

        s.Styles(Style.LineNumber).ForeColor = marginFg
        s.Styles(Style.LineNumber).BackColor = marginBg

        ' Line-number gutter + folding margin, matching the C/asm views.
        s.Margins(0).Type = MarginType.Number
        s.Margins(0).Width = 44
        s.Margins(0).Sensitive = False
        s.Margins(1).Width = 0

        s.SetProperty("fold", "1")
        s.SetProperty("fold.compact", "1")
        s.SetProperty("fold.html", "1")      ' the xml lexer honours this key

        s.Margins(2).Type = MarginType.Symbol
        s.Margins(2).Mask = Marker.MaskFolders
        s.Margins(2).Sensitive = True
        s.Margins(2).Width = 14

        For Each idx In New Integer() {Marker.Folder, Marker.FolderOpen, Marker.FolderEnd,
                                       Marker.FolderOpenMid, Marker.FolderMidTail,
                                       Marker.FolderTail, Marker.FolderSub}
            s.Markers(idx).SetForeColor(Color.White)
            s.Markers(idx).SetBackColor(Color.FromArgb(96, 96, 96))
        Next
        s.Markers(Marker.Folder).Symbol = MarkerSymbol.BoxPlus
        s.Markers(Marker.FolderOpen).Symbol = MarkerSymbol.BoxMinus
        s.Markers(Marker.FolderEnd).Symbol = MarkerSymbol.BoxPlusConnected
        s.Markers(Marker.FolderOpenMid).Symbol = MarkerSymbol.BoxMinusConnected
        s.Markers(Marker.FolderMidTail).Symbol = MarkerSymbol.TCorner
        s.Markers(Marker.FolderTail).Symbol = MarkerSymbol.LCorner
        s.Markers(Marker.FolderSub).Symbol = MarkerSymbol.VLine
        s.AutomaticFold = AutomaticFold.Click Or AutomaticFold.Show Or AutomaticFold.Change

        s.IndentationGuides = IndentView.LookBoth

        If darkTheme Then
            s.CaretForeColor = fg
            s.SelectionBackColor = Color.FromArgb(60, 60, 90)
        Else
            s.SelectionBackColor = SystemColors.Highlight
            s.SelectionTextColor = SystemColors.HighlightText
        End If

        Return s
    End Function

    ' Append text to a log-view Scintilla and scroll to the tail — the
    ' AppendText equivalent for callers that used to talk to TextBox.
    ' Caller supplies its own line terminator (matching existing
    ' TextBox.AppendText(msg & vbCrLf) call sites).
    Public Sub AppendLog(s As Scintilla, text As String)
        If s Is Nothing OrElse String.IsNullOrEmpty(text) Then Return
        Dim wasReadOnly = s.ReadOnly
        s.ReadOnly = False
        Try
            s.AppendText(text)
        Finally
            s.ReadOnly = wasReadOnly
        End Try
        s.GotoPosition(s.TextLength)
    End Sub

    ' Empty a log-view Scintilla — the equivalent of TextBox.Clear() when
    ' the control is running with ReadOnly = True (which our log views
    ' are).  Toggling ReadOnly is required; SCI_CLEARALL is rejected on
    ' a read-only document otherwise.
    Public Sub ClearLog(s As Scintilla)
        If s Is Nothing Then Return
        Dim wasReadOnly = s.ReadOnly
        s.ReadOnly = False
        Try
            s.ClearAll()
        Finally
            s.ReadOnly = wasReadOnly
        End Try
        s.EmptyUndoBuffer()
    End Sub

    ' Case-insensitive wrap-around substring search.  Returns True on
    ' hit and leaves the match selected (and scrolled to) in the
    ' control; returns False on miss and leaves the caret alone.
    Public Function FindNext(s As Scintilla, needle As String, forward As Boolean) As Boolean
        If s Is Nothing OrElse String.IsNullOrEmpty(needle) OrElse s.TextLength = 0 Then Return False

        s.SearchFlags = SearchFlags.None
        Dim total = s.TextLength

        Dim startPos As Integer, endPos As Integer
        If forward Then
            startPos = s.SelectionEnd
            endPos = total
        Else
            startPos = s.SelectionStart
            endPos = 0
        End If

        s.TargetStart = startPos
        s.TargetEnd = endPos
        Dim idx = s.SearchInTarget(needle)
        If idx < 0 Then
            ' Wrap around — try the other half.
            If forward Then
                s.TargetStart = 0
                s.TargetEnd = total
            Else
                s.TargetStart = total
                s.TargetEnd = 0
            End If
            idx = s.SearchInTarget(needle)
            If idx < 0 Then Return False
        End If

        s.SetSelection(s.TargetStart, s.TargetEnd)
        s.ScrollCaret()
        Return True
    End Function

End Module
