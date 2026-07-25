# Snippet tab

Edit in C or C++ using a compiler (MSVC's `cl.exe`,
located automatically from your Visual Studio or Build Tools installation)
checks it before anything runs in the target process.

## How it works

1. When this window opens, the editor is pre-filled with a starting point
   built from the function's resolved signature — one declared local per
   parameter, with idiomatic construction code already filled in for the
   common cases (see **Recognised idioms** below) and a sensible
   zero-initialised default for everything else.
2. Anywhere you see `/* TODO */`, that's a value the generator couldn't
   guess — fill in a real one before calling.
3. Pointer-typed output parameters are automatically fields on the generated
   `Result` struct, so whatever the callee writes into them comes back in the
   output buffer with no extra work. Where the real struct's field names were
   resolvable, you'll see them listed in a comment next to that field.
   Right after the struct, `SNIPPET_ASSERT_FITS(Result);` does a compile-time
   check — if you add fields by hand and `Result` outgrows the 64 KB output
   buffer, this line stops the snippet from compiling at all instead of
   letting it silently write past the end at runtime.
4. Functions that return `VOID` produce no `Result` struct and no return-value
   capture — just the bare call. Functions marked `DECLSPEC_NORETURN` get an
   additional warning in the file header noting that `Run()` will never
   return and the output buffer will not be read by the host.
5. Click **Call Function** to compile, inject the result as a DLL into the
   target process, call its `Run` export, read back the `Result` struct's
   bytes — shown as a hexdump in the log below — and unload the DLL from
   the target process again. If you see a warning that the DLL couldn't be
   unloaded, the call result above it is still valid; it just means that
   one module will stay mapped in the target until it exits.
6. **↺ Regenerate from resolved types** rebuilds the template from
   scratch — useful to get back to a known-good starting point, but it
   discards any edits you've made.

## If it doesn't compile

The compiler's own error text shows up directly in the log — treat it like
any other C compile error. Common first ones:

- **Undefined function** — the function postdates the bundled phnt headers,
  so it has no declaration. Each generated file includes a ready-to-uncomment
  fallback at the top of the include block:
  ```c
  /* If the compiler reports this function as undefined, uncomment:
  // NTSYSCALLAPI NTSTATUS NTAPI NtSomeNewFunction(...);
  */
  ```
  Remove the `//` to activate it. If that then produces a redeclaration
  error, the function *is* in phnt — look for a different cause.
- **`TODO` left in place** — the compiler saw a comment where it expected a
  real expression. Replace every `/* TODO */` before calling.
- **A type not found** — add the missing `#include` to the include block.

## Saving / loading / replay

**Save Params** / **Load Params** save and load the snippet's C source
directly as a `.c` file — normal C, usable outside this tool too.
**Call History** replay loads a previous call's exact source back into the
editor rather than re-populating individual fields.

