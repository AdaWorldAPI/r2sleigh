# ADR: Win32 census probe

Status: built (`crates/r2sleigh-lift/examples/win32_census.rs`). Moved out of the
source comments; the wording is the original comments, moved unchanged.

## The census probe

Module doc of `win32_census.rs`:

> PROBE-CALLOTHER-WIN32 — the OS-boundary census.
>
> # The question
>
> The "dowry" thesis says a 40-year-old business binary can be lowered to
> R2IL and its logic thereby OWNED as addressable rows. The standing
> objection is that p-code lifts the ISA but not the operating system: a
> Win32 binary's real behaviour partly IS the OS.
>
> This measures the ratio instead of arguing about it.
>
> # The distinction this probe exists to make
>
> Two DIFFERENT populations are routinely conflated (I conflated them
> myself before measuring):
>
> 1. **`CALLOTHER`** — an instruction SLEIGH has no p-code semantics for
>    (`cpuid`, `rdtsc`, most SIMD, `syscall`). This is *machine* opacity:
>    the lifter decoded the instruction but cannot say what it MEANS.
>    Nothing downstream can execute it.
>
> 2. **Imported calls** — an ordinary `CALL` through the IAT to
>    `kernel32!CreateFileA`. p-code lifts this PERFECTLY; the op is a
>    normal `Call`. What escapes is not the semantics of the call site but
>    the *callee's body*, which is not in this binary at all.
>
> Both are "logic we did not capture", but they have opposite remedies —
> (1) needs a p-code semantic for the instruction, (2) needs a model of
> the API. Reporting one number for both would be the measurement error.
>
> # Honest limits, stated up front
>
> - **Linear sweep.** x86-64 is variable-length and `.text` contains data,
>   padding and jump tables, so a linear sweep decodes some garbage. The
>   probe reports decode failures rather than hiding them; treat the op
>   counts as an upper-bound-shaped estimate, not a recursive-descent CFG.
> - **The CRT is included**, deliberately. When you lift someone's binary
>   you do not get to exclude the runtime — it is part of what you bought.
>   The probe reports the whole-`.text` figure and says so.
>
> Run: `cargo run -p r2sleigh-lift --features x86 --example win32_census -- <path.exe>`

## Lift window

`LIFT_WINDOW` doc comment:

> Minimum window `Disassembler::lift` requires; padded so a decode near the
> end of `.text` cannot fail for want of bytes rather than for want of a
> valid instruction.

## Indirect IAT calls

`indirect_target_slot` doc comment:

> Resolve `call qword ptr [rip+disp]`.
>
> On x86-64 a Win32 API call is NOT a direct `CALL` to the IAT — it is an
> indirect call through it, which SLEIGH lifts as a `Load` from a constant
> RAM address followed by `CallInd` on the loaded temporary. A classifier
> that only inspects `Call` targets therefore reports ZERO imported calls on
> a binary full of them. That false negative is why this function exists:
> the first measurement said `-> IAT 0` and the apparatus, not the binary,
> was the reason.
>
> Returns the IAT address the callee was loaded from, if any.

Comment inside `indirect_target_slot`:

> Walk backwards for the op that produced this temporary.
>
> SLEIGH lifts `call qword ptr [rip+disp]` as a `Load` whose address is a
> `Const` varnode holding the already-folded absolute address.
> `a_rip_relative_iat_call_loads_its_slot_from_a_constant_address`
> (`crates/r2sleigh-lift/tests/indirect_target_width.rs`) pins that shape.
> A `Copy` from a `Ram` varnode is also accepted, for lifts that fold the
> fetch into the operand.

*Corrected 2026-11-29: this section said the lift is a `Copy` from Ram and
not a `Load`. The test above measures a `Load`, which matches the doc
comment quoted first.*

## Columnar equivalence

Comment above the `OpColumns` in `main`:

> Columnar projection built alongside the AoS scan, purely so the two
> can be compared on REAL data. See the equivalence check after the
> sweep — synthetic streams cannot falsify a projection the way 12 000
> ops of actual x86-64 can.

Comment before the equivalence assertions:

> ── columnar equivalence, on the real stream ─────────────────────────
>
> The SoA projection exists so scans can be vectorized later. It is only
> worth anything if it answers IDENTICALLY to the AoS scan — and the
> place that gets proven is here, on a real binary, not on a five-op
> fixture. A projection that silently disagreed would be worse than no
> projection: every consumer would inherit the discrepancy.

## Column dump

Comment above the `WIN32_CENSUS_COLUMNS_OUT` block:

> Optional column dump, for the SIMD-crossover probe (default off).
>
> `r2il` deliberately has no `ndarray` dependency (see `columns.rs`), so
> the question "does vectorizing these scans pay?" can only be answered
> by a CONSUMER that holds one. This writes the three columns in a flat
> LE form so such a consumer can measure against the real lift instead
> of a synthetic stream. Format: u64 n, then n*u8 tag, n*u8 space,
> n*u64 offset.

## Debug arm

Comment above the debug arm:

> ── debug arm ────────────────────────────────────────────────────────────
> Set WIN32_CENSUS_DUMP=1 to print the ops of every block containing an
> indirect control transfer. Kept because the first two classifier versions
> were BOTH wrong and only reading the real lift settled it.
