# ADR: r2conc

Status: built. `crates/r2conc` is the concrete slab executor for R2IL, with one live probe
(`tests/live_regfile.rs`) that runs a real 6502 routine against an independent oracle.
This note holds the design, measurements and history that used to sit in code comments;
the comments in `src/lib.rs` and `tests/live_regfile.rs` link here.

## Why this crate exists beside `r2sym`

`r2conc` is the **concrete slab executor** for R2IL: realtime, op-at-a-time interpretation of
the concrete subset over **zero-copy machine state**.

`r2sym` is a *symbolic* executor — string-keyed register maps, sparse
per-byte memory, `Clone` values carrying Z3 ASTs, whole-state forks per
step. All of that is correct for path exploration and exactly wrong for
realtime execution. The IL itself never asked for it: a
`Varnode` `{space, offset, size}` is already a slice descriptor —
the IR was born zero-copy; only the executor materialized.

This crate is the executor the descriptor implies:

- **State is slabs.** One flat byte slab per address space —
  `SlabState` *borrows* `register` and `ram` (`&mut [u8]`), so the
  machine state can live wherever the caller keeps it (a facet
  register, a lane slab, a mapped file) and is never copied in or out.
  `unique` is owned scratch — the one space whose contents are
  never persisted, so ownership there is not a copy of anything.
- **Values are transient.** A read is an LE load from a slab slice into
  a `u64`; a write is an LE store. Nothing is reified, keyed, hashed,
  or cloned. (Rust's `Copy` + monomorphization already provide what
  Valhalla's value classes promise; a slab addressed by
  `(offset, size)` is what Panama's `MemorySegment` promises.)
- **Unsupported means LOUD.** Ops outside the concrete subset (floats,
  atomics, `CallOther`, SSA-analysis forms) return
  `ConcError::Unsupported` — never a silent skip. A concrete
  executor that guesses is worse than one that stops.

## Semantics anchor

Every value operation (everything `r2il::eval::Operation::of` names: the
integer and boolean operations, `Copy`, the extensions, `Piece`, `Subpiece`,
`PopCount`, `Lzcount`, `PtrAdd`, `PtrSub`, `Select`, `Insert`) is computed by
`r2il::eval::apply`. `SlabState::step` reads the operands from its slabs, calls
`apply` and writes the result back. It holds no arithmetic of its own, so
r2conc and the evaluator cannot disagree on an edge case.

What r2conc still decides itself:

- Its slab storage, loads and stores, and control flow.
- Its refusals. A zero divisor is `DivByZero`. A `Subpiece` offset at or past
  the source width is `SubpieceOutOfRange`. A result wider than 8 bytes is
  `WidthTooWide`. Anything else `apply` refuses is `NoValue(Stop)`. That
  includes a p-code boolean that is neither 0 nor 1, which r2conc used to read
  as true.

*Changed 2026-11-29 (r2sleigh #18 review): r2conc used to carry its own copy
of these semantics, kept in line with `r2sym` by hand.*

## Control flow

`step` is one op; sequencing is the caller's.
Direct `Branch`/`CBranch`/`Call` targets follow p-code semantics — the
target varnode's **offset IS the address** (no load); `BranchInd` /
`CallInd` / `Return` read the varnode's **value**. `step` reports the
outcome as `Control`; the caller maps addresses onto its own program
representation.

## Constant-space branch targets

Error text and meaning (`ConcError::PcodeRelativeBranch`):

A control transfer whose target lies in the constant space — a
p-code-relative branch within one machine instruction, which this
executor's machine-address `Control` vocabulary cannot express.

Why `direct_target` refuses (`SlabState::direct_target`):

The address a DIRECT control transfer names: the target varnode's
own offset. Refuses a constant-space target, which is a
p-code-relative branch rather than an address (see `Self::step`).

The `step` arm for `Branch`/`CBranch`/`Call`:

Direct control transfer: the target varnode's OFFSET is the
address (p-code semantics — no load, no read).

EXCEPT when the target sits in the CONSTANT space, which in
p-code does not name an address at all: it is a branch
relative to the current *p-code index within one machine
instruction*. This executor's `Control` vocabulary addresses
machine instructions, so it cannot express that — and per
this crate's own contract it refuses rather than misreading
a relative displacement as an absolute address, which is
exactly the silent-wrong the design exists to prevent. A
NOT-taken conditional branch to constant space still falls
through correctly, because falling through is what it means;
only the taken transfer is inexpressible.

The test `a_constant_space_branch_target_is_refused_not_misread_as_an_address`:

A control transfer into CONST space is a p-code-relative branch,
not an address, and is refused rather than silently misread as one.
Two-sided on the taken/not-taken axis: the NOT-taken conditional
falls through correctly (falling through IS its meaning), and the
paired Ram-space arm proves the refusal discriminates on the SPACE
rather than rejecting every branch.

## Unresolved space

The lift could not resolve this space handle, so execution cannot
know which slab it means. See `r2il::SpaceId::Unresolved` — this is
deliberately an error rather than a fallback to RAM.

In `slab()` the `SpaceId::Unresolved` arm:

Fail closed. An unresolved handle names no space, so there is
no slab that could be the right one -- and guessing RAM would
silently corrupt whichever slab it actually meant.

## Stack discipline

Call this address. Stack discipline is the lifted code's own
(the 6502 pushes its return address through Ram itself); this
executor adds none.

## `SlabState`

Zero-copy concrete machine state: one flat slab per address space.

`register` and `ram` are **borrowed** — the state lives with the
caller. `unique` is owned scratch (never persisted, per the space's own
contract). `Custom(n)` slabs are registered explicitly, so a caller
that forgets one gets `ConcError::UnknownSpace`, not a silently
conjured slab.

### Correction (2026-08-26, measured)

An earlier revision of this doc said the 6502 lift mints `Custom`
spaces because the space-alias map is case-sensitive (the 6502 names
its space `RAM`; the map's keys are lowercase). **That conflated two
different code paths, and is false for the one that matters here.**

- TRUE of `r2sleigh_lift::context::LiftContext` / `ArchSpec`: its
  alias map is seeded with lowercase keys and looked up by exact
  match, so `"RAM"` misses and a fresh `Custom(n)` is minted. That is
  the *metadata* path.
- FALSE of the `Vec<R2ILOp>` stream this executor consumes:
  `r2sleigh_lift::disasm::translate_space` dispatches on libsla's
  `AddressSpaceType`, never on the space's name. The 6502 declares
  `RAM type=ram_space`, which libsla reports as `Processor`, which
  maps to `SpaceId::Ram`. Case never enters the decision.

Measured directly: lifting `LSR $F0` at `$C004` yields
`Copy { dst: tmp, src: [0xf0]:1 }`, and `[..]` is `format_varnode`'s
rendering for `SpaceId::Ram`. So 6502 memory arrives here as `Ram`,
and `Custom(n)` support is correct machinery this architecture simply
does not need. The generalizable lesson: **a finding about a data
structure is not automatically a finding about every path that touches
it.**

`with_custom`:

Register the slab for a `Custom(n)` space. Last registration for an
id wins. (See the type's Correction note: the 6502 is NOT an
example of this — its memory lifts to `SpaceId::Ram`.)

## Disable-run log (`r2conc` unit tests)

Each disable was verified red-then-green before commit.

- carry two-sided: disable = carry computed at u64 width, unmasked; observed red = 0xFF+1 reports
  no carry.
- ashr sign fill: disable = arithmetic right fills zero; observed red = 0x81 >>s 9 gives 0, not
  0xFF.
- direct-target semantics: disable = `Branch` loads the target's value; observed red = jumps to
  the planted decoy.
- subpiece refusal: disable = out-of-range returns 0; observed red = the refusal test sees `Ok`.
- width-relative lzcount: disable = `leading_zeros()` on the raw u64; observed red = u8 0x01
  counts 63.
- LE store: disable = write emits BE bytes; observed red = field-isolation + Piece round-trip fail.

## Test notes (`src/lib.rs`)

- `sub_slab_writes_are_le_and_touch_nothing_else`:

  Field isolation: a 2-byte write at offset 3 is LE and touches
  NOTHING else in the slab (the I-LEGACY field-isolation matrix
  shape, applied to the register file).

- `direct_targets_are_offsets_indirect_targets_are_values`:

  Direct branch targets are the varnode's OFFSET (p-code semantics —
  no load), indirect targets are its VALUE; the anti-vacuity half
  plants a decoy value AT the offset so a loading implementation
  answers differently and fails.

- `a_caller_sequenced_loop_computes_the_hand_derived_sum`:

  End-to-end: a real loop (sum 1..=5) sequenced by the caller — the
  crate's contract is step-only, so the test IS the reference
  sequencer shape: addresses map to op indices, `Control` drives.

## Live register-file probe

**PROBE-R2IL-LIVE-REGFILE** — the falsifier for the executable half of
the V4 space binding (lance-graph
`r2il-machine-semantic-contract-v1.md` §7.8; plan
`probe-r2il-live-regfile-v1.md`).

The claim under test, in one sentence:

> A real 6502 routine, lifted to R2IL by **Ghidra's own SLEIGH spec**
> and executed through `r2conc::SlabState` with the machine state
> bound to borrowed slabs, produces byte-identical architectural state
> to an **independently written** reference 6502.

Run it with:

```text
cargo test -p r2conc --features probe-6502 --test live_regfile
```

It is feature-gated because enabling it compiles Ghidra's 6502 SLEIGH
specification from source, which takes minutes; the default
`cargo test -p r2conc` has no reason to pay for that.

## Why the probe is a real differential test and not an echo

The obvious way to get a worthless green is for both sides to share one
author's misconception. Three independent legs prevent that:

1. **Side A's semantics are not this session's.** The R2IL executed
   here is never hand-written: it comes out of
   `Disassembler::from_sla(SLA_6502, PSPEC_6502, "6502")` lifting real
   machine-code bytes through Ghidra's compiled 6502 SLEIGH spec. Those
   instruction semantics were authored elsewhere, years ago, with no
   knowledge of this workspace. What this session contributes on side A
   is only the *execution* (`r2conc`) and the sequencing below.
2. **Side B was written in enforced isolation.** The reference
   emulator in `mos6502_oracle.rs` was produced without reading
   `r2conc`, `r2il`, or anything naming R2IL/SLEIGH/p-code, and without
   copying an existing emulator. It was given the opcode list and the
   struct shape and deliberately NOT given the flag semantics, the
   status-bit layout, the branch offset arithmetic, or the rotate/carry
   behaviour — exactly the parts that must be independent.
3. **Arithmetic is the third witness.** The routine is an 8x8→16
   unsigned multiply, so its correct answer is a fact about arithmetic
   rather than about any implementation:
   `multiply_matches_arithmetic_truth_not_merely_the_other_side`
   asserts the 16-bit result equals `(a as u16) * (b as u16)`. Operand
   choice is load-bearing — the pairs include products **> 255**, so an
   executor that silently drops the high byte passes `7 x 13` and fails
   `55 x 13`.

Three sources, no shared author. Agreement across all three is
evidence; disagreement between any two is informative about which.

## Zero-copy, end to end

V3 and V4 are both zero-copy; serialization exists only in an intake
arm, and there is no intake arm here. The 6502's memory IS the caller's
`Vec<u8>` (borrowed by `SlabState`, asserted after the executor is
dropped), its register file IS the caller's register slab, and
intermediates live in `unique` scratch. Nothing is serialized, gathered
or copied between the two representations at any point.

## Two facts the probe measures rather than assumes

- **The SLEIGH register-space extent**
  (`the_sleigh_register_space_is_sparse_so_the_facet_binding_is_a_projection`).
  §7.8 binds `register` to a node's 12-byte V3 facet register. The
  6502's *semantic* register file is 7 bytes (A, X, Y, SP, P, PC:2) and
  fits with room to spare — but Ghidra models each status flag as its
  own byte register, so the *layout* is sparse and much wider. The
  honest consequence, pinned by that test: the facet binding is a
  **projection** of the register file, never a byte-identity with
  SLEIGH's layout.
- **Which `SpaceId` 6502 memory lands in**
  (`sixty_five_oh_two_memory_lifts_to_ram_not_to_a_custom_space`).
  This corrected a claim already committed to two repositories; see the
  Correction note on `SlabState`.

## A Ghidra 6502 spec defect

**Fixed.** The vendored `6502.slaspec` and `65c02.slaspec` now compute ADC's carry and overflow
and SBC's carry as the CPU does (AdaWorldAPI/ghidra #1). The headline test compares `V` too,
`the_lifted_adc_matches_the_6502_on_carry_in_and_overflow` asserts agreement, and the two
defect-only tests are gone. The rest of this section records the defect as measured before.

The lift of `ADC $F1` is, verbatim from the measurement:

```text
2: IntCarry { dst: C, a: A, b: tmp }      <- carry of A+M, IGNORING carry-in
3: IntAdd   { dst: tmp2, a: A, b: tmp }
4: IntAdd   { dst: A, a: tmp2, b: carry_in }
7: Copy     { dst: V, src: C }            <- V := C
```

Both flag computations are wrong for a real 6502: the carry-out ignores
the incoming carry, and the signed-overflow flag is set to the unsigned
carry flag (they differ — `0x50 + 0x50` gives `V=1, C=0`).

This is **not** a defect in `r2conc`, and the probe does not paper over
it. Three consequences, all pinned:

- `the_probe_detects_the_ghidra_adc_divergence` deliberately drives
  the buggy path with synthetic inputs and asserts the two sides
  **DISAGREE**. That is this file's can-it-fire half: without it, "the
  tests pass" would carry no information about whether the harness can
  detect a difference at all.
- **The first real run corrected a prediction made in this very file.**
  Before running, the recorded expectation was that the multiply
  routine could not be affected by the defect, since it `CLC`s before
  every `ADC` and never *reads* `V`. Both premises hold — but the
  conclusion did not: `ADC` still *writes* `V`, so on `255 x 255` the
  two sides agree on every field and the full product `0xFE01`, while
  Ghidra leaves `V=1` and a real 6502 leaves `V=0`. The probe found the
  defect in a real routine, not just in a synthetic probe of it.
- Consequently `V` is excluded from the headline comparison — but
  never silently. `Snapshot::without_v` states why, and
  `the_ghidra_adc_defect_is_observable_in_the_routines_residual_v_flag`
  asserts two-sided that `V` really does diverge on some pairs and
  really does agree on others, so the exclusion cannot degrade into a
  blanket "ignore that field". The computed product is compared in full
  on every pair regardless.

## Deliberate scope limits

Not cycle accuracy, not full instruction coverage, not a claim about
the SLEIGH spec's overall correctness, and nothing about the effectful
fragment beyond the `Store`s this routine performs. The Klaus Dormann
functional suite is not used (it needs the full instruction set and is
GPL-3.0, fetched-not-vendored on this machine); using it later is a
legitimate deepening, claiming it now would be false.

## What gates the probe (measured 2026-08-26)

**Nothing automated.** `.github/workflows/ci.yml` declares
`cargo test --workspace --all-features`, which WOULD enable
`probe-6502` and run everything below — but the repository has **zero
workflow runs, ever** (`/actions/runs` → `total_count: 0`); the
workflow is written for a self-hosted runner that is not registered.
So the gate is local, and a future session should not read the CI
config and conclude otherwise. Run it by hand before trusting it:

```text
cargo test -p r2conc --features probe-6502
cargo clippy -p r2conc --features probe-6502 --all-targets -- -D warnings
```

A gate that never runs is not a gate.

## Disable-run log (probe)

Each disable was verified red-then-green before commit.

- D1: disable = sequencer ignores `Control::Jump` and always falls through; observed red = 3 tests
  red; the loop is never taken, so A/X/zero-page all disagree.
- D2: disable = drop the high byte (report `0` for `$F2`); observed red = 3 tests red; the `> 255`
  pairs fail; `7 x 13` alone would NOT have caught it.
- D3: disable = assert `Custom(1)` instead of `Ram` for zero page; observed red = 1 test red,
  naming the real space.
- D4: disable = resolve the register file by the wrong name (A/X swapped); observed red = 3 tests
  red; proves the by-name `ArchSpec` lookup is load-bearing.
- D5: disable = oracle's `ADC` recomputed the way Ghidra does (`V := C`); observed red = 3 tests
  red **including the published ADC truth table**; the oracle's independence is what makes the
  divergence tests mean anything.
- D6: disable = remove the `CLC` from the routine (`0x18` to `NOP`); observed red = 4 tests red;
  the carry-in stops being 0 and the immunity claim correctly fails.
- D7: disable = `without_v()` stops excluding `V`; observed red = 1 test red; proves the exclusion
  is doing real work rather than hiding nothing.

## Test fixture

Hand-assembled by this session from the 6502 opcode table, so the bytes
carry no third-party licence and the test is hermetic: no fetch, no
sibling checkout, no skip-if-absent path (a fixture that may be absent
skips-and-passes, which hides failure exactly where CI would catch it).

```text
  $C000  A9 00     LDA #$00      ; A = running high byte
  $C002  A2 08     LDX #$08      ; 8 bits
  $C004  46 F0     LSR $F0       ; shift multiplier, LSB -> C
  $C006  90 03     BCC $C00B     ; loop head
  $C008  18        CLC
  $C009  65 F1     ADC $F1       ; add multiplicand
  $C00B  6A        ROR A         ; rotate result right...
  $C00C  66 F0     ROR $F0       ; ...into the low byte
  $C00E  CA        DEX
  $C00F  D0 F5     BNE $C006
  $C011  85 F2     STA $F2       ; high byte out
  $C013  EA        NOP           ; halt marker
```

Branch offsets hand-verified: BCC at $C006 is 2 bytes, next $C008,
target $C00B => +3. BNE at $C00F is 2 bytes, next $C011, target $C006
=> -11 = 0xF5. The routine reuses the multiplier's own zero-page cell as
the result's low byte, which is why $F0 holds the low half at the end.

The test constants:

- `LIFT_WINDOW`:

  `Disassembler::lift` requires a window of at least this many bytes and
  hard-fails below it, so every lift is handed a padded window. The
  padding can never change what is decoded: `lift` decodes exactly the
  one instruction at `addr` and reports its own `size`.

- `UNIQUE_LEN`:

  Unique-space scratch. The measured 6502 lift uses temporaries up to
  offset `0x5580`, so this is sized well past that; an overrun would be a
  loud `OutOfBounds`, never silent corruption.

## Test notes (`tests/live_regfile.rs`)

- `Snapshot`:

  The comparison surface. Deliberately *not* a packed status byte: side B
  keeps flags as bits in one register and side A keeps them as separate
  SLEIGH byte-registers, so comparing booleans bridges two genuinely
  different representations instead of assuming a shared layout.

- `Snapshot::without_v`:

  Everything except the overflow flag.

  `V` is excluded from the headline comparison for one measured
  reason, not for convenience: Ghidra's 6502 spec ends `ADC` with
  `Copy { dst: V, src: C }`, so its `V` is the unsigned carry rather
  than signed overflow. That is a defect in the spec, and excluding
  the field here would be weakening the test if it were done
  silently — so it is not silent:
  `the_ghidra_adc_defect_is_observable_in_the_routines_residual_v_flag`
  asserts, two-sided, that `V` really does diverge on some operand
  pairs and really does agree on others. Every other field is
  compared in full.

- `pre_lift`:

  Pre-lift every instruction of `code`, keyed by machine address.

  Pre-lifting (rather than lifting from the live memory image) is what
  lets the memory slab stay exclusively borrowed by the executor for the
  whole run — the zero-copy property this probe exists to demonstrate. It
  is sound here because the routine is not self-modifying, which
  `the_routine_never_writes_into_its_own_code` proves rather than
  assumes.

- `reg_of`:

  Resolve a register's byte offset by NAME from the lifted `ArchSpec`.

  Never a hardcoded table: the layout is data that belongs to the SLEIGH
  spec, so reading it at runtime means the probe cannot drift from the
  spec it is testing.

- the sequencer in `run_r2il`:

  The sequencer. `r2conc::step` is one op and says what to do next;
  mapping that onto machine addresses is the caller's job, which is
  exactly the division of labour the crate documents.

- the end of `run_r2il`:

  The executor is dropped, so the CALLER's memory is readable again —
  and it is the same memory the 6502 wrote through. Zero-copy is not a
  claim here, it is the only way these reads can see the stores.

- `the_lifted_routine_matches_the_independent_oracle`:

  The probe's headline: Ghidra's lift executed by `r2conc` and the
  isolated oracle agree on the architectural state — accumulator, index
  registers, carry/zero/negative, and all three zero-page cells — for
  operand pairs including ones whose product exceeds 255.

  `V` is excluded and separately accounted for; see `Snapshot::without_v`.

- `PAIRS`:

  The operand pairs both parity tests sweep. `255 x 255` is the pair that
  first exposed the residual-`V` divergence below; `(0, 200)` and
  `(200, 0)` are the degenerate ends; the rest straddle the 255 boundary
  so the high byte is genuinely exercised.

- `the_ghidra_adc_defect_is_observable_in_the_routines_residual_v_flag`:

  **A finding this probe produced, and the reason it earns its keep.**

  Before it ran, the prediction recorded in this file was that the
  multiply routine could not be affected by Ghidra's `ADC` defect,
  because it `CLC`s before every `ADC` (so the carry-in is always 0 and
  the two carry-out formulas coincide) and never *reads* `V`. The first
  two premises are true and still pinned by
  `the_multiply_routines_computed_result_cannot_be_affected_by_the_adc_defect`.
  The conclusion was wrong: `ADC` still *writes* `V`, so the defect is
  observable in the routine's residual flag state even though it cannot
  reach the computed product.

  Measured, on `255 x 255`: both sides compute `0xFE01` (= 65025) and
  agree on every other field; Ghidra leaves `V=1`, a real 6502 leaves
  `V=0`.

  Two-sided by construction: at least one pair must diverge (or the
  exclusion in `Snapshot::without_v` would be hiding nothing and should
  be deleted) and at least one must agree (or `V` would be uniformly
  different, which is a different claim than the one made here).

- `multiply_matches_arithmetic_truth_not_merely_the_other_side`:

  The third witness: arithmetic, which neither implementation authored.
  The `> 255` pairs are load-bearing — an executor that drops the high
  byte passes `7 x 13` and fails here.

- `the_probe_detects_the_ghidra_adc_divergence`:

  **The can-it-fire half.** Ghidra's 6502 `ADC` computes its carry-out
  ignoring the carry-in, and sets `V := C`. Both are wrong for a real
  6502, so on inputs that reach those paths the two sides MUST disagree —
  and this asserts they do. Without this test, the green above would say
  nothing about whether the harness can detect a difference at all.

- its Case 1:

  Case 1 — carry-out. A=0xFF, M=0x00, C_in=1.
  Real 6502: 0xFF + 0x00 + 1 = 0x100 => A=0x00, C=1.
  Ghidra:    C := carry(0xFF, 0x00) = 0, then A = 0xFF + 1 = 0x00.

- its Case 2:

  Case 2 — signed overflow. A=0x50, M=0x50, C_in=0.
  Real 6502: 0x50 + 0x50 = 0xA0, V=1 (two positives, negative result).
  Ghidra:    V := C = 0.

- `the_multiply_routines_computed_result_cannot_be_affected_by_the_adc_defect`:

  Why the routine's COMPUTED RESULT is immune to the `ADC` defect, even
  though its residual `V` flag is not (see above): it `CLC`s before every
  `ADC`, so the carry-in is always 0 and Ghidra's carry-out formula
  coincides with the real one; and it never branches on overflow, so the
  wrong `V` can never steer it. Proven from the bytes rather than
  asserted in prose.

- `sixty_five_oh_two_memory_lifts_to_ram_not_to_a_custom_space`:

  MEASURED, not assumed: 6502 memory operands lift into `SpaceId::Ram`.
  This is the empirical half of the Correction recorded on `SlabState` —
  the case-sensitive alias finding is real for `ArchSpec` and false for
  the op stream.

- the zero-page match inside it:

  A zero-page access lifts as a LOAD/STORE through a constant
  address; a RAM varnode copied directly would be the same
  memory, so both shapes are counted.

- `the_sleigh_register_space_is_sparse_so_the_facet_binding_is_a_projection`:

  MEASURED: the SLEIGH register-space layout is sparse, so §7.8's facet
  binding is a PROJECTION of the register file rather than a byte-identity
  with SLEIGH's layout. Both halves are asserted so neither can rot: the
  semantic file fits 12 bytes, and the layout does not.
