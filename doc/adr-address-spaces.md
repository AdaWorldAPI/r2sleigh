# ADR: address spaces and the lifting state

Status: built. Moved out of source comments in `r2il` (`space.rs`, `columns.rs`,
`varnode.rs`) and `r2sleigh-lift` (`translate.rs`, `context.rs`) and the CLI
(`main.rs`); the wording is the original comments, moved unchanged.

## Custom space ids

`SpaceId::Custom` doc comment:

> Architecture-specific custom space, identified by a **stable,
> name-derived** id.
>
> **Invariant (load-bearing, see [`SpaceId::Unresolved`]):** the `u32`
> is a pure function of the space's NAME. It is never an array index,
> never a host pointer, and never anything else that varies between
> processes. Two runs over the same binary must produce byte-identical
> `Custom` ids, because this value is serialized into persisted rows.

## Unresolved spaces

`SpaceId::Unresolved` doc comment:

> A space handle the lifter could **not** resolve to a known space.
>
> Deliberately payload-free. The situation that produces it is a
> LOAD/STORE whose input-0 constant is a raw host `AddrSpace*` pointer
> rather than a space index (Ghidra p-code encodes the space that way),
> so the only value available to carry here is run-local: it differs on
> every process and is meaningless after the process exits.
>
> Carrying that value was the defect. Three separate runs over the same
> x86-64 binary produced `Custom(1062180976)`, `Custom(2279590000)` and
> `Custom(1968052336)` for the same instruction — an unreproducible lift
> and, worse, an unreproducible *persisted row*.
>
> So the handle is dropped rather than bottled. Consequences, all of
> them intentional:
>
> * **Reproducible.** Two runs lift to the same IR, because nothing
>   process-specific reaches it.
> * **Not a scan key.** Every unresolved space compares equal. That is
>   an over-match, never an under-match — we genuinely do not know
>   whether two unresolved handles name the same space, and claiming
>   they differ on the strength of a pointer is the stronger lie.
> * **Visibly unpersistable.** It serializes as the self-describing
>   token `"Unresolved"` — never as a number that reads like a real
>   space id. Any row carrying it announces that it cannot be
>   reproduced, and [`Varnode::is_persistable`] is the guard a write
>   path calls to refuse it.
>
>   This is deliberately weaker than making `Serialize` fail. That was
>   tried first and was wrong: serde here also backs in-process cache
>   keys and the r2 plugin's diagnostic JSON, and a blanket refusal
>   broke 24 plugin tests on ordinary x86 input. Which incidentally
>   measured how common this path is — those fixtures had been hashing
>   ASLR'd pointers into cache keys all along. The guarantee is
>   therefore "cannot be written *unnoticed*", not "cannot be written";
>   the refusal lives at the write path, where persistence actually
>   happens.
> * **Fails closed at execution.** `r2conc` returns an error rather than
>   guessing a slab.
>
> Resolving these properly — mapping the pointer back through libsla to
> a named space — is the follow-up. Until then the lift is honest about
> not knowing, instead of confidently wrong.

`SpaceId::is_unresolved` doc comment:

> True for a space handle the lifter could not resolve.
>
> Callers that key a scan, a cache, or a slab lookup on `SpaceId` must
> check this first: an unresolved handle is not a space, it is the
> absence of one.

## Space aliasing

`AddressSpace::aliases` doc comment:

> The space this one *aliases*, if any — same underlying memory reached
> through a second identity.
>
> Reserve, don't claim: an architecture space that is really a window
> onto RAM keeps its own [`SpaceId`] (so the lift stays faithful to what
> the SLEIGH spec said) while declaring that reads and writes land in
> RAM's bytes. A consumer scanning for RAM can follow the alias; nothing
> merges the two ids, and no lift is rewritten.
>
> `None` means "not known to alias anything", never "known not to".

## Space tests

Test module header:

> ---- Ram/Custom aliasing + persisted-row safety -------------------
>
> Both rows of `probes/win32-census/EXECUTION-NOTES.md`'s open table.
> Each test below was verified to FAIL with the fix reverted; the
> disable is named in the test's own comment.

`an_unresolved_space_persists_as_a_self_describing_token`:

> Persisted-row safety, restated for the token contract: an
> unresolvable space must be VISIBLE in any row it reaches, never
> disguised as a plausible space id.
>
> DISABLE: give `Unresolved` a `u32` payload carrying the raw pointer
> and the first assert fails — the row goes back to looking like a
> real space.

Anti-vacuity comment in the same test:

> Anti-vacuity: it is distinguishable from every real space, and in
> particular does not render as a number the way the old
> `Custom(<pointer>)` did.

`is_persistable_refuses_only_the_unreproducible_varnode`:

> The guard a write path calls. Two-sided: it must refuse the
> unreproducible varnode AND admit every reproducible one, or it
> carries no information.
>
> DISABLE: `is_persistable` returning `true` unconditionally fails the
> first assert; returning `false` unconditionally fails the loop.

`an_aliased_space_names_ram_without_becoming_ram`:

> Ram/Custom aliasing: reserve the identity, don't claim the memory.
>
> A space that is really a window onto RAM keeps its own id (the lift
> stays faithful to the SLEIGH spec) while declaring where its bytes
> live. Nothing merges the two.
>
> DISABLE: drop the `aliases` field and this stops compiling.

## Persistable varnodes

`Varnode::is_persistable` doc comment:

> Whether this varnode may be written to a persisted row.
>
> False exactly when its space is [`SpaceId::Unresolved`]: a handle the
> lifter could not resolve, so a later run could not reproduce the row.
> A write path must refuse it rather than store a fact about a dead
> process.
>
> This is a guard to be called, not an automatic one. `Serialize` still
> succeeds (it renders the token `"Unresolved"`), because serde also
> backs in-process cache keys and diagnostic JSON.

## OpColumns projection

Module doc of `columns.rs`:

> `OpColumns` — a struct-of-arrays projection over an op stream.
>
> # Why a projection and not a rewrite
>
> Converting `R2ILOp` itself to SoA is not feasible and was measured
> rather than guessed: **82 variants, 1 257 construction/match sites
> across 34 files** in this workspace, **25 more files** in downstream
> repos (ruff, lance-graph, OGAR), and the enum is `Serialize` — it is a
> persisted wire format. That migration is weeks of work with a format
> break in the middle and three repos to land in lockstep.
>
> It is also unnecessary. `R2ILOp` is the *decode and execute* type; this
> is the *scan* type. Building columns costs one pass — but the cache
> path is already writing the stream somewhere ([`pre_lift`-style block
> memoization](https://example.invalid) is a write that has to happen
> anyway), so a cache that stores columns instead of `Vec<R2ILOp>` pays
> **no conversion at all**. It chose a different output shape for a write
> it was already doing.
>
> The same idea the substrate uses everywhere: *the durable form and the
> working form do not have to be the same type.* A `ClassView` projecting
> a dumb byte register is this, one layer up.
>
> # What this is for
>
> Scans. Every analysis the Win32 census performs is a filter over an
> array of tagged records — count ops by kind, find every `CallOther`,
> classify call targets by address range, find constant-address `Ram`
> varnodes for a prefetch walk. On `Vec<R2ILOp>` those stride 144 bytes
> and touch a different cache line per element. On columns they are
> contiguous `u8`/`u64` sweeps, which is the shape `ndarray::simd`'s mask
> surface (`eq_u32_to_mask`, `masked_strided_group_sum`) already consumes.
>
> **No SIMD here.** This crate has no `ndarray` dependency and gains none;
> the columns are laid out so a *consumer* that has one can vectorize.
> Whether that is worth doing is a profiling question nobody has answered
> — `tesseract-rs` measured an obvious-looking SIMD target at 2.85 % of a
> page and correctly declined it.
>
> # What it deliberately does not carry
>
> Only the fields scans actually filter on: the op tag, and the first
> varnode's space/offset. Reconstructing an `R2ILOp` from columns is a
> non-goal — the AoS stream remains the source of truth and every column
> index maps back to it positionally.

`OpTag` doc comment:

> A dense tag per op, stable and small enough to compare in bulk.
>
> Deliberately NOT the 82-variant discriminant: scans group by *kind of
> control flow*, and a scan that had to enumerate 82 values to ask "is
> this a call?" would defeat the purpose.

`SpaceTag` doc comment:

> Dense encoding of a varnode's address space, for bulk comparison.
>
> `Custom(n)` collapses to a single tag on purpose: the census measured
> `n` to be **different on every process** for the x86-64 lift, so the
> integer is a run-local handle and must never be a scan key. Callers
> needing the specific space read the AoS op at the same index.

`primary` doc comment:

> The varnode a scan cares about for a given op.
>
> For control flow that is the target — the thing address-range
> classification asks about. For everything else there is no single
> meaningful answer, and inventing one would put noise in the column.

`OpColumns::extend` doc comment:

> Append a stream's ops to existing columns.
>
> This is what makes a whole-program cache cheap: blocks are lifted
> one at a time and appended, so the columns grow with the code that
> actually executed rather than being rebuilt per query.

`OpColumns::find_tag` doc comment:

> Indices of every op carrying `tag`.
>
> The scalar reference implementation. A consumer holding
> `ndarray::simd` can replace the body with `eq_u32_to_mask` over
> [`Self::tag`] and get the same answer — which is the point of the
> layout, and why the equivalence is pinned by test.

`OpColumns::find_ram_in_range` doc comment:

> Indices whose primary varnode is a constant-address `Ram` reference
> inside `[lo, hi)`.
>
> This is the prefetch walk's core query and the census's IAT
> classification, expressed once over columns instead of twice over
> the AoS stream.

`ram_range_filter_is_two_sided` test doc comment:

> The range filter must discriminate, not merely return something —
> the failure mode that produced `-> IAT 0` in the census's first
> three classifiers.

## Space names in lifting state

`LiftContext::space_map` doc comment:

> Mapping from Sleigh space names, lowercased by [`space_key`], to SpaceId.
>
> SLEIGH specs spell a space in either case: the 6502 declares its main
> memory as `RAM`. Matching case-insensitively keeps this metadata path in
> step with `disasm::translate_space`, which picks the `SpaceId` from
> libsla's space type and never looks at the name.

`test_space_names_match_case_insensitively` doc comment:

> The 6502 names its main memory `RAM`. It must resolve to the fixed
> `SpaceId::Ram`, as the lifted ops already do, not mint a custom space;
> a genuinely custom space still gets one, and keeps its own spelling.

## Control-flow target width

`PcodeSource::addr_size` doc comment:

> Width of an address in this architecture's default code space, if known.
>
> Defaulted to `None` so a source that cannot answer keeps today's
> behaviour exactly; see [`cf_target`] for why anything asks.

`cf_target` doc comment:

> Require a CONTROL-FLOW target operand, normalised to the address width.
>
> # Why this exists, and why it is not `require_input`
>
> A branch target varnode in an address space carries its destination in the
> OFFSET. Its `size` is whatever the SLEIGH operand constructor happened to
> export, and for a constructor that doubles as a data operand that is the
> DATA width, not the address width.
>
> The 6502 is the clear case (`6502.slaspec:120`):
>
> ```text
> ADDR16: imm16  is imm16  { export *:1 imm16; }
> ```
>
> `ADDR16` serves both `LDA ADDR16` — where `*:1` is right, one byte of an
> 8-bit machine's RAM — and `goto ADDR16`, where SLEIGH branches to the
> varnode's ADDRESS and the size is residue. So the target arrives 1 byte
> wide in a 2-byte address space, and `r2il`'s
> `op.controlflow.target_width_mismatch` rejects it.
>
> **No information is discarded by normalising.** The address lives in the
> offset, which is untouched; the size on a control-flow target was never
> meaningful for the branch. Correcting it here lets r2il keep a genuinely
> useful invariant — *a branch target's size IS the address width* — instead
> of relaxing the rule and leaving every consumer to wonder.
>
> Const-space targets are left alone: those are relative displacements, and
> r2il's validator deliberately exempts them.

`a_const_target_is_left_alone` test doc comment:

> The half that stops this from being a blunt overwrite: a const-space
> target is a relative displacement, not an address, and r2il's validator
> deliberately exempts it. Widening one would corrupt a p-code-relative
> branch.

## 8-bit family profiles

Comment above the 6502 arm in `main.rs`:

> The 8-bit family. Both parts share one pspec (Ghidra ships only
> 6502.pspec) but NOT one .sla: the 65C02 adds opcodes the NMOS part
> leaves undefined and fixes NMOS bugs a conformance corpus exercises,
> so aliasing them would grade an NMOS test against CMOS semantics and
> pass.
