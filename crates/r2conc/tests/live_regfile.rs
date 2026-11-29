// SPDX-License-Identifier: Apache-2.0

//! PROBE-R2IL-LIVE-REGFILE: a real 6502 routine, lifted by Ghidra's SLEIGH spec and run through
//! `r2conc`, must match an independent oracle. See doc/adr-r2conc.md, "Live register-file probe".

#[path = "mos6502_oracle.rs"]
mod oracle;

use std::collections::BTreeMap;

use oracle::{Mos6502, flag};
use r2conc::{ConcError, Control, SlabState};
use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};
use r2sleigh_lift::{Disassembler, build_arch_spec};
use sleigh_config::processor_6502::{PSPEC_6502, SLA_6502};

// ── the fixture ──────────────────────────────────────────────────────────
// Hand-assembled multiply routine; listing and offsets: doc/adr-r2conc.md, "Test fixture".
const MULTIPLY: &[u8] = &[
    0xA9, 0x00, 0xA2, 0x08, 0x46, 0xF0, 0x90, 0x03, 0x18, 0x65, 0xF1, 0x6A, 0x66, 0xF0, 0xCA, 0xD0,
    0xF5, 0x85, 0xF2, 0xEA,
];
const ORIGIN: u16 = 0xC000;
const HALT: u16 = 0xC013;
const ZP_LOW: u16 = 0xF0; // multiplier in, result low byte out
const ZP_MCAND: u16 = 0xF1; // multiplicand in
const ZP_HIGH: u16 = 0xF2; // result high byte out

/// `Disassembler::lift` hard-fails on a shorter window, so every lift is handed a padded one.
/// See doc/adr-r2conc.md, "Test fixture".
const LIFT_WINDOW: usize = 16;

/// Unique-space scratch, sized well past the measured lift's highest temporary (`0x5580`).
/// An overrun is a loud `OutOfBounds`, never silent corruption.
const UNIQUE_LEN: usize = 0x1_0000;

/// Guard against a sequencer bug turning into a hang. The routine retires
/// ~50 instructions; anything near this bound is a defect, not a slow test.
const MAX_STEPS: u32 = 10_000;

// ── the architectural state both sides must agree on ─────────────────────

/// The comparison surface: flags as booleans, since the two sides store them differently.
/// See doc/adr-r2conc.md, "Test notes (`tests/live_regfile.rs`)".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Snapshot {
    a: u8,
    x: u8,
    y: u8,
    c: bool,
    z: bool,
    n: bool,
    v: bool,
    zp_low: u8,
    zp_mcand: u8,
    zp_high: u8,
}

/// Initial machine state, applied identically to both sides.
#[derive(Clone, Default)]
struct Init {
    a: u8,
    x: u8,
    carry: bool,
    zp: Vec<(u16, u8)>,
}

// ── side A: Ghidra's lift, executed by r2conc ────────────────────────────

/// Pre-lift every instruction of `code` by address, so the executor can borrow the memory slab.
/// See doc/adr-r2conc.md, "Test notes (`tests/live_regfile.rs`)".
fn pre_lift(code: &[u8], origin: u16) -> Result<BTreeMap<u64, R2ILBlock>, String> {
    let disasm = Disassembler::from_sla(SLA_6502, PSPEC_6502, "6502")
        .map_err(|e| format!("from_sla: {e}"))?;
    let mut image = code.to_vec();
    image.resize(code.len() + LIFT_WINDOW, 0xEA);
    let mut prog = BTreeMap::new();
    let mut off = 0usize;
    while off < code.len() {
        let addr = u64::from(origin) + off as u64;
        let block = disasm
            .lift(&image[off..off + LIFT_WINDOW], addr)
            .map_err(|e| format!("lift at {addr:#06x}: {e}"))?;
        assert_eq!(block.addr, addr, "lift reported a different address");
        assert!(block.size > 0, "zero-size instruction at {addr:#06x}");
        off += block.size as usize;
        prog.insert(addr, block);
    }
    Ok(prog)
}

/// Resolve a register's byte offset by NAME from the lifted `ArchSpec`, never a hardcoded table.
/// See doc/adr-r2conc.md, "Test notes (`tests/live_regfile.rs`)".
fn reg_of(spec: &r2il::ArchSpec, name: &str) -> Varnode {
    let def = spec
        .registers
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("6502 ArchSpec has no register {name}"));
    Varnode::new(SpaceId::Register, def.offset, def.size)
}

/// Execute the routine through `r2conc` and snapshot the result.
fn run_r2il(code: &[u8], origin: u16, halt: u16, init: &Init) -> Result<Snapshot, String> {
    let prog = pre_lift(code, origin)?;
    let spec = build_arch_spec(SLA_6502, PSPEC_6502, "6502").map_err(|e| format!("spec: {e}"))?;

    // The register slab is sized from the spec's own extent, not guessed.
    let extent = spec
        .registers
        .iter()
        .map(|r| r.offset as usize + r.size as usize)
        .max()
        .expect("6502 ArchSpec has registers");
    let (a_vn, x_vn, y_vn) = (reg_of(&spec, "A"), reg_of(&spec, "X"), reg_of(&spec, "Y"));
    let (c_vn, z_vn, n_vn, v_vn) = (
        reg_of(&spec, "C"),
        reg_of(&spec, "Z"),
        reg_of(&spec, "N"),
        reg_of(&spec, "V"),
    );

    let mut register = vec![0u8; extent];
    let mut ram = vec![0u8; 0x1_0000];
    ram[origin as usize..origin as usize + code.len()].copy_from_slice(code);
    for (at, val) in &init.zp {
        ram[*at as usize] = *val;
    }

    let snapshot = {
        let mut st = SlabState::new(&mut register, &mut ram, UNIQUE_LEN);
        st.write(&a_vn, u64::from(init.a)).map_err(err)?;
        st.write(&x_vn, u64::from(init.x)).map_err(err)?;
        st.write(&c_vn, u64::from(init.carry)).map_err(err)?;

        // The sequencer: `step` runs one op; mapping `Control` onto addresses is the caller's job.
        let mut pc = u64::from(origin);
        let mut steps = 0u32;
        while pc != u64::from(halt) {
            let block = prog
                .get(&pc)
                .ok_or_else(|| format!("pc {pc:#06x} is not an instruction boundary"))?;
            pc = run_instruction(&mut st, block, pc)?;
            steps += 1;
            if steps > MAX_STEPS {
                return Err(format!(
                    "runaway: {MAX_STEPS} steps without reaching {halt:#06x}"
                ));
            }
        }
        Snapshot {
            a: st.read(&a_vn).map_err(err)? as u8,
            x: st.read(&x_vn).map_err(err)? as u8,
            y: st.read(&y_vn).map_err(err)? as u8,
            c: st.read(&c_vn).map_err(err)? != 0,
            z: st.read(&z_vn).map_err(err)? != 0,
            n: st.read(&n_vn).map_err(err)? != 0,
            v: st.read(&v_vn).map_err(err)? != 0,
            zp_low: 0,
            zp_mcand: 0,
            zp_high: 0,
        }
    };

    // The executor is dropped, so the CALLER's memory is readable again: the memory the 6502 wrote.
    // See doc/adr-r2conc.md, "Zero-copy, end to end".
    Ok(Snapshot {
        zp_low: ram[ZP_LOW as usize],
        zp_mcand: ram[ZP_MCAND as usize],
        zp_high: ram[ZP_HIGH as usize],
        ..snapshot
    })
}

/// Execute one instruction's ops and return the address that runs next.
fn run_instruction(st: &mut SlabState<'_>, block: &R2ILBlock, pc: u64) -> Result<u64, String> {
    for op in &block.ops {
        match st.step(op).map_err(err)? {
            Control::Next => {}
            // A taken branch ends the instruction: p-code has no
            // "resume the rest of this instruction afterwards".
            Control::Jump(target) => return Ok(target),
            other => return Err(format!("unexpected control at {pc:#06x}: {other:?}")),
        }
    }
    Ok(pc + u64::from(block.size))
}

fn err(e: ConcError) -> String {
    format!("r2conc refused: {e}")
}

// ── side B: the independent oracle ───────────────────────────────────────

fn run_oracle(code: &[u8], origin: u16, halt: u16, init: &Init) -> Result<Snapshot, String> {
    let mut cpu = Mos6502::new();
    cpu.load(origin, code);
    for (at, val) in &init.zp {
        cpu.mem[*at as usize] = *val;
    }
    cpu.a = init.a;
    cpu.x = init.x;
    cpu.set_flag(flag::C, init.carry);
    cpu.pc = origin;
    cpu.run_until_pc(halt, u64::from(MAX_STEPS))?;
    Ok(Snapshot {
        a: cpu.a,
        x: cpu.x,
        y: cpu.y,
        c: cpu.get_flag(flag::C),
        z: cpu.get_flag(flag::Z),
        n: cpu.get_flag(flag::N),
        v: cpu.get_flag(flag::V),
        zp_low: cpu.mem[ZP_LOW as usize],
        zp_mcand: cpu.mem[ZP_MCAND as usize],
        zp_high: cpu.mem[ZP_HIGH as usize],
    })
}

fn multiply_init(multiplier: u8, multiplicand: u8) -> Init {
    Init {
        zp: vec![(ZP_LOW, multiplier), (ZP_MCAND, multiplicand)],
        ..Init::default()
    }
}

// ── the falsifiers ───────────────────────────────────────────────────────

/// The headline: Ghidra's lift run by `r2conc` and the isolated oracle agree on all state, `V`
/// included now that the vendored `ADC` is fixed (doc/adr-r2conc.md, "A Ghidra 6502 spec defect").
#[test]
fn the_lifted_routine_matches_the_independent_oracle() {
    for (m, n) in PAIRS {
        let init = multiply_init(m, n);
        let a = run_r2il(MULTIPLY, ORIGIN, HALT, &init).unwrap();
        let b = run_oracle(MULTIPLY, ORIGIN, HALT, &init).unwrap();
        assert_eq!(a, b, "divergence on {m} x {n}");
    }
}

/// The operand pairs both parity tests sweep; `255 x 255` first exposed the `V` divergence.
/// See doc/adr-r2conc.md, "Test notes (`tests/live_regfile.rs`)".
const PAIRS: [(u8, u8); 7] = [
    (7, 13),
    (55, 13),
    (255, 255),
    (0, 200),
    (1, 1),
    (200, 0),
    (13, 27),
];

/// The third witness: arithmetic. The `> 255` pairs are load-bearing, since an executor that drops
/// the high byte passes `7 x 13` and fails here.
#[test]
fn multiply_matches_arithmetic_truth_not_merely_the_other_side() {
    let mut saw_high_byte = false;
    for (m, n) in [(7u8, 13u8), (55, 13), (255, 255), (13, 27), (99, 3)] {
        let init = multiply_init(m, n);
        let got = run_r2il(MULTIPLY, ORIGIN, HALT, &init).unwrap();
        let product = u16::from(m) * u16::from(n);
        let assembled = (u16::from(got.zp_high) << 8) | u16::from(got.zp_low);
        assert_eq!(assembled, product, "{m} x {n} != {product}");
        assert_eq!(got.a, got.zp_high, "STA $F2 must have stored A");
        saw_high_byte |= got.zp_high != 0;
    }
    assert!(
        saw_high_byte,
        "no case produced a non-zero high byte — the operands are too small to falsify anything"
    );
}

/// `ADC` with a carry-in and with a signed overflow: the cases the unfixed spec got wrong.
/// See doc/adr-r2conc.md, "A Ghidra 6502 spec defect".
#[test]
fn the_lifted_adc_matches_the_6502_on_carry_in_and_overflow() {
    // `CLC; ADC $F1; NOP` — a two-instruction body so we can drive the
    // carry-in ourselves, then halt.
    let adc_only: &[u8] = &[0x65, 0xF1, 0xEA];
    let halt = ORIGIN + 2;

    // Case 1, carry-out: A=0xFF, M=0x00, C_in=1 gives A=0x00, C=1.
    let init = Init {
        a: 0xFF,
        carry: true,
        zp: vec![(ZP_MCAND, 0x00)],
        ..Init::default()
    };
    let ghidra = run_r2il(adc_only, ORIGIN, halt, &init).unwrap();
    let real = run_oracle(adc_only, ORIGIN, halt, &init).unwrap();
    assert!(real.c, "a real 6502 carries out of 0xFF + 0 + 1");
    assert_eq!(ghidra, real, "the lift drops no carry-in");

    // Case 2, signed overflow: A=0x50, M=0x50, C_in=0 gives A=0xA0, V=1, C=0.
    let init = Init {
        a: 0x50,
        carry: false,
        zp: vec![(ZP_MCAND, 0x50)],
        ..Init::default()
    };
    let ghidra = run_r2il(adc_only, ORIGIN, halt, &init).unwrap();
    let real = run_oracle(adc_only, ORIGIN, halt, &init).unwrap();
    assert_eq!(ghidra.a, 0xA0, "the arithmetic result is not in dispute");
    assert!(
        real.v && !real.c,
        "a real 6502 sets V and clears C on 0x50 + 0x50"
    );
    assert_eq!(ghidra, real, "the lift computes V as signed overflow");
}

/// MEASURED: 6502 memory operands lift into `SpaceId::Ram`, the empirical half of the correction.
/// See doc/adr-r2conc.md, "`SlabState`".
#[test]
fn sixty_five_oh_two_memory_lifts_to_ram_not_to_a_custom_space() {
    let prog = pre_lift(MULTIPLY, ORIGIN).unwrap();
    let lsr = &prog[&0xC004].ops; // LSR $F0
    let mem_spaces: Vec<SpaceId> = lsr
        .iter()
        .filter_map(|op| match op {
            // A zero-page access lifts as a LOAD/STORE through a constant address, or a RAM copy;
            // both shapes are counted.
            R2ILOp::Load { space, addr, .. } | R2ILOp::Store { space, addr, .. }
                if addr.is_const() && addr.offset == 0xF0 =>
            {
                Some(*space)
            }
            R2ILOp::Copy { src, .. } if src.offset == 0xF0 => Some(src.space),
            R2ILOp::Copy { dst, .. } if dst.offset == 0xF0 => Some(dst.space),
            _ => None,
        })
        .collect();
    assert!(
        !mem_spaces.is_empty(),
        "LSR $F0 must touch zero-page $F0 — otherwise this test measures nothing"
    );
    for space in mem_spaces {
        assert_eq!(space, SpaceId::Ram, "6502 zero page must lift to Ram");
    }
}

/// MEASURED: the SLEIGH register space is sparse, so the facet binding is a PROJECTION, not a
/// byte-identity. Both halves are asserted so neither can rot.
#[test]
fn the_sleigh_register_space_is_sparse_so_the_facet_binding_is_a_projection() {
    let spec = build_arch_spec(SLA_6502, PSPEC_6502, "6502").unwrap();
    let extent = spec
        .registers
        .iter()
        .map(|r| r.offset as usize + r.size as usize)
        .max()
        .unwrap();
    assert!(
        extent > 12,
        "layout extent {extent} — if SLEIGH ever packs the 6502 into 12 bytes, \
         this projection note must be re-measured, not quietly kept"
    );
    // The SEMANTIC register file, which is what a facet register carries.
    let semantic: usize = ["A", "X", "Y", "P"]
        .iter()
        .chain(["PC", "SP"].iter())
        .map(|n| {
            spec.registers
                .iter()
                .find(|r| r.name == *n)
                .unwrap_or_else(|| panic!("no register {n}"))
                .size as usize
        })
        .sum();
    assert!(
        semantic <= 12,
        "the 6502's semantic register file is {semantic} bytes and must fit a V3 facet register"
    );
}

/// The pre-lift is only sound for non-self-modifying code, so prove it:
/// no store in the routine targets the routine's own address range.
#[test]
fn the_routine_never_writes_into_its_own_code() {
    let prog = pre_lift(MULTIPLY, ORIGIN).unwrap();
    let code = u64::from(ORIGIN)..u64::from(ORIGIN) + MULTIPLY.len() as u64;
    let mut stores = 0;
    for block in prog.values() {
        for op in &block.ops {
            // The statically known RAM write targets: a STORE through a
            // constant address, or a copy into a RAM varnode.
            let target = match op {
                R2ILOp::Store { space, addr, .. } if *space == SpaceId::Ram && addr.is_const() => {
                    addr.offset
                }
                R2ILOp::Copy { dst, .. } if dst.space == SpaceId::Ram => dst.offset,
                _ => continue,
            };
            stores += 1;
            assert!(
                !code.contains(&target),
                "store into own code at {target:#06x}"
            );
        }
    }
    assert!(stores > 0, "the routine must store SOMEWHERE, else vacuous");
}
