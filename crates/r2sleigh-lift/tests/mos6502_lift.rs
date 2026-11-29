//! The vendored 6502 specification, lifted and run through `r2il::eval` (ROADMAP D35, D28).
#![cfg(feature = "m6502")]

use r2il::eval::{Flow, State, step};
use r2il::{Endianness, R2ILOp};
use r2sleigh_lift::Disassembler;
use sleigh_config::processor_6502::{PSPEC_6502, SLA_65C02, SLA_6502};

fn nmos() -> Disassembler {
    Disassembler::from_sla(SLA_6502, PSPEC_6502, "6502").expect("vendored 6502 specification")
}

/// A register's (offset, size) as the specification declares it.
fn register(disasm: &Disassembler, name: &str) -> (u64, u32) {
    let found = disasm
        .arch_spec()
        .registers
        .iter()
        .find(|register| register.name == name)
        .unwrap_or_else(|| panic!("the 6502 declares {name}"));
    (found.offset, found.size)
}

/// Runs `code` from address 0x0200, one instruction at a time, with every register zero.
fn run(code: &[u8]) -> (Disassembler, State<impl r2il::eval::Mapped + use<>>) {
    run_on(nmos(), code)
}

/// As [`run`], on the given disassembler.
fn run_on(
    disasm: Disassembler,
    code: &[u8],
) -> (Disassembler, State<impl r2il::eval::Mapped + use<>>) {
    let memory = |_: u64| Some(0u8);
    let mut state = State::new(Endianness::Little, memory, 1 << 8).expect("state");
    for register in &disasm.arch_spec().registers {
        let (offset, size) = (register.offset, register.size);
        state.set_register(offset, size, 0).expect(&register.name);
    }
    let mut offset = 0;
    while offset < code.len() {
        let mut window = code[offset..].to_vec();
        window.resize(16, 0xea);
        let block = disasm.lift(&window, 0x0200 + offset as u64).expect("lift");
        assert!(
            !block.ops.contains(&R2ILOp::Unimplemented),
            "{:?}",
            block.ops
        );
        for op in &block.ops {
            assert_eq!(step(op, &mut state), Flow::Next, "{op:?}");
        }
        offset += block.size as usize;
    }
    (disasm, state)
}

fn read(disasm: &Disassembler, state: &State<impl r2il::eval::Mapped>, name: &str) -> u128 {
    let (offset, size) = register(disasm, name);
    state.register(offset, size).expect(name)
}

#[test]
fn adc_immediate_wraps_and_sets_the_carry() {
    // LDA #$FF; ADC #$02: 0xFF + 0x02 = 0x101, so A is 0x01 with the carry out.
    let (disasm, state) = run(&[0xa9, 0xff, 0x69, 0x02]);
    assert_eq!(read(&disasm, &state, "A"), 0x01);
    assert_eq!(read(&disasm, &state, "C"), 1);
    assert_eq!(read(&disasm, &state, "Z"), 0);
    assert_eq!(read(&disasm, &state, "N"), 0);
}

#[test]
fn lda_zero_sets_zero_and_clears_negative() {
    let (disasm, state) = run(&[0xa9, 0x80, 0xa9, 0x00]);
    assert_eq!(read(&disasm, &state, "A"), 0);
    assert_eq!(read(&disasm, &state, "Z"), 1);
    assert_eq!(read(&disasm, &state, "N"), 0);
}

#[test]
fn ldx_then_dex_counts_down_into_negative() {
    // LDX #$00; DEX: X wraps to 0xFF, which reads as negative.
    let (disasm, state) = run(&[0xa2, 0x00, 0xca]);
    assert_eq!(read(&disasm, &state, "X"), 0xff);
    assert_eq!(read(&disasm, &state, "N"), 1);
    assert_eq!(read(&disasm, &state, "Z"), 0);
}

/// A, C and V after `code`, on the NMOS 6502 or the 65C02.
fn acv(code: &[u8], cmos: bool) -> (u128, u128, u128) {
    let disasm = if cmos {
        Disassembler::from_sla(SLA_65C02, PSPEC_6502, "65c02").expect("vendored 65C02")
    } else {
        nmos()
    };
    let (disasm, state) = run_on(disasm, code);
    let flag = |name| read(&disasm, &state, name);
    (flag("A"), flag("C"), flag("V"))
}

#[test]
fn adc_and_sbc_flags_match_the_cpu() {
    // (code, A, C, V); SEC = 38, CLC = 18, LDA # = A9, ADC # = 69, SBC # = E9.
    let cases: [(&[u8], u128, u128, u128); 7] = [
        (&[0x38, 0xa9, 0xff, 0x69, 0x00], 0x00, 1, 0),
        (&[0x18, 0xa9, 0x50, 0x69, 0x50], 0xa0, 0, 1),
        (&[0x18, 0xa9, 0x80, 0x69, 0xff], 0x7f, 1, 1),
        (&[0x18, 0xa9, 0x01, 0x69, 0x01], 0x02, 0, 0),
        (&[0x38, 0xa9, 0x05, 0xe9, 0x03], 0x02, 1, 0),
        (&[0x38, 0xa9, 0x00, 0xe9, 0x01], 0xff, 0, 0),
        (&[0x18, 0xa9, 0x05, 0xe9, 0x05], 0xff, 0, 0),
    ];
    for cmos in [false, true] {
        for (code, a, c, v) in cases {
            assert_eq!(acv(code, cmos), (a, c, v), "{code:02x?} cmos={cmos}");
        }
    }
}

#[test]
fn the_65c02_zero_page_indirect_forms_carry_correctly() {
    // SEC; LDA #$FF; ADC ($00) and SEC; LDA #$05; SBC ($00): memory reads 0.
    assert_eq!(acv(&[0x38, 0xa9, 0xff, 0x72, 0x00], true).1, 1);
    assert_eq!(acv(&[0x38, 0xa9, 0x05, 0xf2, 0x00], true).1, 1);
}
