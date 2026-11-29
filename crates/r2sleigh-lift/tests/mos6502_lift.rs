//! The vendored 6502 specification, lifted and run through `r2il::eval` (ROADMAP D35, D28).
#![cfg(feature = "m6502")]

use r2il::eval::{Flow, State, step};
use r2il::{Endianness, R2ILOp};
use r2sleigh_lift::Disassembler;
use sleigh_config::processor_6502::{PSPEC_6502, SLA_65C02, SLA_6502, SLA_6510};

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

fn cmos() -> Disassembler {
    Disassembler::from_sla(SLA_65C02, PSPEC_6502, "65c02").expect("vendored 65C02")
}

/// A machine whose memory reads `preset` and zero elsewhere, with every register zero.
fn machine(disasm: &Disassembler, preset: &[(u64, u8)]) -> State<impl r2il::eval::Mapped + use<>> {
    let preset: Vec<(u64, u8)> = preset.to_vec();
    let memory = move |at: u64| {
        let found = preset.iter().find(|(address, _)| *address == at);
        Some(found.map_or(0, |(_, byte)| *byte))
    };
    let mut state = State::new(Endianness::Little, memory, 1 << 8).expect("state");
    for register in &disasm.arch_spec().registers {
        let (offset, size) = (register.offset, register.size);
        state.set_register(offset, size, 0).expect(&register.name);
    }
    state
}

/// Runs the one instruction at the start of `code`, lifted at `address`, to the flow that ends it.
fn exec(
    disasm: &Disassembler,
    state: &mut State<impl r2il::eval::Mapped>,
    code: &[u8],
    address: u64,
) -> Flow {
    let mut window = code.to_vec();
    window.resize(16, 0xea);
    let block = disasm.lift(&window, address).expect("lift");
    assert!(
        !block.ops.contains(&R2ILOp::Unimplemented),
        "{:?}",
        block.ops
    );
    for op in &block.ops {
        let flow = step(op, state);
        if flow != Flow::Next {
            return flow;
        }
    }
    Flow::Next
}

fn byte(state: &mut State<impl r2il::eval::Mapped>, address: u64) -> u128 {
    state.load(address, 1).expect("byte")
}

fn set(disasm: &Disassembler, state: &mut State<impl r2il::eval::Mapped>, name: &str, value: u128) {
    let (offset, size) = register(disasm, name);
    state.set_register(offset, size, value).expect(name);
}

fn transfer_to(flow: Flow) -> u64 {
    match flow {
        Flow::Transfer(transfer) => transfer.to,
        other => panic!("no transfer: {other:?}"),
    }
}

#[test]
fn the_stack_wraps_within_page_one() {
    let disasm = nmos();
    let mut state = machine(&disasm, &[]);
    set(&disasm, &mut state, "A", 0x42);
    // PHA with S = 0x00 writes $0100 and leaves S at 0xFF; PLA then reads $0100 back.
    assert_eq!(exec(&disasm, &mut state, &[0x48], 0x0200), Flow::Next);
    assert_eq!(byte(&mut state, 0x0100), 0x42);
    assert_eq!(read(&disasm, &state, "SP"), 0x01ff);
    set(&disasm, &mut state, "A", 0);
    assert_eq!(exec(&disasm, &mut state, &[0x68], 0x0201), Flow::Next);
    assert_eq!(read(&disasm, &state, "A"), 0x42);
    assert_eq!(read(&disasm, &state, "SP"), 0x0100);
}

#[test]
fn jsr_pushes_its_last_byte_and_rts_returns_past_it() {
    let disasm = nmos();
    let mut state = machine(&disasm, &[]);
    set(&disasm, &mut state, "SP", 0x01ff);
    // JSR $0300 at $0200 pushes $0202, high byte first.
    let flow = exec(&disasm, &mut state, &[0x20, 0x00, 0x03], 0x0200);
    assert_eq!(transfer_to(flow), 0x0300);
    assert_eq!(byte(&mut state, 0x01ff), 0x02);
    assert_eq!(byte(&mut state, 0x01fe), 0x02);
    assert_eq!(read(&disasm, &state, "SP"), 0x01fd);
    // RTS adds one to what it pulls.
    let flow = exec(&disasm, &mut state, &[0x60], 0x0300);
    assert_eq!(transfer_to(flow), 0x0203);
    assert_eq!(read(&disasm, &state, "SP"), 0x01ff);
}

#[test]
fn brk_pushes_the_address_past_its_padding_byte() {
    for (disasm, decimal) in [(nmos(), 1), (cmos(), 0)] {
        let mut state = machine(&disasm, &[(0xfffe, 0x00), (0xffff, 0x80)]);
        set(&disasm, &mut state, "SP", 0x01ff);
        set(&disasm, &mut state, "D", 1);
        let mut window = vec![0x00, 0xea];
        window.resize(16, 0xea);
        // The signature byte after the opcode is part of the instruction.
        assert_eq!(disasm.lift(&window, 0x0201).expect("lift").size, 2);
        let flow = exec(&disasm, &mut state, &[0x00, 0xea], 0x0201);
        assert_eq!(transfer_to(flow), 0x8000);
        assert_eq!(byte(&mut state, 0x01ff), 0x02);
        assert_eq!(byte(&mut state, 0x01fe), 0x03);
        assert_eq!(byte(&mut state, 0x01fd) & 0x08, 0x08, "D as pushed");
        // The 65C02 clears D on entry to the handler; the NMOS part leaves it.
        assert_eq!(read(&disasm, &state, "D"), decimal);
    }
}

#[test]
fn php_always_pushes_bit_4_set() {
    // PHP; PLA with every flag clear: the CPU pushes $30 (bits 5 and 4), whatever B holds.
    for disasm in [nmos(), cmos()] {
        let mut state = machine(&disasm, &[]);
        set(&disasm, &mut state, "SP", 0x01ff);
        exec(&disasm, &mut state, &[0x08], 0x0200);
        exec(&disasm, &mut state, &[0x68], 0x0201);
        assert_eq!(read(&disasm, &state, "A"), 0x30);
    }
}

#[test]
fn zero_page_pointers_wrap_within_page_zero() {
    // The pointer at $FF reads its high byte from $00, not $0100.
    let memory = [
        (0x00ff, 0x34),
        (0x0000, 0x12),
        (0x1234, 0x99),
        (0x1235, 0x77),
    ];
    let disasm = nmos();
    let mut state = machine(&disasm, &memory);
    exec(&disasm, &mut state, &[0xa1, 0xff], 0x0200); // LDA ($FF,X), X = 0
    assert_eq!(read(&disasm, &state, "A"), 0x99);
    set(&disasm, &mut state, "Y", 1);
    exec(&disasm, &mut state, &[0xb1, 0xff], 0x0202); // LDA ($FF),Y
    assert_eq!(read(&disasm, &state, "A"), 0x77);
    let disasm = cmos();
    let mut state = machine(&disasm, &memory);
    exec(&disasm, &mut state, &[0xb2, 0xff], 0x0200); // LDA ($FF)
    assert_eq!(read(&disasm, &state, "A"), 0x99);
}

#[test]
fn an_nmos_indirect_jump_does_not_carry_into_the_high_byte() {
    let memory = [(0x12ff, 0x34), (0x1200, 0x56), (0x1300, 0x78)];
    for (disasm, to) in [(nmos(), 0x5634), (cmos(), 0x7834)] {
        let mut state = machine(&disasm, &memory);
        let flow = exec(&disasm, &mut state, &[0x6c, 0xff, 0x12], 0x0200);
        assert_eq!(transfer_to(flow), to);
    }
}

#[test]
fn trb_and_tsb_set_zero_from_the_test_not_the_result() {
    // A = $0F against $F0: no bits in common, so Z = 1 whatever is written back.
    for (opcode, written) in [(0x04u8, 0xff), (0x14, 0xf0)] {
        let disasm = cmos();
        let mut state = machine(&disasm, &[(0x0010, 0xf0)]);
        set(&disasm, &mut state, "A", 0x0f);
        exec(&disasm, &mut state, &[opcode, 0x10], 0x0200);
        assert_eq!(byte(&mut state, 0x0010), written, "{opcode:02x}");
        assert_eq!(read(&disasm, &state, "Z"), 1, "{opcode:02x}");
    }
}

/// A, C, N, V and Z after `code` with D set, on the NMOS 6502 or the 65C02.
fn decimal(code: &[u8], cmos_part: bool) -> [u128; 5] {
    let disasm = if cmos_part { cmos() } else { nmos() };
    let mut program = vec![0xf8]; // SED
    program.extend_from_slice(code);
    let (disasm, state) = run_on(disasm, &program);
    ["A", "C", "N", "V", "Z"].map(|name| read(&disasm, &state, name))
}

#[test]
fn decimal_adc_and_sbc_match_both_cpus() {
    // [A, C, N, V, Z] per Bruce Clark's "Decimal Mode" (6502.org); CLC = 18, SEC = 38.
    // Expected values come from a direct transcription of the tutorial's sequences 1 to 4.
    let cases: [(&[u8], [u128; 5], [u128; 5]); 12] = [
        (
            &[0x18, 0xa9, 0x09, 0x69, 0x01],
            [0x10, 0, 0, 0, 0],
            [0x10, 0, 0, 0, 0],
        ),
        (
            &[0x18, 0xa9, 0x58, 0x69, 0x46],
            [0x04, 1, 1, 1, 0],
            [0x04, 1, 0, 1, 0],
        ),
        (
            &[0x18, 0xa9, 0x79, 0x69, 0x10],
            [0x89, 0, 1, 1, 0],
            [0x89, 0, 1, 1, 0],
        ),
        (
            &[0x38, 0xa9, 0x99, 0x69, 0x00],
            [0x00, 1, 1, 0, 0],
            [0x00, 1, 0, 0, 1],
        ),
        (
            &[0x18, 0xa9, 0x90, 0x69, 0x90],
            [0x80, 1, 0, 1, 0],
            [0x80, 1, 1, 1, 0],
        ),
        (
            &[0x38, 0xa9, 0x46, 0xe9, 0x12],
            [0x34, 1, 0, 0, 0],
            [0x34, 1, 0, 0, 0],
        ),
        (
            &[0x38, 0xa9, 0x12, 0xe9, 0x21],
            [0x91, 0, 1, 0, 0],
            [0x91, 0, 1, 0, 0],
        ),
        (
            &[0x38, 0xa9, 0x00, 0xe9, 0x21],
            [0x79, 0, 1, 0, 0],
            [0x79, 0, 0, 0, 0],
        ),
        (
            &[0x38, 0xa9, 0x40, 0xe9, 0x13],
            [0x27, 1, 0, 0, 0],
            [0x27, 1, 0, 0, 0],
        ),
        (
            &[0x18, 0xa9, 0x32, 0xe9, 0x02],
            [0x29, 1, 0, 0, 0],
            [0x29, 1, 0, 0, 0],
        ),
        (
            &[0x38, 0xa9, 0x81, 0x69, 0x92],
            [0x74, 1, 0, 1, 0],
            [0x74, 1, 0, 1, 0],
        ),
        (
            &[0x38, 0xa9, 0x80, 0xe9, 0x01],
            [0x79, 1, 0, 1, 0],
            [0x79, 1, 0, 1, 0],
        ),
    ];
    for (code, nmos_flags, cmos_flags) in cases {
        assert_eq!(decimal(code, false), nmos_flags, "{code:02x?} nmos");
        assert_eq!(decimal(code, true), cmos_flags, "{code:02x?} cmos");
    }
}

fn mos6510() -> Disassembler {
    Disassembler::from_sla(SLA_6510, PSPEC_6502, "6510").expect("vendored 6510")
}

/// The named registers after one 6510 instruction, from preset registers and memory.
fn undocumented(
    code: &[u8],
    registers: &[(&str, u128)],
    memory: &[(u64, u8)],
) -> (Disassembler, State<impl r2il::eval::Mapped + use<>>) {
    let disasm = mos6510();
    let mut state = machine(&disasm, memory);
    for (name, value) in registers {
        set(&disasm, &mut state, name, *value);
    }
    assert_eq!(
        exec(&disasm, &mut state, code, 0x0200),
        Flow::Next,
        "{code:02x?}"
    );
    (disasm, state)
}

// (code, registers in, memory in, register expectations, byte at $10 after)
type Case6510 = (
    &'static [u8],
    &'static [(&'static str, u128)],
    u8,
    &'static [(&'static str, u128)],
    u8,
);
const UNDOCUMENTED: [Case6510; 12] = [
    (
        &[0xa7, 0x10],
        &[],
        0x80,
        &[("A", 0x80), ("X", 0x80), ("N", 1)],
        0x80,
    ), // LAX
    (&[0x87, 0x10], &[("A", 0xf0), ("X", 0x3c)], 0x00, &[], 0x30), // SAX
    (
        &[0xc7, 0x10],
        &[("A", 0x04)],
        0x05,
        &[("Z", 1), ("C", 1)],
        0x04,
    ), // DCP
    (
        &[0xe7, 0x10],
        &[("A", 0x10), ("C", 1)],
        0x04,
        &[("A", 0x0b), ("C", 1)],
        0x05,
    ), // ISC
    (
        &[0x07, 0x10],
        &[("A", 0x02)],
        0x81,
        &[("A", 0x02), ("C", 1)],
        0x02,
    ), // SLO
    (
        &[0x27, 0x10],
        &[("A", 0xff), ("C", 1)],
        0x81,
        &[("A", 0x03), ("C", 1)],
        0x03,
    ), // RLA
    (
        &[0x47, 0x10],
        &[("A", 0x01)],
        0x03,
        &[("A", 0x00), ("C", 1), ("Z", 1)],
        0x01,
    ), // SRE
    (
        &[0x67, 0x10],
        &[("A", 0x10), ("C", 1)],
        0x02,
        &[("A", 0x91), ("C", 0), ("N", 1)],
        0x81,
    ), // RRA
    (
        &[0x0b, 0x80],
        &[("A", 0xff)],
        0x00,
        &[("A", 0x80), ("N", 1), ("C", 1)],
        0x00,
    ), // ANC
    (
        &[0x4b, 0x03],
        &[("A", 0xff)],
        0x00,
        &[("A", 0x01), ("C", 1)],
        0x00,
    ), // ALR
    (
        &[0x6b, 0xff],
        &[("A", 0xc0)],
        0x00,
        &[("A", 0x60), ("C", 1), ("V", 0), ("N", 0)],
        0x00,
    ), // ARR
    (
        &[0xcb, 0x02],
        &[("A", 0x0f), ("X", 0x05)],
        0x00,
        &[("X", 0x03), ("C", 1)],
        0x00,
    ), // SBX
];

#[test]
fn the_6510_executes_the_stable_undocumented_opcodes() {
    for (code, registers, before, expected, after) in UNDOCUMENTED {
        let (disasm, mut state) = undocumented(code, registers, &[(0x0010, before)]);
        for (name, value) in expected {
            assert_eq!(read(&disasm, &state, name), *value, "{code:02x?} {name}");
        }
        assert_eq!(
            byte(&mut state, 0x0010),
            u128::from(after),
            "{code:02x?} $10"
        );
    }
}

#[test]
fn las_ands_memory_with_the_stack_pointer() {
    let memory = [(0x1004, 0xf0)];
    let (disasm, state) = undocumented(&[0xbb, 0x00, 0x10], &[("Y", 4), ("S", 0x3c)], &memory);
    for name in ["A", "X", "S"] {
        assert_eq!(read(&disasm, &state, name), 0x30, "{name}");
    }
}

#[test]
fn the_undocumented_nops_take_their_operand_bytes() {
    let disasm = mos6510();
    for (code, size) in [
        (&[0x1a][..], 1),
        (&[0x80, 0x00], 2),
        (&[0x14, 0x00], 2),
        (&[0x1c, 0x00, 0x10], 3),
    ] {
        let mut window = code.to_vec();
        window.resize(16, 0xea);
        let block = disasm.lift(&window, 0x0200).expect("lift");
        assert_eq!(block.size as usize, size, "{code:02x?}");
    }
}

#[test]
fn a_jam_never_falls_through() {
    let disasm = mos6510();
    let mut state = machine(&disasm, &[]);
    let flow = exec(&disasm, &mut state, &[0x02], 0x0200);
    assert!(
        matches!(flow, Flow::Stop(_)) || transfer_to(flow) == 0x0200,
        "{flow:?}"
    );
}

#[test]
fn the_plain_6502_does_not_decode_them() {
    let mut window = vec![0xa7, 0x10];
    window.resize(16, 0xea);
    // Either the lift refuses the byte or it lifts to an unimplemented op.
    if let Ok(block) = nmos().lift(&window, 0x0200) {
        assert!(
            block.ops.contains(&R2ILOp::Unimplemented),
            "{:?}",
            block.ops
        );
    }
}
