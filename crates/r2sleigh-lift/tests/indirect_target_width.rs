//! An indirect branch reads its target from a value; the lift keeps that value's width.
#![cfg(feature = "x86")]

use r2il::{R2ILOp, SpaceId};
use r2sleigh_lift::{Disassembler, TrustedSleighProfile};

/// The width of the `BranchInd` target `bytes` lift to in 32-bit mode.
fn indirect_width(bytes: &[u8]) -> u32 {
    let disasm = Disassembler::from_trusted_profile(TrustedSleighProfile::X86).expect("x86");
    let mut padded = bytes.to_vec();
    padded.resize(16, 0x90);
    let lifted = disasm
        .lift_genuine_block(&padded, 0x1000, bytes.len())
        .expect("lift");
    let ops = &lifted.block().ops;
    let target = ops.iter().find_map(|op| match op {
        R2ILOp::BranchInd { target } => Some(target.size),
        _ => None,
    });
    target.unwrap_or_else(|| panic!("{bytes:02x?} lifts to no BranchInd: {ops:?}"))
}

#[test]
fn a_16_bit_indirect_jump_reads_two_bytes() {
    // `jmp ax` (ia.sinc `goto [rm16]`): widening the operand to the address size would read EAX.
    assert_eq!(indirect_width(&[0x66, 0xff, 0xe0]), 2);
}

#[test]
fn a_32_bit_indirect_jump_reads_four_bytes() {
    assert_eq!(indirect_width(&[0xff, 0xe0]), 4);
}

#[test]
fn a_rip_relative_iat_call_loads_its_slot_from_a_constant_address() {
    use sleigh_config::processor_x86::{PSPEC_X86_64, SLA_X86_64};
    // `call qword ptr [rip+0x10]` at 0x1000: the slot is 0x1016, past the 6-byte instruction.
    let disasm = Disassembler::from_sla(SLA_X86_64, PSPEC_X86_64, "x86-64").expect("x86-64");
    let mut code = vec![0xff, 0x15, 0x10, 0x00, 0x00, 0x00];
    code.resize(16, 0x90);
    let ops = disasm.lift(&code, 0x1000).expect("lift").ops;
    // win32_census's `indirect_target_slot` relies on this shape (doc/adr-win32-census.md).
    let slot = ops.iter().find_map(|op| match op {
        R2ILOp::Load { addr, .. } if addr.space == SpaceId::Const => Some(addr.offset),
        _ => None,
    });
    assert_eq!(slot, Some(0x1016), "{ops:?}");
}
