//! An indirect branch reads its target from a value; the lift keeps that value's width.
#![cfg(feature = "x86")]

use r2il::R2ILOp;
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
