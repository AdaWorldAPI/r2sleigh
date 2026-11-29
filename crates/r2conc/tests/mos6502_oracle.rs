//! A hand-written, independent 6502 reference oracle (a subset, not cycle-accurate).
//! See doc/adr-mos6502-oracle.md, "Purpose and independence".

// Public API for the separate differential harness; unused by these tests.
// See doc/adr-mos6502-oracle.md, "Harness surface".
#![allow(dead_code)]

/// Packed status register bits `N V 1 B D I Z C`.
/// See doc/adr-mos6502-oracle.md, "Status register layout".
pub mod flag {
    pub const N: u8 = 0b1000_0000;
    pub const V: u8 = 0b0100_0000;
    pub const UNUSED: u8 = 0b0010_0000;
    #[allow(dead_code)]
    pub const B: u8 = 0b0001_0000;
    #[allow(dead_code)]
    pub const D: u8 = 0b0000_1000;
    #[allow(dead_code)]
    pub const I: u8 = 0b0000_0100;
    pub const Z: u8 = 0b0000_0010;
    pub const C: u8 = 0b0000_0001;
}

/// A minimal, deliberately obvious MOS 6502 reference emulator.
/// See doc/adr-mos6502-oracle.md, "Emulator scope".
pub struct Mos6502 {
    pub a: u8,
    pub x: u8,
    pub y: u8,
    pub sp: u8,
    pub pc: u16,
    /// Packed status register; see [`flag`] for bit positions.
    pub p: u8,
    pub mem: [u8; 65536],
    /// Count of *instructions retired* by [`Mos6502::step`], not machine
    /// cycles. See the module doc's "Epistemic status" section.
    pub cycles: u64,
}

impl Mos6502 {
    /// A reset-like machine with `sp` at the post-reset value `0xFD`.
    /// See doc/adr-mos6502-oracle.md, "Reset state".
    pub fn new() -> Self {
        Mos6502 {
            a: 0,
            x: 0,
            y: 0,
            sp: 0xFD,
            pc: 0,
            // Bit 5 is unused and conventionally always reads as 1.
            p: flag::UNUSED,
            mem: [0u8; 65536],
            cycles: 0,
        }
    }

    /// Copy `bytes` into memory at `at`; does not touch `pc` or registers.
    /// See doc/adr-mos6502-oracle.md, "Loading programs".
    pub fn load(&mut self, at: u16, bytes: &[u8]) {
        let start = at as usize;
        for (i, b) in bytes.iter().enumerate() {
            // Wrap around the 64K address space rather than panicking, to
            // mirror how a real 6502's address bus wraps.
            self.mem[(start + i) & 0xFFFF] = *b;
        }
    }

    pub fn get_flag(&self, mask: u8) -> bool {
        self.p & mask != 0
    }

    pub fn set_flag(&mut self, mask: u8, value: bool) {
        if value {
            self.p |= mask;
        } else {
            self.p &= !mask;
        }
    }

    /// Set Z and N from an 8-bit result.
    /// See doc/adr-mos6502-oracle.md, "Z and N flags".
    fn set_zn(&mut self, result: u8) {
        self.set_flag(flag::Z, result == 0);
        self.set_flag(flag::N, result & 0x80 != 0);
    }

    fn fetch_u8(&mut self) -> u8 {
        let b = self.mem[self.pc as usize];
        self.pc = self.pc.wrapping_add(1);
        b
    }

    /// Binary-mode ADC of `m` into A; V from the operand signs, not the carry-in.
    fn adc(&mut self, m: u8) {
        let a_old = self.a;
        let carry_in: u16 = if self.get_flag(flag::C) { 1 } else { 0 };
        let sum: u16 = a_old as u16 + m as u16 + carry_in;
        let result = sum as u8;
        let overflow = (a_old ^ result) & (m ^ result) & 0x80 != 0;
        self.a = result;
        self.set_flag(flag::C, sum > 0xFF);
        self.set_flag(flag::V, overflow);
        self.set_zn(self.a);
    }

    /// Execute one instruction; `Err` names any unimplemented opcode.
    /// See doc/adr-mos6502-oracle.md, "Step semantics".
    pub fn step(&mut self) -> Result<(), String> {
        let opcode = self.fetch_u8();
        match opcode {
            // LDA #imm: loads A, sets Z/N. See doc/adr-mos6502-oracle.md, "LDA immediate".
            0xA9 => {
                let v = self.fetch_u8();
                self.a = v;
                self.set_zn(self.a);
            }

            // LDX #imm: loads X, sets Z/N. See doc/adr-mos6502-oracle.md, "LDX immediate".
            0xA2 => {
                let v = self.fetch_u8();
                self.x = v;
                self.set_zn(self.x);
            }

            // LSR zp: bit 0 goes to C, N is always cleared.
            // See doc/adr-mos6502-oracle.md, "LSR zero page".
            0x46 => {
                let addr = self.fetch_u8() as usize;
                let v = self.mem[addr];
                let carry_out = v & 0x01 != 0;
                let result = v >> 1;
                self.mem[addr] = result;
                self.set_flag(flag::C, carry_out);
                self.set_zn(result);
            }

            // BCC: offset is relative to the next instruction; taken iff C is clear.
            // See doc/adr-mos6502-oracle.md, "BCC relative".
            0x90 => {
                let offset = self.fetch_u8() as i8;
                // self.pc already points past the two-byte instruction.
                if !self.get_flag(flag::C) {
                    self.pc = (self.pc as i32 + offset as i32) as u16;
                }
            }

            // CLC: clears C only. See doc/adr-mos6502-oracle.md, "CLC".
            0x18 => {
                self.set_flag(flag::C, false);
            }

            // ADC zp: binary only; V uses the operand signs, not the carry-in.
            // See doc/adr-mos6502-oracle.md, "ADC zero page".
            0x65 => {
                let addr = self.fetch_u8() as usize;
                self.adc(self.mem[addr]);
            }

            // ROR A: 9-bit rotate through C.
            // See doc/adr-mos6502-oracle.md, "ROR accumulator".
            0x6A => {
                let old_carry_in: u8 = if self.get_flag(flag::C) { 0x80 } else { 0 };
                let new_carry_out = self.a & 0x01 != 0;
                self.a = (self.a >> 1) | old_carry_in;
                self.set_flag(flag::C, new_carry_out);
                self.set_zn(self.a);
            }

            // ROR zp: as ROR A on memory. See doc/adr-mos6502-oracle.md, "ROR zero page".
            0x66 => {
                let addr = self.fetch_u8() as usize;
                let v = self.mem[addr];
                let old_carry_in: u8 = if self.get_flag(flag::C) { 0x80 } else { 0 };
                let new_carry_out = v & 0x01 != 0;
                let result = (v >> 1) | old_carry_in;
                self.mem[addr] = result;
                self.set_flag(flag::C, new_carry_out);
                self.set_zn(result);
            }

            // DEX: wraps at 8 bits, leaves C alone.
            // See doc/adr-mos6502-oracle.md, "DEX".
            0xCA => {
                self.x = self.x.wrapping_sub(1);
                self.set_zn(self.x);
            }

            // BNE: as BCC, taken iff Z is clear. See doc/adr-mos6502-oracle.md, "BNE relative".
            0xD0 => {
                let offset = self.fetch_u8() as i8;
                if !self.get_flag(flag::Z) {
                    self.pc = (self.pc as i32 + offset as i32) as u16;
                }
            }

            // STA zp: affects no flags. See doc/adr-mos6502-oracle.md, "STA zero page".
            0x85 => {
                let addr = self.fetch_u8() as usize;
                self.mem[addr] = self.a;
            }

            // NOP: the only legitimate no-op. See doc/adr-mos6502-oracle.md, "NOP".
            0xEA => {}

            other => {
                return Err(format!("unimplemented opcode: {other:#04X}"));
            }
        }

        self.cycles += 1;
        Ok(())
    }

    /// Step until `pc == stop`; `Err` after `max_steps` or on a step error.
    /// See doc/adr-mos6502-oracle.md, "Bounded run".
    pub fn run_until_pc(&mut self, stop: u16, max_steps: u64) -> Result<u64, String> {
        let mut executed: u64 = 0;
        while self.pc != stop {
            if executed >= max_steps {
                return Err(format!(
                    "run_until_pc: exceeded max_steps ({max_steps}) before reaching pc={stop:#06X}; \
                     stopped at pc={:#06X}",
                    self.pc
                ));
            }
            self.step()?;
            executed += 1;
        }
        Ok(executed)
    }
}

impl Default for Mos6502 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The eight-case ADC signed-overflow table, each starting carry-clear.
    /// See doc/adr-mos6502-oracle.md, "ADC overflow known-answer table".
    #[test]
    fn adc_overflow_known_answer_vectors() {
        // (a, operand, expected_result, expected_v, expected_c)
        let cases: [(u8, u8, u8, bool, bool); 8] = [
            // 0x50 (+80) + 0x10 (+16) = 0x60 (+96): no overflow, in range.
            (0x50, 0x10, 0x60, false, false),
            // 0x50 (+80) + 0x50 (+80) = 0xA0 (wraps to -96 signed):
            // positive + positive producing a negative result -> overflow.
            (0x50, 0x50, 0xA0, true, false),
            // 0x50 (+80) + 0x90 (-112) = 0xE0 (-32 signed): operands
            // differ in sign, so overflow cannot occur.
            (0x50, 0x90, 0xE0, false, false),
            // 0x50 (+80) + 0xD0 (-48) = 0x120 -> 0x20 (+32), carry out.
            // Operands differ in sign, so no overflow, despite the carry.
            (0x50, 0xD0, 0x20, false, true),
            // 0xD0 (-48) + 0x10 (+16) = 0xE0 (-32): operands differ in
            // sign, no overflow.
            (0xD0, 0x10, 0xE0, false, false),
            // 0xD0 (-48) + 0x50 (+80) = 0x120 -> 0x20 (+32), carry out.
            // Operands differ in sign, no overflow.
            (0xD0, 0x50, 0x20, false, true),
            // 0xD0 + 0x90 = 0x160 -> 0x60, carry out: both negative, result positive.
            // See doc/adr-mos6502-oracle.md, "ADC overflow cases".
            (0xD0, 0x90, 0x60, true, true),
            // 0xD0 + 0xD0 = 0x1A0 -> 0xA0, carry out: both negative, still negative.
            // See doc/adr-mos6502-oracle.md, "ADC overflow cases".
            (0xD0, 0xD0, 0xA0, false, true),
        ];

        for (i, (a, operand, expected_result, expected_v, expected_c)) in
            cases.into_iter().enumerate()
        {
            let mut cpu = Mos6502::new();
            cpu.a = a;
            cpu.mem[0x10] = operand;
            cpu.set_flag(flag::C, false); // every case starts carry-clear
            cpu.pc = 0x0200;
            // ADC $10
            cpu.load(0x0200, &[0x65, 0x10]);
            cpu.step().unwrap();

            assert_eq!(
                cpu.a, expected_result,
                "case {i}: {a:#04X} + {operand:#04X} -> expected result {expected_result:#04X}, got {:#04X}",
                cpu.a
            );
            assert_eq!(
                cpu.get_flag(flag::V),
                expected_v,
                "case {i}: {a:#04X} + {operand:#04X} -> expected V={expected_v}, got {}",
                cpu.get_flag(flag::V)
            );
            assert_eq!(
                cpu.get_flag(flag::C),
                expected_c,
                "case {i}: {a:#04X} + {operand:#04X} -> expected C={expected_c}, got {}",
                cpu.get_flag(flag::C)
            );
        }
    }

    #[test]
    fn lsr_sets_carry_from_shifted_out_bit() {
        // 0x03 (0b0000_0011) shifted right: bit0 = 1 -> carry set,
        // result = 0b0000_0001 = 0x01.
        let mut cpu = Mos6502::new();
        cpu.mem[0x20] = 0x03;
        cpu.set_flag(flag::C, false);
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x46, 0x20]); // LSR $20
        cpu.step().unwrap();
        assert_eq!(cpu.mem[0x20], 0x01);
        assert!(cpu.get_flag(flag::C), "bit0 was 1, carry must be set");
    }

    #[test]
    fn lsr_clears_carry_when_shifted_out_bit_is_zero() {
        // 0x02 (0b0000_0010) shifted right: bit0 = 0 -> carry cleared,
        // result = 0b0000_0001 = 0x01.
        let mut cpu = Mos6502::new();
        cpu.mem[0x20] = 0x02;
        cpu.set_flag(flag::C, true); // start set, to prove it gets cleared
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x46, 0x20]); // LSR $20
        cpu.step().unwrap();
        assert_eq!(cpu.mem[0x20], 0x01);
        assert!(!cpu.get_flag(flag::C), "bit0 was 0, carry must be cleared");
    }

    #[test]
    fn ror_accumulator_rotates_incoming_carry_into_bit7() {
        // A = 0x00, carry in = 1 -> new bit7 = 1, so A becomes 0x80.
        // The old bit0 of A (0) becomes the new carry, so carry clears.
        let mut cpu = Mos6502::new();
        cpu.a = 0x00;
        cpu.set_flag(flag::C, true);
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x6A]); // ROR A
        cpu.step().unwrap();
        assert_eq!(cpu.a, 0x80, "incoming carry must land in bit7");
        assert!(
            !cpu.get_flag(flag::C),
            "old bit0 of A was 0, new carry must be cleared"
        );
    }

    #[test]
    fn ror_zeropage_does_not_set_bit7_when_carry_in_is_clear() {
        // M = 0x01, carry in = 0 -> new bit7 = 0. Old bit0 of M (1)
        // becomes the new carry, so carry sets. Result = 0x00.
        let mut cpu = Mos6502::new();
        cpu.mem[0x30] = 0x01;
        cpu.set_flag(flag::C, false);
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x66, 0x30]); // ROR $30
        cpu.step().unwrap();
        assert_eq!(
            cpu.mem[0x30], 0x00,
            "no incoming carry, bit7 of result must be 0"
        );
        assert!(
            cpu.get_flag(flag::C),
            "old bit0 of M was 1, new carry must be set"
        );
    }

    #[test]
    fn backward_branch_taken_lands_at_exact_target_pc() {
        // BCC -4 at 0x0200 targets 0x0202 - 4 = 0x01FE.
        // See doc/adr-mos6502-oracle.md, "Backward branch taken".
        let mut cpu = Mos6502::new();
        cpu.set_flag(flag::C, false); // BCC branches when C is clear
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x90, 0xFC]);
        cpu.step().unwrap();
        assert_eq!(
            cpu.pc, 0x01FE,
            "backward branch must land at (address-after-instruction) + offset"
        );
    }

    #[test]
    fn backward_branch_not_taken_falls_through_to_next_instruction() {
        // Same program with C set: no offset applied, pc ends at 0x0202.
        // See doc/adr-mos6502-oracle.md, "Backward branch not taken".
        let mut cpu = Mos6502::new();
        cpu.set_flag(flag::C, true); // condition false: no branch
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x90, 0xFC]);
        cpu.step().unwrap();
        assert_eq!(
            cpu.pc, 0x0202,
            "branch not taken must fall through to the very next instruction"
        );
    }

    #[test]
    fn unimplemented_opcode_refuses_loudly_and_names_itself() {
        // 0x00 (BRK) is deliberately not in the implemented set.
        let mut cpu = Mos6502::new();
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x00]);
        let err = cpu.step().expect_err("BRK (0x00) must not be implemented");
        assert!(
            err.contains("0x00") || err.to_uppercase().contains("0X00"),
            "error must name the unimplemented opcode in hex, got: {err}"
        );
    }

    #[test]
    fn run_until_pc_reports_error_instead_of_looping_forever() {
        // BNE -2 loops on itself forever; the stop pc is unreachable.
        // See doc/adr-mos6502-oracle.md, "Loop guard".
        let mut cpu = Mos6502::new();
        cpu.set_flag(flag::Z, false); // BNE branches while Z stays clear
        cpu.pc = 0x0200;
        // BNE -2: branches back to itself forever (0x0202 - 2 = 0x0200).
        cpu.load(0x0200, &[0xD0, 0xFE]);
        let result = cpu.run_until_pc(0x9999, 1000);
        assert!(
            result.is_err(),
            "a program that never reaches the stop pc must error, not hang"
        );
    }

    #[test]
    fn clc_and_dex_and_sta_and_nop_do_the_obvious_thing() {
        // CLC, DEX, STA and NOP, with no dedicated flag test of their own.
        // See doc/adr-mos6502-oracle.md, "Remaining instructions sweep".
        let mut cpu = Mos6502::new();
        cpu.set_flag(flag::C, true);
        cpu.x = 0x01;
        cpu.a = 0x42;
        cpu.pc = 0x0200;
        cpu.load(0x0200, &[0x18, 0xCA, 0x85, 0x40, 0xEA]);

        cpu.step().unwrap(); // CLC
        assert!(!cpu.get_flag(flag::C));

        cpu.step().unwrap(); // DEX: 0x01 -> 0x00
        assert_eq!(cpu.x, 0x00);
        assert!(cpu.get_flag(flag::Z));
        assert!(!cpu.get_flag(flag::N));

        cpu.step().unwrap(); // STA $40
        assert_eq!(cpu.mem[0x40], 0x42);

        let pc_before_nop = cpu.pc;
        cpu.step().unwrap(); // NOP
        assert_eq!(cpu.pc, pc_before_nop + 1);
    }
}
