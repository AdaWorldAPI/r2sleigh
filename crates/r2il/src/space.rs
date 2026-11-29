//! Address space definitions for r2il.
//!
//! Address spaces define where data lives: RAM, registers, temporaries, or constants.

use serde::{Deserialize, Serialize};

use crate::{Endianness, MemoryClass, MemoryPermissions, MemoryRange};

/// Identifier for an address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum SpaceId {
    /// Main memory (RAM)
    #[default]
    Ram,
    /// Processor registers
    Register,
    /// Temporary/unique storage for intermediate values
    Unique,
    /// Constant/immediate values
    Const,
    /// Custom space with a stable, name-derived id (never an index or pointer).
    /// See doc/adr-address-spaces.md, "Custom space ids".
    Custom(u32),
    /// A space handle the lifter could not resolve; payload-free and never persistable.
    /// See doc/adr-address-spaces.md, "Unresolved spaces".
    Unresolved,
}

impl SpaceId {
    /// Returns true if this is the constant space.
    pub fn is_const(&self) -> bool {
        matches!(self, SpaceId::Const)
    }

    /// Returns true if this is a memory space (RAM).
    pub fn is_ram(&self) -> bool {
        matches!(self, SpaceId::Ram)
    }

    /// Returns true if this is the register space.
    pub fn is_register(&self) -> bool {
        matches!(self, SpaceId::Register)
    }
}

impl SpaceId {
    /// True for a space handle the lifter could not resolve: the absence of a space.
    /// See doc/adr-address-spaces.md, "Unresolved spaces".
    pub fn is_unresolved(&self) -> bool {
        matches!(self, SpaceId::Unresolved)
    }
}

impl std::fmt::Display for SpaceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpaceId::Ram => write!(f, "ram"),
            SpaceId::Register => write!(f, "reg"),
            SpaceId::Unique => write!(f, "uniq"),
            SpaceId::Const => write!(f, "const"),
            SpaceId::Custom(id) => write!(f, "space{}", id),
            SpaceId::Unresolved => write!(f, "unresolved"),
        }
    }
}

/// Full address space definition with metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressSpace {
    /// Space identifier
    pub id: SpaceId,
    /// Human-readable name
    pub name: String,
    /// Size of addresses in this space (in bytes)
    pub addr_size: u32,
    /// Word size for this space (usually 1 for byte-addressable)
    pub word_size: u32,
    /// Whether this is the default code space
    pub is_default: bool,
    /// Optional endianness override for this space.
    #[serde(default)]
    pub endianness: Option<Endianness>,
    /// Optional memory classification for this space.
    #[serde(default)]
    pub memory_class: Option<MemoryClass>,
    /// Optional permissions applicable to this space.
    #[serde(default)]
    pub permissions: Option<MemoryPermissions>,
    /// Optional set of valid address ranges in this space.
    #[serde(default)]
    pub valid_ranges: Vec<MemoryRange>,
    /// Optional memory bank identifier.
    #[serde(default)]
    pub bank_id: Option<String>,
    /// Optional segment identifier.
    #[serde(default)]
    pub segment_id: Option<String>,
    /// The space this one aliases, if any; `None` means not known to alias anything.
    /// See doc/adr-address-spaces.md, "Space aliasing".
    #[serde(default)]
    pub aliases: Option<SpaceId>,
}

impl AddressSpace {
    /// Create a new address space.
    pub fn new(id: SpaceId, name: impl Into<String>, addr_size: u32) -> Self {
        Self {
            id,
            name: name.into(),
            addr_size,
            word_size: 1,
            is_default: false,
            endianness: None,
            memory_class: None,
            permissions: None,
            valid_ranges: Vec::new(),
            bank_id: None,
            segment_id: None,
            aliases: None,
        }
    }

    /// Create the standard RAM space.
    pub fn ram(addr_size: u32) -> Self {
        Self {
            id: SpaceId::Ram,
            name: "ram".into(),
            addr_size,
            word_size: 1,
            is_default: true,
            endianness: None,
            memory_class: None,
            permissions: None,
            valid_ranges: Vec::new(),
            bank_id: None,
            segment_id: None,
            aliases: None,
        }
    }

    /// Create the standard register space.
    pub fn register() -> Self {
        Self {
            id: SpaceId::Register,
            name: "register".into(),
            addr_size: 4,
            word_size: 1,
            is_default: false,
            endianness: None,
            memory_class: None,
            permissions: None,
            valid_ranges: Vec::new(),
            bank_id: None,
            segment_id: None,
            aliases: None,
        }
    }

    /// Create the standard unique/temporary space.
    pub fn unique() -> Self {
        Self {
            id: SpaceId::Unique,
            name: "unique".into(),
            addr_size: 4,
            word_size: 1,
            is_default: false,
            endianness: None,
            memory_class: None,
            permissions: None,
            valid_ranges: Vec::new(),
            bank_id: None,
            segment_id: None,
            aliases: None,
        }
    }

    /// Create the constant space.
    pub fn constant() -> Self {
        Self {
            id: SpaceId::Const,
            name: "const".into(),
            addr_size: 8,
            word_size: 1,
            is_default: false,
            endianness: None,
            memory_class: None,
            permissions: None,
            valid_ranges: Vec::new(),
            bank_id: None,
            segment_id: None,
            aliases: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AddressSpace, SpaceId};
    use crate::Endianness;

    // Ram/Custom aliasing and persisted-row safety; each test fails with its fix reverted.
    // See doc/adr-address-spaces.md, "Space tests".

    /// An unresolvable space persists as a visible token, never as a plausible space id.
    /// See doc/adr-address-spaces.md, "Space tests".
    #[test]
    fn an_unresolved_space_persists_as_a_self_describing_token() {
        // It says what it is. A reader can detect and reject it.
        assert_eq!(
            serde_json::to_string(&SpaceId::Unresolved).unwrap(),
            "\"Unresolved\""
        );

        // Anti-vacuity: distinguishable from every real space, and not rendered as a number.
        let token = serde_json::to_string(&SpaceId::Unresolved).unwrap();
        assert!(!token.contains("Custom"));
        assert!(!token.chars().any(|c| c.is_ascii_digit()));

        // The other five keep their exact wire format, so existing rows
        // round-trip untouched.
        assert_eq!(serde_json::to_string(&SpaceId::Ram).unwrap(), "\"Ram\"");
        assert_eq!(
            serde_json::to_string(&SpaceId::Custom(7)).unwrap(),
            "{\"Custom\":7}"
        );
        for sid in [
            SpaceId::Ram,
            SpaceId::Register,
            SpaceId::Unique,
            SpaceId::Const,
            SpaceId::Custom(4_242),
            SpaceId::Unresolved,
        ] {
            let json = serde_json::to_string(&sid).unwrap();
            let back: SpaceId = serde_json::from_str(&json).unwrap();
            assert_eq!(back, sid);
        }
    }

    /// The write-path guard must refuse the unreproducible varnode and admit every other one.
    /// See doc/adr-address-spaces.md, "Space tests".
    #[test]
    fn is_persistable_refuses_only_the_unreproducible_varnode() {
        use crate::Varnode;

        assert!(!Varnode::new(SpaceId::Unresolved, 0x1000, 8).is_persistable());

        for sid in [
            SpaceId::Ram,
            SpaceId::Register,
            SpaceId::Unique,
            SpaceId::Const,
            SpaceId::Custom(0x1234),
        ] {
            assert!(
                Varnode::new(sid, 0x1000, 8).is_persistable(),
                "{sid} is reproducible and must be persistable"
            );
        }
    }

    /// `is_unresolved` discriminates — it neither fires on everything nor
    /// stays silent on everything.
    #[test]
    fn is_unresolved_discriminates() {
        assert!(SpaceId::Unresolved.is_unresolved());
        for sid in [
            SpaceId::Ram,
            SpaceId::Register,
            SpaceId::Unique,
            SpaceId::Const,
            SpaceId::Custom(0),
        ] {
            assert!(!sid.is_unresolved(), "{sid} must not read as unresolved");
        }
    }

    /// Ram/Custom aliasing reserves the identity without claiming the memory.
    /// See doc/adr-address-spaces.md, "Space tests".
    #[test]
    fn an_aliased_space_names_ram_without_becoming_ram() {
        let mut window = AddressSpace::new(SpaceId::Custom(0x1234), "iomem", 8);
        window.aliases = Some(SpaceId::Ram);

        // Reserved: still its own identity.
        assert_ne!(window.id, SpaceId::Ram);
        // Not claimed: the bytes are RAM's.
        assert_eq!(window.aliases, Some(SpaceId::Ram));

        // A space with no declared alias says nothing, rather than
        // asserting independence.
        let plain = AddressSpace::ram(8);
        assert_eq!(plain.aliases, None);

        // The field survives a round-trip, so an alias declared by a lifter
        // reaches a consumer.
        let json = serde_json::to_string(&window).unwrap();
        let back: AddressSpace = serde_json::from_str(&json).unwrap();
        assert_eq!(back.aliases, Some(SpaceId::Ram));
        assert_eq!(back.id, SpaceId::Custom(0x1234));
    }

    #[test]
    fn address_space_optional_endianness_serde() {
        let space = AddressSpace::new(SpaceId::Ram, "ram", 8);
        let json = serde_json::to_string(&space).expect("serialize");
        assert!(json.contains("\"endianness\":null"));

        let mut be_space = AddressSpace::new(SpaceId::Ram, "ram_be", 8);
        be_space.endianness = Some(Endianness::Big);
        let json_be = serde_json::to_string(&be_space).expect("serialize");
        assert!(json_be.contains("endianness"));
        let roundtrip: AddressSpace = serde_json::from_str(&json_be).expect("deserialize");
        assert_eq!(roundtrip.endianness, Some(Endianness::Big));
    }
}
