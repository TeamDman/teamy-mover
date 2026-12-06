use facet::Facet;

/// User-meaningful NTFS attributes: ReadOnly (0x1), Hidden (0x2), System (0x4), Archive (0x20).
pub const PRESERVED_WINDOWS_ATTR_MASK: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0020;
const FILE_ATTRIBUTE_READONLY_BIT: u32 = 0x0000_0001;

/// Masked Windows file attributes preserved across reconciliation.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(transparent)]
pub struct WindowsFileAttributes(u32);

impl WindowsFileAttributes {
    #[must_use]
    pub const fn from_raw_masked(raw_attributes: u32) -> Self {
        Self(raw_attributes & PRESERVED_WINDOWS_ATTR_MASK)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_readonly_raw(raw_attributes: u32) -> bool {
        (raw_attributes & FILE_ATTRIBUTE_READONLY_BIT) != 0
    }

    #[must_use]
    pub const fn clear_readonly_raw(raw_attributes: u32) -> u32 {
        raw_attributes & !FILE_ATTRIBUTE_READONLY_BIT
    }

    #[must_use]
    pub const fn merge_into_raw(self, current_raw: u32) -> u32 {
        (current_raw & !PRESERVED_WINDOWS_ATTR_MASK) | self.0
    }
}
