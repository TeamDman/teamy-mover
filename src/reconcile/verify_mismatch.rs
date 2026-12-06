use super::relative_path::RelativePath;
use facet::Facet;

/// Structured verification mismatch between oracle and destination (no pre-formatted prose).
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum VerifyMismatch {
    MissingAtDestination {
        path: RelativePath,
    },
    ByteContent {
        path: RelativePath,
        first_diff_offset: u64,
    },
    Timestamps {
        path: RelativePath,
    },
    Attributes {
        path: RelativePath,
    },
    AlternateDataStreams {
        path: RelativePath,
    },
}
