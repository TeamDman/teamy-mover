use facet::Facet;

/// Versioned physical-pixel window placement JSON record.
#[derive(Clone, Copy, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub(super) struct WindowPlacementDiskState {
    pub(super) schema_version: u32,
    pub(super) left: i32,
    pub(super) top: i32,
    pub(super) right: i32,
    pub(super) bottom: i32,
    pub(super) maximized: bool,
}
