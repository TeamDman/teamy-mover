use facet::Facet;

/// Action planned for a single oracle file entry.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ReconcileAction {
    CreateMissing,
    OverwriteDiffering,
    UpdateMetadataOnly,
    SkipIdentical,
    SkipExcluded,
    SkipPlanError,
}
