use facet::Facet;

/// Action planned for a single entry in a delete plan.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum DeleteAction {
    RecycleFile,
    PermanentDeleteFile,
    SkipExcluded,
    SkipPlanError,
}
