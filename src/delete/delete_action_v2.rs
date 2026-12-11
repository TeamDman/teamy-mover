use facet::Facet;

/// Action planned for a single file or verified directory entry in a v2 delete plan.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum DeleteActionV2 {
    RecycleFile,
    PermanentDeleteFile,
    RecycleDirectory,
    PermanentDeleteDirectory,
    SkipExcluded,
    SkipPlanError,
}

impl DeleteActionV2 {
    #[must_use]
    pub const fn is_directory_delete(self) -> bool {
        matches!(
            self,
            Self::RecycleDirectory | Self::PermanentDeleteDirectory
        )
    }
}
