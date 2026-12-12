/// Execution phase of `teamy-mover delete apply`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DeleteApplyPhase {
    LoadingPlan = 0,
    ValidatingRoots = 1,
    Applying = 2,
    PruningEmptyDirs = 3,
    Completed = 4,
}

impl DeleteApplyPhase {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::LoadingPlan,
            1 => Self::ValidatingRoots,
            2 => Self::Applying,
            3 => Self::PruningEmptyDirs,
            _ => Self::Completed,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LoadingPlan => "Loading plan",
            Self::ValidatingRoots => "Validating",
            Self::Applying => "Deleting",
            Self::PruningEmptyDirs => "Pruning dirs",
            Self::Completed => "Completed",
        }
    }
}
