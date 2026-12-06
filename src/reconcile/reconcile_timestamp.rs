use facet::Facet;
use jiff::Timestamp;
use std::ops::Deref;
use std::str::FromStr;

/// UTC timestamp domain wrapper backed by `jiff::Timestamp` and serialized as RFC 3339.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[facet(proxy = String)]
pub struct ReconcileTimestamp(#[facet(opaque)] Timestamp);

impl ReconcileTimestamp {
    #[must_use]
    pub fn now() -> Self {
        Self(Timestamp::now())
    }

    #[must_use]
    pub const fn from_timestamp(timestamp: Timestamp) -> Self {
        Self(timestamp)
    }

    #[must_use]
    pub const fn into_inner(self) -> Timestamp {
        self.0
    }
}

impl Deref for ReconcileTimestamp {
    type Target = Timestamp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<String> for ReconcileTimestamp {
    type Error = jiff::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Timestamp::from_str(&value).map(Self)
    }
}

impl From<&ReconcileTimestamp> for String {
    fn from(value: &ReconcileTimestamp) -> Self {
        value.0.to_string()
    }
}
