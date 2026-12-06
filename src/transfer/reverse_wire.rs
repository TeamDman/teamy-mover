//! Separate version-one desktop-to-cloud Vox contract, with no server attached.
//!
//! This type declaration does not authenticate a connection, qualify sources,
//! enforce limits, or authorize a transfer. Implementations must not return a
//! success terminal until streaming and every source post-check have succeeded.

use facet::Facet;
use std::fmt;
use vox::Tx;

/// A non-sensitive error; no success terminal is returned for any error.
#[derive(Clone, Copy, Debug, Facet, PartialEq, Eq)]
#[repr(u8)]
pub enum ReverseError {
    Rejected,
    Expired,
    Failed,
}

/// Transaction binding supplied on every operation and checked against local approval.
#[derive(Clone, Facet, PartialEq, Eq)]
pub struct ReverseBinding {
    pub protocol: String,
    pub transaction_id: String,
    pub manifest_sha256: String,
}

impl fmt::Debug for ReverseBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseBinding").finish_non_exhaustive()
    }
}

/// Terminal success for one locally approved stream, bound to the transaction.
/// This data alone is not proof of authentication or source qualification.
#[derive(Clone, Facet, PartialEq, Eq)]
pub struct ReverseTerminal {
    pub protocol: String,
    pub transaction_id: String,
    pub manifest_sha256: String,
    pub file_id: String,
}

impl fmt::Debug for ReverseTerminal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseTerminal").finish_non_exhaustive()
    }
}

/// Ordered stream frames. `Complete` occurs only after all source
/// post-checks and is followed by channel EOF and a matching RPC result.
#[derive(Clone, Facet, PartialEq, Eq)]
#[repr(u8)]
pub enum ReverseFrame {
    Data(Vec<u8>),
    Complete(ReverseTerminal),
}

impl fmt::Debug for ReverseFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseFrame").finish_non_exhaustive()
    }
}

/// Versioned reverse service; the caller owns verification and the sink.
#[vox::service]
pub trait ReverseWire {
    async fn begin(&self, binding: ReverseBinding) -> Result<(), ReverseError>;

    /// Send bounded data, then a terminal frame after all source post-checks,
    /// then close the channel and return the matching terminal RPC result.
    /// The receiver requires the ordered frame, EOF, and matching RPC result.
    async fn download(
        &self,
        binding: ReverseBinding,
        file_id: String,
        chunks: Tx<ReverseFrame>,
    ) -> Result<ReverseTerminal, ReverseError>;
}
