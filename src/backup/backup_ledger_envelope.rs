use super::BackupLedgerEvent;
use facet::Facet;

/// Supported on-disk backup ledger schema version.
pub const BACKUP_LEDGER_VERSION: u32 = 1;

/// One versioned NDJSON line in the append-only backup ledger.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct BackupLedgerEnvelope {
    /// Explicit schema version (currently `1`; unsupported versions fail closed).
    pub version: u32,
    /// Domain event payload.
    pub event: BackupLedgerEvent,
}

impl BackupLedgerEnvelope {
    /// Wrap `event` with the current schema version (`1`).
    #[must_use]
    pub const fn new(event: BackupLedgerEvent) -> Self {
        Self {
            version: BACKUP_LEDGER_VERSION,
            event,
        }
    }
}
