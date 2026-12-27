/// Which desktop UI field initiated an off-thread native OS file or folder picker dialog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileDialogTarget {
    /// Browse for the preferred writable Inbox folder.
    InboxFolder,
    /// Browse for a new read-only folder to add to `read_dirs`.
    AddShareFolder,
    /// Browse for a bearer credential file (`token_file`).
    TokenFile,
    /// Browse for an append-only backup ledger file (`ledger_file`).
    LedgerFile,
}
