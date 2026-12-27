/// Top-level navigation tabs in the Teamy Mover desktop window.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum MoverWindowTab {
    /// Intentional clipboard sharing and Windows Clipboard History Top 20.
    #[default]
    Clipboard,
    /// Preferred inbox configuration, inbox contents preview, and read-only share folder management.
    InboxAndShares,
    /// Persistent `serve-config.json` settings matching `teamy-mover config`.
    Settings,
}
