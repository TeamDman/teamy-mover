//! Building blocks for bounded, explicitly approved file transfer.

#[cfg(windows)]
pub mod blocking_io;
pub mod journal;
pub mod journal_file;
#[cfg(target_os = "linux")]
pub mod linux_reverse_fs;
pub mod linux_reverse_journal;
pub mod manifest;
#[cfg(target_os = "linux")]
pub mod process_limit;
#[cfg(any(windows, target_os = "linux"))]
mod progress;
pub mod proxy;
#[cfg(windows)]
pub mod receiver;
#[cfg(test)]
mod receiver_model;
pub mod recovery;
pub mod reverse_client;
pub mod reverse_journal_persistence;
#[cfg(any(windows, test))]
pub mod reverse_server;
pub mod reverse_session;
pub mod reverse_wire;
#[cfg(any(windows, target_os = "linux"))]
pub mod sender;
pub mod session;
#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod source;
pub mod tls;
#[cfg(windows)]
pub mod transaction_journal;
pub mod verified_stream;
pub mod vox_transport;
#[cfg(windows)]
pub mod windows_acl;
#[cfg(windows)]
pub(crate) mod windows_authorization;
#[cfg(windows)]
pub mod windows_lock;
#[cfg(windows)]
pub(crate) mod windows_prepare;
#[cfg(windows)]
pub mod windows_process_limit;
#[cfg(windows)]
pub(crate) mod windows_runtime_owner;
#[cfg(windows)]
pub mod windows_publish;
#[cfg(windows)]
pub mod windows_source;
#[cfg(windows)]
pub(crate) mod windows_snapshot_stream;
#[cfg(all(windows, test))]
mod windows_synthetic_child;
#[cfg(all(windows, test))]
mod windows_synthetic_image;
#[cfg(all(windows, test))]
mod windows_synthetic_spawn;
#[cfg(windows)]
pub mod windows_stage;
#[cfg(windows)]
pub mod windows_streams;
pub mod wire;
