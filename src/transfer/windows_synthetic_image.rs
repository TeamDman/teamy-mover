//! Test-only retained image guard for a synthetic child fixture.
//!
//! The caller must independently establish and retain trust in the selected
//! anchor's named ancestry and test environment, including protection from
//! pre-existing writable mappings, same-account interference and loader/DLL
//! substitution. This guard does not establish a production image identity,
//! immutability, containment or a transport permit. It never starts a process.
//! The strict `open` constructor requires a separately trusted synthetic test
//! runner to open and retain the executable and qualified ancestry and record
//! its identity before starting the parent. The distinct synthetic-fixture
//! adapter below instead explicitly assumes the test environment was trusted
//! and noninterfered with from before parent startup; it does not prove that
//! assumption. Neither `current_exe()` nor a post-start identity or hash proves
//! what the loader mapped. These assumptions grant no production trust.
//!
//! Every operation here can block. Callers must arrange a persistent bootstrap
//! worker and an external monotonic deadline before calling, and retain that
//! worker and all guards until pending operations settle or are quarantined.

#![cfg(test)]

use super::manifest::valid_component;
use super::windows_acl::ensure_not_impersonating;
use super::windows_lock::{FileIdentity, directory_identity, regular_file_identity, verify_ntfs_directory};
use eyre::{Result, ensure};
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    NtCreateFile,
};
use windows::Win32::Foundation::{HANDLE, OBJ_CASE_INSENSITIVE, STATUS_PENDING, UNICODE_STRING};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_TRAVERSE,
    SYNCHRONIZE,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;

/// Retains the exact current test executable and its independently trusted
/// synthetic anchor. Paths are intentionally omitted from debug output.
pub(super) struct SyntheticImageGuard {
    root: File,
    named_root: File,
    expected_root: FileIdentity,
    image: File,
    image_identity: FileIdentity,
    root_path: PathBuf,
    selected_name: String,
    image_path: PathBuf,
}

impl std::fmt::Debug for SyntheticImageGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyntheticImageGuard").finish_non_exhaustive()
    }
}

fn validate_anchor_path(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "synthetic anchor must be absolute");
    let mut components = path.components();
    ensure!(
        matches!(components.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))),
        "unsupported synthetic anchor prefix"
    );
    ensure!(components.next() == Some(Component::RootDir), "invalid synthetic anchor root");
    for component in components {
        let Component::Normal(name) = component else {
            eyre::bail!("unsafe synthetic anchor component");
        };
        ensure!(
            name.to_str().is_some_and(valid_component),
            "unsupported synthetic anchor component"
        );
    }
    Ok(())
}

// This opens only the named anchor. The caller separately establishes or, for
// the synthetic adapter, explicitly assumes the safety of every ancestor
// above it; a path string does not prove ancestry.
fn open_named_root_unbound(path: &Path) -> Result<File> {
    validate_anchor_path(path)?;
    let root = OpenOptions::new()
        .access_mode((FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE).0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    verify_ntfs_directory(&root)?;
    Ok(root)
}

fn open_named_root(path: &Path, expected: FileIdentity) -> Result<File> {
    let root = open_named_root_unbound(path)?;
    ensure!(verify_ntfs_directory(&root)? == expected, "synthetic anchor identity changed");
    Ok(root)
}

// Open only the exact selected component relative to the retained anchor.
// FILE_SHARE_READ denies compatible subsequent write/delete opens, but does not
// invalidate a writable mapping established earlier. No data is read or sent.
fn open_named_image(root: &File, expected_root: FileIdentity, name: &str) -> Result<File> {
    ensure!(valid_component(name), "invalid synthetic image component");
    ensure!(directory_identity(root)? == expected_root, "synthetic anchor changed");
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(wide.len().checked_mul(2).ok_or_else(|| eyre::eyre!("image component too long"))?)?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: windows::core::PWSTR(wide.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>())?,
        RootDirectory: HANDLE(root.as_raw_handle()),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut raw = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the retained directory, UTF-16 name and output storage remain
    // valid during this synchronous open; unexpected pending I/O is quarantined.
    let status = unsafe {
        NtCreateFile(
            &raw mut raw,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &raw const attributes,
            &raw mut status_block,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    if status == STATUS_PENDING {
        // Do not drop kernel-visible buffers or the root on a pending result.
        // The caller must keep this worker quarantined until process exit.
        loop {
            std::hint::black_box((
                wide.as_ptr(),
                &raw const object_name,
                &raw const attributes,
                &raw const raw,
                &raw const status_block,
                root.as_raw_handle(),
            ));
            std::thread::park();
        }
    }
    if status.0 != 0 {
        if !raw.0.is_null() && raw.0 as isize != -1 {
            // SAFETY: an unexpected valid returned handle has unique ownership.
            let _unexpected = unsafe { OwnedHandle::from_raw_handle(raw.0) };
        }
        eyre::bail!("synthetic image open failed with NTSTATUS {:#x}", u32::from_ne_bytes(status.0.to_ne_bytes()));
    }
    ensure!(!raw.0.is_null() && raw.0 as isize != -1, "invalid synthetic image handle");
    // SAFETY: successful NtCreateFile returns a new uniquely owned handle.
    let file = unsafe { File::from_raw_handle(raw.0) };
    let identity = regular_file_identity(&file)?;
    ensure!(identity.volume_serial == expected_root.volume_serial, "synthetic image volume changed");
    ensure!(directory_identity(root)? == expected_root, "synthetic anchor changed");
    Ok(file)
}

impl SyntheticImageGuard {
    /// Open the exact named current test executable under the reviewed
    /// synthetic-fixture assumption. The OS loader, image and ancestry,
    /// pre-existing writable mappings and loader/DLL state are assumed trusted
    /// and noninterfered with from before parent startup until the child and
    /// its effects settle. The test process must also have no uncontrolled
    /// concurrent broad-inheritance launch. These conditions are unverified
    /// test-environment assumptions, not an OS check, a production guarantee,
    /// or a same-account grant for a real transaction.
    ///
    /// The caller must install the persistent bootstrap and independent deadline
    /// before calling, revalidate around process creation, and retain this guard
    /// until the exact child settles or is quarantined. No process is started
    /// here. In particular, an identity recorded here after startup does not
    /// independently prove what the loader mapped.
    pub(super) fn open_assuming_trusted_synthetic_fixture() -> Result<Self> {
        ensure_not_impersonating()?;
        let image_path = std::env::current_exe()?;
        let root_path = image_path.parent().ok_or_else(|| eyre::eyre!("synthetic image parent missing"))?;
        let selected_name = image_path.file_name().and_then(|name| name.to_str()).ok_or_else(|| eyre::eyre!("unsupported synthetic image name"))?;
        validate_anchor_path(root_path)?;
        ensure!(valid_component(selected_name), "invalid synthetic image name");
        let root = open_named_root_unbound(root_path)?;
        let root_identity = verify_ntfs_directory(&root)?;
        let image = open_named_image(&root, root_identity, selected_name)?;
        let image_identity = regular_file_identity(&image)?;
        // The first image handle is deliberately retained across the internal
        // binding check, so the observed named edge remains guarded. This does
        // not upgrade the post-start identity into pre-start evidence.
        let guard = Self::open_with_bound_identity(root, root_identity, image_identity, root_path, selected_name)?;
        ensure!(regular_file_identity(&image)? == image_identity, "synthetic fixture image changed");
        Ok(guard)
    }

    /// Bind the current test executable as a single named child of an already
    /// trusted and independently identity-qualified synthetic anchor. A trusted
    /// runner must have recorded and retained the expected image identity and
    /// qualified ancestry before parent startup; it must continue holding those
    /// protections through child settlement. Supplied identities must come from
    /// that fixture, never the peer or a post-start lookup. Unsupported aliases
    /// and paths fail closed.
    pub(super) fn open(root: File, expected_root: FileIdentity, expected_image_identity: FileIdentity, root_path: &Path, selected_name: &str) -> Result<Self> {
        Self::open_with_bound_identity(root, expected_root, expected_image_identity, root_path, selected_name)
    }

    // Shared mechanism only: the distinct public-to-parent constructors above
    // state their different identity-provenance requirements explicitly.
    fn open_with_bound_identity(root: File, expected_root: FileIdentity, expected_image_identity: FileIdentity, root_path: &Path, selected_name: &str) -> Result<Self> {
        ensure_not_impersonating()?;
        validate_anchor_path(root_path)?;
        ensure!(valid_component(selected_name), "invalid synthetic image name");
        ensure!(verify_ntfs_directory(&root)? == expected_root, "synthetic anchor identity mismatch");
        let image_path = root_path.join(selected_name);
        ensure!(std::env::current_exe()? == image_path, "selected image is not the current test executable");
        let named_root = open_named_root(root_path, expected_root)?;
        let image = open_named_image(&named_root, expected_root, selected_name)?;
        ensure!(regular_file_identity(&image)? == expected_image_identity, "synthetic image identity does not match selection");
        let guard = Self {
            root,
            named_root,
            expected_root,
            image,
            image_identity: expected_image_identity,
            root_path: root_path.to_owned(),
            selected_name: selected_name.to_owned(),
            image_path,
        };
        guard.revalidate()?;
        Ok(guard)
    }

    /// The fixed absolute application path for the CreateProcessW caller.
    /// It must not be exposed in logs or replaced by executable search.
    pub(super) fn image_path(&self) -> &Path {
        &self.image_path
    }

    /// Recheck immediately before and after CreateProcessW and retain this
    /// entire guard through child settlement or quarantine. This is a synthetic
    /// named-edge check, not a guarantee about previously mapped writers.
    pub(super) fn revalidate(&self) -> Result<()> {
        ensure_not_impersonating()?;
        ensure!(std::env::current_exe()? == self.image_path, "current test executable path changed");
        ensure!(verify_ntfs_directory(&self.root)? == self.expected_root, "synthetic anchor identity changed");
        ensure!(verify_ntfs_directory(&self.named_root)? == self.expected_root, "named anchor handle changed");
        ensure!(regular_file_identity(&self.image)? == self.image_identity, "retained image identity changed");
        let named_root = open_named_root(&self.root_path, self.expected_root)?;
        let named_image = open_named_image(&named_root, self.expected_root, &self.selected_name)?;
        ensure!(regular_file_identity(&named_image)? == self.image_identity, "synthetic image named edge changed");
        ensure!(directory_identity(&self.root)? == self.expected_root && directory_identity(&self.named_root)? == self.expected_root, "synthetic anchor changed during revalidation");
        Ok(())
    }
}
