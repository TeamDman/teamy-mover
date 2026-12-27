use std::env;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;

/// Resolve the per-user local application data directory for `teamy-mover`.
///
/// On Windows, resolves to `%LOCALAPPDATA%\TeamDman\teamy-mover`.
/// On non-Windows platforms, resolves to `$XDG_DATA_HOME/teamy-mover` or
/// `~/.local/share/teamy-mover`.
#[must_use]
pub fn default_app_data_dir() -> PathBuf {
    resolve_app_data_dir(
        env::var_os("LOCALAPPDATA").as_deref(),
        env::var_os("XDG_DATA_HOME").as_deref(),
        env::var_os("HOME").as_deref(),
        env::var_os("USERPROFILE").as_deref(),
        &env::temp_dir(),
    )
}

fn resolve_app_data_dir(
    local_app_data: Option<&OsStr>,
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
    user_profile: Option<&OsStr>,
    temp_dir: &Path,
) -> PathBuf {
    #[cfg(windows)]
    {
        let _ = xdg_data_home;
        if let Some(dir) = local_app_data
            && !dir.is_empty()
        {
            return PathBuf::from(dir).join("TeamDman").join("teamy-mover");
        }
    }
    #[cfg(not(windows))]
    {
        let _ = local_app_data;
        if let Some(xdg) = xdg_data_home
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("teamy-mover");
        }
    }
    if let Some(base) = home.or(user_profile)
        && !base.is_empty()
    {
        return PathBuf::from(base)
            .join(".local")
            .join("share")
            .join("teamy-mover");
    }
    temp_dir.join("teamy-mover")
}

/// Format a canonicalized filesystem path cleanly for human display and configuration storage,
/// stripping Windows verbatim `\\?\` prefixes while preserving UNC network paths.
#[must_use]
pub fn display_canonical_path(path: &Path) -> String {
    let raw = path.display().to_string();
    strip_windows_verbatim_prefix(&raw)
}

/// Compute a normalized comparison key for deduplicating or matching directory paths.
///
/// On Windows, strips verbatim prefixes, normalizes `/` to `\`, trims redundant trailing
/// separators, and compares case-insensitively. On non-Windows platforms, trims trailing `/`.
#[must_use]
pub fn normalized_path_key(raw: &str) -> String {
    #[cfg(windows)]
    {
        let cleaned = strip_windows_verbatim_prefix(raw.trim()).replace('/', "\\");
        let trimmed = trim_trailing_windows_separators(&cleaned);
        trimmed.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        let trimmed = raw.trim();
        if trimmed == "/" {
            "/".to_owned()
        } else {
            trimmed.trim_end_matches('/').to_owned()
        }
    }
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    if let Some(plain) = raw.strip_prefix(r"\\?\") {
        return plain.to_owned();
    }
    raw.to_owned()
}

#[cfg(windows)]
fn trim_trailing_windows_separators(path: &str) -> &str {
    // Keep bare drive roots like `C:\` intact while trimming trailing slashes on nested paths.
    let bytes = path.as_bytes();
    if bytes.len() == 3 && bytes[1] == b':' && bytes[2] == b'\\' {
        return path;
    }
    let trimmed = path.trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        return path.get(..3).unwrap_or(trimmed);
    }
    if trimmed.is_empty() && !path.is_empty() {
        return r"\";
    }
    trimmed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn resolves_windows_local_app_data_under_teamdman_namespace() {
        let resolved = resolve_app_data_dir(
            Some(OsStr::new(r"C:\Users\Example\AppData\Local")),
            None,
            None,
            Some(OsStr::new(r"C:\Users\Example")),
            Path::new(r"C:\Temp"),
        );
        assert_eq!(
            resolved,
            PathBuf::from(r"C:\Users\Example\AppData\Local\TeamDman\teamy-mover")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn resolves_xdg_and_home_fallbacks_on_unix() {
        let with_xdg = resolve_app_data_dir(
            None,
            Some(OsStr::new("/home/example/.data")),
            Some(OsStr::new("/home/example")),
            None,
            Path::new("/tmp"),
        );
        assert_eq!(with_xdg, PathBuf::from("/home/example/.data/teamy-mover"));

        let without_xdg = resolve_app_data_dir(
            None,
            None,
            Some(OsStr::new("/home/example")),
            None,
            Path::new("/tmp"),
        );
        assert_eq!(
            without_xdg,
            PathBuf::from("/home/example/.local/share/teamy-mover")
        );
    }

    #[test]
    fn strips_verbatim_and_unc_prefixes_cleanly() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\D:\Media\Photos"),
            r"D:\Media\Photos"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\nas\share\docs"),
            r"\\nas\share\docs"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"D:\Media\Photos"),
            r"D:\Media\Photos"
        );
    }

    #[cfg(windows)]
    #[test]
    fn normalizes_windows_keys_case_insensitively_and_slash_agnostically() {
        assert_eq!(
            normalized_path_key(r"\\?\D:\Photos\Trips\"),
            normalized_path_key("d:/photos/trips")
        );
    }
}
