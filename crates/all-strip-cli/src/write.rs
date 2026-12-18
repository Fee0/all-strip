//! Writing the output: atomically, keeping the file's metadata.

use std::fs;
use std::io::Write;
use std::path::Path;

/// Writes `data` to `dest` through a temporary file in the same directory, renamed over it.
/// A symlink is followed, so its target is replaced. In place, the file's owner, mode and
/// extended attributes (file capabilities, ACLs) carry over, and a file with several hard links
/// is refused, as replacing it would separate them. Otherwise the mode of `perm_from` is used.
/// Returns warnings about metadata that could not be kept.
pub fn write_atomic(
    dest: &Path,
    data: &[u8],
    perm_from: &Path,
    in_place: bool,
) -> std::io::Result<Vec<String>> {
    let resolved;
    let dest = if fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_symlink()) {
        resolved = fs::canonicalize(dest)?;
        resolved.as_path()
    } else {
        dest
    };
    let original = fs::metadata(dest).ok();
    #[cfg(unix)]
    if in_place {
        use std::os::unix::fs::MetadataExt;
        if let Some(m) = &original {
            if m.nlink() > 1 {
                return Err(std::io::Error::other(format!(
                    "it has {} hard links, which stripping in place would separate; use --output",
                    m.nlink()
                )));
            }
        }
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut warnings = Vec::new();
    let dir = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.all-strip-{}.tmp", std::process::id()));
    let result = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        let from = if in_place {
            original.clone()
        } else {
            fs::metadata(perm_from).ok()
        };
        // Owner first: changing it clears set-user-ID bits and file capabilities.
        #[cfg(unix)]
        if let (true, Some(m)) = (in_place, &from) {
            use std::os::unix::fs::MetadataExt;
            let mine = fs::metadata(&tmp)?;
            if (mine.uid(), mine.gid()) != (m.uid(), m.gid()) {
                if let Err(e) = std::os::unix::fs::chown(&tmp, Some(m.uid()), Some(m.gid())) {
                    warnings.push(format!("owner {}:{} not kept: {e}", m.uid(), m.gid()));
                }
            }
        }
        if let Some(m) = &from {
            fs::set_permissions(&tmp, m.permissions())?;
        }
        #[cfg(unix)]
        if in_place {
            copy_xattrs(dest, &tmp, &mut warnings);
        }
        fs::rename(&tmp, dest)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map(|()| warnings)
}

/// Copies the extended attributes of `from` to `to` (file capabilities, POSIX ACLs, SELinux
/// labels, user attributes).
#[cfg(unix)]
fn copy_xattrs(from: &Path, to: &Path, warnings: &mut Vec<String>) {
    let Ok(names) = xattr::list(from) else {
        return;
    };
    for name in names {
        match xattr::get(from, &name) {
            Ok(Some(value)) => {
                if let Err(e) = xattr::set(to, &name, &value) {
                    warnings.push(format!(
                        "extended attribute {} not kept: {e}",
                        name.to_string_lossy()
                    ));
                }
            }
            Ok(None) => {}
            Err(e) => warnings.push(format!(
                "extended attribute {} not read: {e}",
                name.to_string_lossy()
            )),
        }
    }
}
