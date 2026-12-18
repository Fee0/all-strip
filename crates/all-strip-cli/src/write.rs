//! Writing the output: atomically, keeping the file's metadata and alternate data streams.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Writes `data` to `dest` through a temporary file in the same directory, renamed over it.
/// A symlink is followed, so its target is replaced. In place, the file's owner, mode and
/// extended attributes (file capabilities, ACLs) carry over, and a file with several hard links
/// is refused, as replacing it would separate them. Otherwise the mode of `perm_from` is used.
/// A read-only destination is replaced, as on Unix, where only the directory's permissions
/// matter. On Windows the alternate data streams of the input (`dest` in place, `perm_from`
/// otherwise) carry over either way, so that a downloaded file's stripped copy keeps its Mark of
/// the Web (the `Zone.Identifier` stream). Returns warnings about metadata that could not be
/// kept.
pub fn write_atomic(
    dest: &Path,
    data: &[u8],
    perm_from: &Path,
    in_place: bool,
) -> io::Result<Vec<String>> {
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
                return Err(io::Error::other(format!(
                    "it has {} hard links, which stripping in place would separate; \
                     write to another file with --output",
                    m.nlink()
                )));
            }
        }
    }
    #[cfg_attr(not(any(unix, windows)), allow(unused_mut))]
    let mut warnings = Vec::new();
    let dir = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let from = if in_place {
        original.clone()
    } else {
        fs::metadata(perm_from).ok()
    };
    let (tmp, mut f) = create_temp(dir, &name)?;
    // Everything but the rename acts on the open file, not on its name.
    let prepared = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        // Owner first: changing it clears set-user-ID bits and file capabilities. Then the
        // extended attributes, while the file is still writable, and the mode last.
        #[cfg(unix)]
        if let (true, Some(m)) = (in_place, &from) {
            use std::os::unix::fs::MetadataExt;
            let mine = f.metadata()?;
            if (mine.uid(), mine.gid()) != (m.uid(), m.gid()) {
                if let Err(e) = std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid())) {
                    warnings.push(format!("owner {}:{} not kept: {e}", m.uid(), m.gid()));
                }
            }
        }
        #[cfg(unix)]
        if in_place {
            copy_xattrs(dest, &f, &mut warnings);
        }
        // Streams are files of their own, reached through the temporary file's name.
        #[cfg(windows)]
        if in_place {
            copy_streams(dest, &tmp, &mut warnings);
        } else {
            // The streams of a symlink's target, as with `dest`.
            let input = fs::canonicalize(perm_from).unwrap_or_else(|_| perm_from.to_path_buf());
            copy_streams(&input, &tmp, &mut warnings);
        }
        if let Some(m) = &from {
            // On Windows the copy stays writable until it has replaced the destination.
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut perm = m.permissions();
            #[cfg(windows)]
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            f.set_permissions(perm)?;
        }
        Ok(())
    })();
    drop(f);
    let result = prepared.and_then(|()| rename_over(&tmp, dest));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    #[cfg(windows)]
    if from.as_ref().is_some_and(|m| m.permissions().readonly()) {
        let set = fs::metadata(dest).and_then(|m| {
            let mut perm = m.permissions();
            perm.set_readonly(true);
            fs::set_permissions(dest, perm)
        });
        if let Err(e) = set {
            warnings.push(format!("read-only flag not kept: {e}"));
        }
    }
    Ok(warnings)
}

/// Creates a new file for the output in `dir`, named after the destination `name` with a random
/// suffix, readable and writable only by its owner. An existing file of that name (or a
/// symlink) is never opened.
fn create_temp(dir: &Path, name: &str) -> io::Result<(PathBuf, File)> {
    let mut tries = 0;
    loop {
        let suffix = getrandom::u64().map_err(io::Error::other)?;
        let tmp = dir.join(format!(".{name}.astrip-{suffix:016x}.tmp"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 16 => tries += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Renames `tmp` over `dest`. Windows refuses to replace a read-only file, so its read-only
/// flag is cleared first, and set again if the rename fails.
fn rename_over(tmp: &Path, dest: &Path) -> io::Result<()> {
    #[cfg(windows)]
    if let Ok(m) = fs::metadata(dest) {
        if m.permissions().readonly() {
            let mut writable = m.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            writable.set_readonly(false);
            fs::set_permissions(dest, writable)?;
            let renamed = fs::rename(tmp, dest);
            if renamed.is_err() {
                let _ = fs::set_permissions(dest, m.permissions());
            }
            return renamed;
        }
    }
    fs::rename(tmp, dest)
}

/// Copies the extended attributes of `from` to the open file `to` (file capabilities, POSIX
/// ACLs, SELinux labels, user attributes).
#[cfg(unix)]
fn copy_xattrs(from: &Path, to: &File, warnings: &mut Vec<String>) {
    use xattr::FileExt;
    let Ok(names) = xattr::list(from) else {
        return;
    };
    for name in names {
        match xattr::get(from, &name) {
            Ok(Some(value)) => {
                if let Err(e) = to.set_xattr(&name, &value) {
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

/// Copies the alternate data streams of `from` to `to`: the `Zone.Identifier` stream that marks
/// a downloaded file (SmartScreen warns before running it), and any other.
#[cfg(windows)]
fn copy_streams(from: &Path, to: &Path, warnings: &mut Vec<String>) {
    // As with extended attributes: a file system without streams has nothing to copy.
    let Ok(names) = data_streams(from) else {
        return;
    };
    for name in names {
        let at = |p: &Path| {
            let mut s = p.as_os_str().to_owned();
            s.push(&name);
            std::path::PathBuf::from(s)
        };
        let shown = name.to_string_lossy();
        let shown = shown.trim_start_matches(':').trim_end_matches(":$DATA");
        match fs::read(at(from)) {
            Ok(value) => {
                if let Err(e) = fs::write(at(to), value) {
                    warnings.push(format!("alternate data stream {shown} not kept: {e}"));
                }
            }
            Err(e) => warnings.push(format!("alternate data stream {shown} not read: {e}")),
        }
    }
}

/// The names of the alternate data streams of `path`, as `:name:$DATA`, without the file's own
/// unnamed stream.
#[cfg(windows)]
fn data_streams(path: &Path) -> std::io::Result<Vec<std::ffi::OsString>> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };

    let at_end = |e: &std::io::Error| e.raw_os_error() == Some(ERROR_HANDLE_EOF as i32);
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut data = WIN32_FIND_STREAM_DATA::default();
    // SAFETY: `wide` is NUL-terminated, and `data` is the structure FindStreamInfoStandard fills.
    let find = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            (&raw mut data).cast(),
            0,
        )
    };
    if find == INVALID_HANDLE_VALUE {
        let e = std::io::Error::last_os_error();
        return if at_end(&e) { Ok(Vec::new()) } else { Err(e) };
    }
    let mut names = Vec::new();
    let end = loop {
        let n = data.cStreamName.iter().position(|&c| c == 0);
        let name = OsString::from_wide(&data.cStreamName[..n.unwrap_or(data.cStreamName.len())]);
        if name != "::$DATA" {
            names.push(name);
        }
        // SAFETY: `find` is an open stream search and `data` is as above.
        if unsafe { FindNextStreamW(find, (&raw mut data).cast()) } == 0 {
            break std::io::Error::last_os_error();
        }
    };
    // SAFETY: `find` is open and is closed once.
    unsafe { FindClose(find) };
    if at_end(&end) { Ok(names) } else { Err(end) }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A symlink planted where a temporary file could go is not followed: its target is
    /// neither truncated nor written, and the destination stays a regular file.
    #[test]
    fn a_planted_symlink_is_not_followed() {
        let d = std::env::temp_dir().join(format!("all-strip-write-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let (dest, victim) = (d.join("bin"), d.join("victim"));
        fs::write(&dest, b"old").unwrap();
        fs::write(&victim, b"precious").unwrap();
        // The name the temporary file had when it was derived from the process id.
        let planted = d.join(format!(".bin.astrip-{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        write_atomic(&dest, b"new", &dest, true).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert!(fs::symlink_metadata(&dest).unwrap().file_type().is_file());
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(
            fs::symlink_metadata(&planted).is_ok(),
            "the planted link was removed"
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// Temporary files get names nobody can guess and are private to their owner.
    #[test]
    fn temporary_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("all-strip-temp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let (a, fa) = create_temp(&d, "bin").unwrap();
        let (b, fb) = create_temp(&d, "bin").unwrap();
        assert_ne!(a, b);
        for f in [fa, fb] {
            assert_eq!(f.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        let _ = fs::remove_dir_all(&d);
    }
}
