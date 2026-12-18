//! Writing the output: atomically, keeping the file's metadata and alternate data streams.

use std::fs;
use std::io::Write;
use std::path::Path;

/// Writes `data` to `dest` through a temporary file in the same directory, renamed over it.
/// A symlink is followed, so its target is replaced. In place, the file's owner, mode and
/// extended attributes (file capabilities, ACLs) carry over, and a file with several hard links
/// is refused, as replacing it would separate them. Otherwise the mode of `perm_from` is used.
/// On Windows the alternate data streams of the input (`dest` in place, `perm_from` otherwise)
/// carry over either way, so that a downloaded file's stripped copy keeps its Mark of the Web
/// (the `Zone.Identifier` stream).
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
    let tmp = dir.join(format!(".{name}.astrip-{}.tmp", std::process::id()));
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
        #[cfg(windows)]
        if in_place {
            copy_streams(dest, &tmp, &mut warnings);
        } else {
            // The streams of a symlink's target, as with `dest`.
            let input = fs::canonicalize(perm_from).unwrap_or_else(|_| perm_from.to_path_buf());
            copy_streams(&input, &tmp, &mut warnings);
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
