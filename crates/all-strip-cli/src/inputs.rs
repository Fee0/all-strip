//! The files to strip: those named on the command line, and those found in named directories.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// One thing to process, in command-line order.
pub enum Input {
    /// A file to strip.
    File {
        /// The path as first given or found.
        path: PathBuf,
        /// Whether it was named on the command line. A named file that is not ELF, PE, Mach-O
        /// or WebAssembly is an error unless `--skip-unsupported` is given; one only found in
        /// a directory is skipped.
        named: bool,
        /// The indices of the directory arguments it was found in.
        dirs: Vec<usize>,
    },
    /// A file found in a directory that is not stripped.
    Skipped { path: PathBuf, reason: String },
    /// A path that could not be read or listed.
    Error { path: PathBuf, error: String },
}

/// Expands the command-line paths: a directory stands for every regular file below it, in
/// file-name order. Symbolic links inside a directory are not followed (their target is either
/// in the tree as well or outside what was asked for); a named symlink is. A file reached
/// more than once, under any spelling of its path, is one input at its first position.
///
/// Returns the inputs and the directory arguments, indexed as in `Input::File::dirs`.
pub fn expand(paths: &[PathBuf]) -> (Vec<Input>, Vec<PathBuf>) {
    let mut files = Files::default();
    let mut dirs = Vec::new();
    for path in paths {
        if fs::metadata(path).is_ok_and(|m| m.is_dir()) {
            dirs.push(path.clone());
            walk(path, dirs.len() - 1, &mut files);
        } else {
            files.add(path.clone(), None);
        }
    }
    (files.out, dirs)
}

/// The inputs so far, and where each file's entry is, by its canonical path.
#[derive(Default)]
struct Files {
    out: Vec<Input>,
    at: HashMap<PathBuf, usize>,
}

impl Files {
    /// Adds a file named on the command line (`dir` none) or found in directory `dir`.
    fn add(&mut self, path: PathBuf, dir: Option<usize>) {
        // Only the key: on Windows the canonical form is a `\\?\` path, not what to show.
        let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if let Some(&i) = self.at.get(&key) {
            if let Input::File { named, dirs, .. } = &mut self.out[i] {
                *named |= dir.is_none();
                dirs.extend(dir);
            }
            return;
        }
        self.at.insert(key, self.out.len());
        self.out.push(Input::File {
            path,
            named: dir.is_none(),
            dirs: dir.into_iter().collect(),
        });
    }
}

fn walk(dir: &Path, root: usize, files: &mut Files) {
    let listed = fs::read_dir(dir).and_then(|it| it.collect::<std::io::Result<Vec<_>>>());
    let mut entries = match listed {
        Ok(e) => e,
        Err(e) => {
            files.out.push(Input::Error {
                path: dir.to_path_buf(),
                error: format!("cannot read directory: {e}"),
            });
            return;
        }
    };
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = child(dir, &entry.file_name());
        // `file_type` does not follow symbolic links.
        match entry.file_type() {
            Ok(t) if t.is_symlink() => files.out.push(Input::Skipped {
                path,
                reason: "symbolic link (not followed in a directory)".into(),
            }),
            Ok(t) if t.is_dir() => walk(&path, root, files),
            Ok(t) if t.is_file() => files.add(path, Some(root)),
            Ok(_) => files.out.push(Input::Skipped {
                path,
                reason: "not a regular file".into(),
            }),
            Err(e) => files.out.push(Input::Error {
                path,
                error: e.to_string(),
            }),
        }
    }
}

/// `dir` joined with `name`, as the report shows it. On Windows the separator is `/` when `dir`
/// uses only `/`, so that `out/bin` lists `out/bin/app.exe`, not `out/bin\app.exe`.
fn child(dir: &Path, name: &OsStr) -> PathBuf {
    #[cfg(windows)]
    if let (Some(d), Some(n)) = (dir.to_str(), name.to_str()) {
        if d.contains('/') && !d.contains('\\') {
            let sep = if d.ends_with('/') { "" } else { "/" };
            return PathBuf::from(format!("{d}{sep}{n}"));
        }
    }
    dir.join(name)
}

/// Reads the file at `path`. With `skip`, a file that is surely not ELF, PE, Mach-O or WebAssembly, judged
/// from its first bytes, is passed over with the reason, so that a directory of large data
/// files is not read in full.
pub fn read(path: &Path, skip: bool) -> io::Result<Result<Vec<u8>, String>> {
    let mut f = fs::File::open(path)?;
    let mut data = Vec::new();
    // A read error here is left for the full read to report.
    if skip && (&mut f).take(8).read_to_end(&mut data).is_ok() {
        if let Some(reason) = not_binary(&data) {
            return Ok(Err(reason));
        }
    }
    f.read_to_end(&mut data)?;
    Ok(Ok(data))
}

/// Why a file that starts with `head` is surely not ELF, PE, Mach-O or WebAssembly. `None` where the whole
/// file must be read to tell.
fn not_binary(head: &[u8]) -> Option<String> {
    // The PE signature can be anywhere after the DOS header, so every MZ file is read.
    if head.starts_with(b"MZ") {
        return None;
    }
    all_strip_core::detect(head).err().map(|e| e.to_string())
}
