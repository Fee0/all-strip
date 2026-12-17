//! The runtime environment a binary is built for: which loader and C library will run it.
//!
//! Most passes touch only data no loader reads, and those are safe everywhere. The few that
//! touch what a loader reads or checks consult the environment, detected from the file itself,
//! and decline where it would break the binary (unless the pass was enabled by its exact id).

use std::fmt;

use serde::{Serialize, Serializer};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Env {
    /// GNU/Linux: glibc's dynamic loader.
    Glibc,
    /// Linux with musl's dynamic loader.
    Musl,
    /// Android: bionic's linker. `api` is the API level the NDK recorded in
    /// `.note.android.ident`, when present.
    Android {
        api: Option<u32>,
    },
    FreeBsd,
    /// An executable linked statically, naming no C library (Go, static musl): the kernel loads
    /// it alone, with no dynamic loader involved.
    Static,
    /// Nothing in the file tells which loader runs it.
    Unknown,
}

impl Env {
    pub fn is_android(self) -> bool {
        matches!(self, Env::Android { .. })
    }
}

impl fmt::Display for Env {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Env::Glibc => f.write_str("linux-glibc"),
            Env::Musl => f.write_str("linux-musl"),
            Env::Android { api: Some(api) } => write!(f, "android-{api}"),
            Env::Android { api: None } => f.write_str("android"),
            Env::FreeBsd => f.write_str("freebsd"),
            Env::Static => f.write_str("static"),
            Env::Unknown => f.write_str("unknown"),
        }
    }
}

impl Serialize for Env {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
