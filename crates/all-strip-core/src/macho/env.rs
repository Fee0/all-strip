//! Which Apple platform a Mach-O image is built for.

use super::parse::{
    LC_BUILD_VERSION, LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_TVOS,
    LC_VERSION_MIN_WATCHOS, MachO,
};
use crate::env::{ApplePlatform, Env};

/// From `LC_BUILD_VERSION` (platform, then minimum OS version), or else the older
/// `LC_VERSION_MIN_*` commands. A zippered library has two `LC_BUILD_VERSION`s, macOS and Mac
/// Catalyst; it is reported as macOS.
pub(super) fn detect(m: &MachO) -> Env {
    let mut found = None;
    for (i, c) in m.cmds.iter().enumerate() {
        let platform = match c.cmd {
            LC_BUILD_VERSION => ApplePlatform::from_id(m.get32(i, 8)),
            LC_VERSION_MIN_MACOSX => Some(ApplePlatform::MacOs),
            LC_VERSION_MIN_IPHONEOS => Some(ApplePlatform::Ios),
            LC_VERSION_MIN_TVOS => Some(ApplePlatform::TvOs),
            LC_VERSION_MIN_WATCHOS => Some(ApplePlatform::WatchOs),
            _ => None,
        };
        let min_at = if c.cmd == LC_BUILD_VERSION { 12 } else { 8 };
        if let Some(platform) = platform {
            let env = Env::Apple {
                platform,
                min: m.get32(i, min_at),
            };
            if platform == ApplePlatform::MacOs {
                return env;
            }
            found.get_or_insert(env);
        }
    }
    found.unwrap_or(Env::Unknown)
}
