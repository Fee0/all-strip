//! Which Apple platform a Mach-O image is built for.

use super::parse::{
    CPU_TYPE_X86, CPU_TYPE_X86_64, LC_BUILD_VERSION, LC_VERSION_MIN_IPHONEOS,
    LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS, MachO,
};
use crate::env::{ApplePlatform, Env};

/// From `LC_BUILD_VERSION` (platform, then minimum OS version), or else the older
/// `LC_VERSION_MIN_*` commands. A zippered library has two `LC_BUILD_VERSION`s, macOS and Mac
/// Catalyst; it is reported as macOS.
///
/// The `LC_VERSION_MIN_*` commands name no simulator: before `LC_BUILD_VERSION` a simulator
/// build said iOS, tvOS or watchOS, and only its Intel architecture tells it from a device
/// build (simulators ran only on Intel Macs then).
pub(super) fn detect(m: &MachO) -> Env {
    use ApplePlatform::*;
    let intel = matches!(m.cputype, CPU_TYPE_X86 | CPU_TYPE_X86_64);
    let mut found = None;
    for (i, c) in m.cmds.iter().enumerate() {
        let platform = match c.cmd {
            LC_BUILD_VERSION => ApplePlatform::from_id(m.get32(i, 8)),
            LC_VERSION_MIN_MACOSX => Some(MacOs),
            LC_VERSION_MIN_IPHONEOS => Some(if intel { IosSimulator } else { Ios }),
            LC_VERSION_MIN_TVOS => Some(if intel { TvOsSimulator } else { TvOs }),
            LC_VERSION_MIN_WATCHOS => Some(if intel { WatchOsSimulator } else { WatchOs }),
            _ => None,
        };
        let min_at = if c.cmd == LC_BUILD_VERSION { 12 } else { 8 };
        if let Some(platform) = platform {
            let env = Env::Apple {
                platform,
                min: m.get32(i, min_at),
            };
            if platform == MacOs {
                return env;
            }
            found.get_or_insert(env);
        }
    }
    found.unwrap_or(Env::Unknown)
}
