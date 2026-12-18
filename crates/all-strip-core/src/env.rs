//! The runtime environment a binary is built for: which loader and C library will run it, which
//! Apple platform, or which Windows subsystem.
//!
//! Most passes touch only data no loader reads, and those are safe everywhere. The few that
//! touch what a loader reads or checks consult the environment, detected from the file itself,
//! and decline where it would break the binary (unless the pass is forced).

use std::fmt;

/// The environment a binary is built for, detected from the file. Its string form (see
/// [`Display`](fmt::Display)) is the one reports use, such as `linux-glibc` or `android-21`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Env {
    /// GNU/Linux: glibc's dynamic loader.
    Glibc,
    /// Linux with musl's dynamic loader.
    Musl,
    /// Android: bionic's linker. `api` is the API level the NDK recorded in
    /// `.note.android.ident`, when present.
    Android {
        /// The API level from `.note.android.ident`.
        api: Option<u32>,
    },
    /// FreeBSD's run-time linker.
    FreeBsd,
    /// An executable linked statically, naming no C library (Go, static musl): the kernel loads
    /// it alone, with no dynamic loader involved.
    Static,
    /// An Apple platform, from `LC_BUILD_VERSION` or `LC_VERSION_MIN_*`. `min` is the minimum
    /// OS version, encoded as major << 16 | minor << 8 | patch (0 when the file gives none).
    Apple {
        /// The platform the file is built for.
        platform: ApplePlatform,
        /// The minimum OS version, as major << 16 | minor << 8 | patch.
        min: u32,
    },
    /// Windows in user mode: the GUI and console subsystems (no different for a DLL).
    Windows,
    /// Windows' native subsystem: kernel-mode drivers and native programs such as smss.exe.
    WindowsNative,
    /// The Windows boot environment (boot applications such as winload).
    WindowsBoot,
    /// UEFI firmware: applications, boot service and runtime drivers, option ROMs.
    Efi,
    /// Windows CE.
    WindowsCe,
    /// The Xbox subsystem.
    Xbox,
    /// Nothing in the file tells which loader runs it.
    Unknown,
}

impl Env {
    /// Whether the file is built for Android, with or without an API level.
    pub fn is_android(self) -> bool {
        matches!(self, Env::Android { .. })
    }

    /// The Apple device platform the file is built for, if it is built for one.
    pub fn apple_device(self) -> Option<ApplePlatform> {
        match self {
            Env::Apple { platform, .. } if platform.is_device() => Some(platform),
            _ => None,
        }
    }

    /// The environment of a file whose images say `self` and `other` (the slices of a fat
    /// Mach-O file): the same platform with the lower minimum version, or unknown.
    pub(crate) fn merge(self, other: Env) -> Env {
        match (self, other) {
            _ if self == other => self,
            (
                Env::Apple {
                    platform: a,
                    min: x,
                },
                Env::Apple {
                    platform: b,
                    min: y,
                },
            ) if a == b => Env::Apple {
                platform: a,
                min: x.min(y),
            },
            _ => Env::Unknown,
        }
    }
}

/// Apple platforms by their `LC_BUILD_VERSION` id (LLVM `BinaryFormat/MachO.def`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplePlatform {
    /// macOS.
    MacOs,
    /// iOS and iPadOS.
    Ios,
    /// tvOS.
    TvOs,
    /// watchOS.
    WatchOs,
    /// bridgeOS, which runs on the T2 security chip.
    BridgeOs,
    /// Mac Catalyst: iPad apps built to run on macOS.
    MacCatalyst,
    /// The iOS simulator, on macOS.
    IosSimulator,
    /// The tvOS simulator, on macOS.
    TvOsSimulator,
    /// The watchOS simulator, on macOS.
    WatchOsSimulator,
    /// DriverKit: drivers that run in user space on macOS.
    DriverKit,
    /// visionOS.
    VisionOs,
    /// The visionOS simulator, on macOS.
    VisionOsSimulator,
}

impl ApplePlatform {
    pub(crate) fn from_id(id: u32) -> Option<ApplePlatform> {
        use ApplePlatform::*;
        Some(match id {
            1 => MacOs,
            2 => Ios,
            3 => TvOs,
            4 => WatchOs,
            5 => BridgeOs,
            6 => MacCatalyst,
            7 => IosSimulator,
            8 => TvOsSimulator,
            9 => WatchOsSimulator,
            10 => DriverKit,
            11 => VisionOs,
            12 => VisionOsSimulator,
            _ => return None,
        })
    }

    /// A device platform: it runs only code signed with an Apple-issued certificate (Apple
    /// Platform Security, "App code signing process in iOS, iPadOS, tvOS, watchOS and visionOS").
    /// Simulators and Mac Catalyst run on macOS.
    pub fn is_device(self) -> bool {
        use ApplePlatform::*;
        matches!(self, Ios | TvOs | WatchOs | BridgeOs | VisionOs)
    }

    /// The name Apple gives it.
    pub fn marketing_name(self) -> &'static str {
        use ApplePlatform::*;
        match self {
            MacOs => "macOS",
            Ios => "iOS",
            TvOs => "tvOS",
            WatchOs => "watchOS",
            BridgeOs => "bridgeOS",
            MacCatalyst => "Mac Catalyst",
            IosSimulator => "the iOS Simulator",
            TvOsSimulator => "the tvOS Simulator",
            WatchOsSimulator => "the watchOS Simulator",
            DriverKit => "DriverKit",
            VisionOs => "visionOS",
            VisionOsSimulator => "the visionOS Simulator",
        }
    }

    fn name(self) -> &'static str {
        use ApplePlatform::*;
        match self {
            MacOs => "macos",
            Ios => "ios",
            TvOs => "tvos",
            WatchOs => "watchos",
            BridgeOs => "bridgeos",
            MacCatalyst => "maccatalyst",
            IosSimulator => "ios-simulator",
            TvOsSimulator => "tvos-simulator",
            WatchOsSimulator => "watchos-simulator",
            DriverKit => "driverkit",
            VisionOs => "visionos",
            VisionOsSimulator => "visionos-simulator",
        }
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
            Env::Apple { platform, min: 0 } => f.write_str(platform.name()),
            Env::Apple { platform, min } => {
                let (major, minor, patch) = (min >> 16, min >> 8 & 0xff, min & 0xff);
                write!(f, "{}-{major}.{minor}", platform.name())?;
                if patch != 0 {
                    write!(f, ".{patch}")?;
                }
                Ok(())
            }
            Env::Windows => f.write_str("windows"),
            Env::WindowsNative => f.write_str("windows-native"),
            Env::WindowsBoot => f.write_str("windows-boot"),
            Env::Efi => f.write_str("efi"),
            Env::WindowsCe => f.write_str("windows-ce"),
            Env::Xbox => f.write_str("xbox"),
            Env::Unknown => f.write_str("unknown"),
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Env {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
