//! Input format detection.

use crate::error::{Error, Result};
use crate::macho::parse::{FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64};

/// The container format of an input file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    /// ELF: Linux, Android and the BSDs.
    Elf,
    /// PE (Portable Executable): Windows and UEFI.
    Pe,
    /// A thin Mach-O file, for one architecture: macOS, iOS and the other Apple platforms.
    MachO,
    /// A universal (fat) Mach-O holding several thin slices.
    MachOFat,
    /// A WebAssembly module.
    Wasm,
}

#[cfg(feature = "serde")]
impl serde::Serialize for Format {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl Format {
    /// The name used in reports: `elf`, `pe`, `macho`, `macho-fat` or `wasm`.
    pub fn name(self) -> &'static str {
        match self {
            Format::Elf => "elf",
            Format::Pe => "pe",
            Format::MachO => "macho",
            Format::MachOFat => "macho-fat",
            Format::Wasm => "wasm",
        }
    }
}

/// Detects the container format from the first bytes of a file.
pub fn detect(data: &[u8]) -> Result<Format> {
    if data.len() >= 4 && &data[..4] == b"\x7fELF" {
        return Ok(Format::Elf);
    }
    if data.len() >= 0x40 && &data[..2] == b"MZ" {
        let lfanew = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
        let pe = lfanew.checked_add(4).and_then(|end| data.get(lfanew..end));
        if pe == Some(b"PE\0\0") {
            return Ok(Format::Pe);
        }
        return Err(Error::Unsupported(
            "MZ executable without a PE header (DOS or NE/LE)".into(),
        ));
    }
    if data.len() >= 8 && data[..4] == *b"\0asm" {
        return match data[4..8] {
            [1, 0, 0, 0] => Ok(Format::Wasm),
            [_, _, 1, 0] => Err(Error::Unsupported(
                "WebAssembly component: only core modules are supported".into(),
            )),
            _ => Err(Error::Unsupported(
                "WebAssembly module of an unknown version".into(),
            )),
        };
    }
    if data.len() >= 8 {
        let le = u32::from_le_bytes(data[..4].try_into().unwrap());
        if matches!(le, MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64) {
            return Ok(Format::MachO);
        }
        let be = u32::from_be_bytes(data[..4].try_into().unwrap());
        if be == FAT_MAGIC || be == FAT_MAGIC_64 {
            // Java class files share 0xcafebabe; their version field reads as a large count.
            let n = u32::from_be_bytes(data[4..8].try_into().unwrap());
            if n > 0 && n < 40 {
                return Ok(Format::MachOFat);
            }
            return Err(Error::Unsupported(
                "0xcafebabe file that is not a fat Mach-O (Java class?)".into(),
            ));
        }
    }
    Err(Error::Unsupported(
        "not an ELF, PE, Mach-O or WebAssembly file".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_magic() {
        assert_eq!(detect(b"\x7fELF\x02\x01\x01").unwrap(), Format::Elf);
        let mut pe = vec![0u8; 0x100];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(detect(&pe).unwrap(), Format::Pe);
        assert_eq!(
            detect(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1]).unwrap(),
            Format::MachO
        );
        assert_eq!(
            detect(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]).unwrap(),
            Format::MachOFat
        );
        assert!(detect(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]).is_err());
        assert!(detect(b"hello world").is_err());
        assert_eq!(detect(b"\0asm\x01\0\0\0").unwrap(), Format::Wasm);
        // A component (layer 1) is not a module.
        assert!(detect(b"\0asm\x0d\0\x01\0").is_err());
    }

    /// `e_lfanew` near `u32::MAX` must not overflow on 32-bit hosts.
    #[test]
    fn lfanew_at_the_end_of_the_address_space() {
        let mut pe = vec![0u8; 0x40];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(detect(&pe).is_err());
    }
}
