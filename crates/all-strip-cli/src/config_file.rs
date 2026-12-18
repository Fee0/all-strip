//! The configuration file given with `--config`, and the effective configuration that
//! `--print-config` writes.
//!
//! Each key corresponds to a command-line flag and is read into the same `Config` calls. Only
//! the order differs: flags apply in the order given, while a file's lists are applied from the
//! least to the most specific, so that writing them in any order means the same.

use std::collections::BTreeMap;
use std::path::Path;

use all_strip_core::{Config, PassId, Preset, Result as CoreResult};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::args::{PresetArg, only};

/// The file format version this all-strip reads and writes.
pub const VERSION: u32 = 1;

/// The keys of a configuration file.
#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// The file format version; a file without it is read as the current version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// `--preset`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<PresetArg>,
    /// `--only`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only: Option<Vec<String>>,
    /// `--enable`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enable: Vec<String>,
    /// `--disable`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disable: Vec<String>,
    /// `--force`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub force: Vec<String>,
    /// `--mode`, by pass id: `"elf.build-id" = "zero"`, or nested as `[modes.elf]`.
    #[serde(
        default,
        deserialize_with = "flat_modes",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub modes: BTreeMap<String, String>,
    /// `--scrub-path`.
    #[serde(default, rename = "scrub-path", skip_serializing_if = "Vec::is_empty")]
    pub scrub_path: Vec<ScrubPathEntry>,
}

/// One `[[scrub-path]]` table: `--scrub-path FROM=TO`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScrubPathEntry {
    pub from: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub to: String,
}

/// Reads `[modes]` with pass ids as quoted keys (`"elf.build-id" = "zero"`), unquoted dotted
/// keys (`elf.build-id = "zero"`) or nested tables (`[modes.elf]`): TOML reads the last two as
/// tables, which are joined back into ids here. One id given in two of these forms is an error.
fn flat_modes<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    fn flatten<E: serde::de::Error>(
        prefix: &str,
        table: toml::Table,
        out: &mut BTreeMap<String, String>,
    ) -> Result<(), E> {
        for (key, value) in table {
            let id = if prefix.is_empty() {
                key
            } else {
                format!("{prefix}.{key}")
            };
            match value {
                toml::Value::String(mode) => {
                    if out.contains_key(&id) {
                        return Err(E::custom(format!(
                            "the mode of `{id}` is given twice: as a quoted key and as a \
                             dotted key or table"
                        )));
                    }
                    out.insert(id, mode);
                }
                toml::Value::Table(t) => flatten(&id, t, out)?,
                other => {
                    return Err(E::custom(format!(
                        "the mode of `{id}` must be a string, not {}",
                        other.type_str()
                    )));
                }
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    flatten("", toml::Table::deserialize(d)?, &mut out)?;
    Ok(out)
}

impl ConfigFile {
    /// Reads and checks a configuration file, and returns it with the SHA-256 of its bytes in
    /// hex. Errors name the file.
    pub fn load(path: &Path) -> Result<(Self, String), String> {
        let name = path.display().to_string();
        let bytes = std::fs::read(path).map_err(|e| format!("{name}: {e}"))?;
        let file = Self::parse(&decode(&bytes).map_err(|e| format!("{name}: {e}"))?, &name)?;
        let sha256 = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok((file, sha256))
    }

    /// Parses the text of a configuration file called `name` (for error messages).
    pub fn parse(text: &str, name: &str) -> Result<Self, String> {
        // Windows editors and PowerShell often start UTF-8 files with a byte order mark.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let file: ConfigFile = toml::from_str(text).map_err(|e| format!("{name}: {e}"))?;
        file.check().map_err(|e| format!("{name}: {e}"))?;
        Ok(file)
    }

    /// Rejects files whose meaning would be unclear.
    fn check(&self) -> Result<(), String> {
        if let Some(v) = self.version.filter(|v| *v != VERSION) {
            return Err(format!(
                "`version = {v}` is not a version this all-strip reads (it reads version {VERSION})"
            ));
        }
        if self.preset.is_some() && self.only.is_some() {
            return Err("set either `preset` or `only`, not both".into());
        }
        if self.only.as_ref().is_some_and(Vec::is_empty) {
            return Err("`only` is empty, so no pass would run".into());
        }
        // Exact ids are applied after patterns, and enable and disable of one exact id would
        // contradict each other.
        let exact = |list: &[String]| -> Vec<String> {
            list.iter().filter(|p| !p.contains('*')).cloned().collect()
        };
        let mut enabled = exact(&self.enable);
        if !self.scrub_path.is_empty() {
            enabled.push("scrub.paths".into());
        }
        enabled.extend(exact(&self.force));
        for id in exact(&self.disable) {
            if enabled.contains(&id) {
                let why = if self.force.contains(&id) {
                    "`force` and `disable`"
                } else if self.enable.contains(&id) {
                    "`enable` and `disable`"
                } else {
                    "`disable`, but the [[scrub-path]] entries enable it"
                };
                return Err(format!("`{id}` is in {why}"));
            }
        }
        Ok(())
    }

    /// The starting set of passes: `only`, or `preset` (default: the default preset).
    pub fn start(&self) -> CoreResult<Config> {
        match &self.only {
            Some(patterns) => only(patterns),
            None => Ok(Config::preset(
                self.preset.map_or(Preset::Default, Preset::from),
            )),
        }
    }

    /// Applies `enable`, `disable` and `force`, from the least to the most specific: patterns
    /// (enable, then disable), then exact ids (enable, then disable), then forced passes. The
    /// [[scrub-path]] entries count as enabling scrub.paths by its id.
    pub fn select(&self, cfg: &mut Config) -> CoreResult<()> {
        let (glob_on, exact_on): (Vec<&String>, Vec<&String>) =
            self.enable.iter().partition(|p| p.contains('*'));
        let (glob_off, exact_off): (Vec<&String>, Vec<&String>) =
            self.disable.iter().partition(|p| p.contains('*'));
        for p in glob_on {
            cfg.enable(p)?;
        }
        for p in glob_off {
            cfg.disable(p)?;
        }
        for p in exact_on {
            cfg.enable(p)?;
        }
        if !self.scrub_path.is_empty() {
            cfg.enable("scrub.paths")?;
        }
        for p in exact_off {
            cfg.disable(p)?;
        }
        for id in &self.force {
            cfg.force(id)?;
        }
        Ok(())
    }

    /// Applies the modes and adds the scrub paths (without enabling scrub.paths).
    pub fn settings(&self, cfg: &mut Config) -> CoreResult<()> {
        for (id, mode) in &self.modes {
            cfg.set_mode(id, mode)?;
        }
        for s in &self.scrub_path {
            cfg.add_scrub_path(&s.from, &s.to)?;
        }
        Ok(())
    }
}

/// The text of a file in UTF-8, or in UTF-16 with a byte order mark, which is what `>` writes
/// in Windows PowerShell 5.1.
fn decode(bytes: &[u8]) -> Result<String, String> {
    let units: Vec<u16> = match bytes {
        [0xff, 0xfe, rest @ ..] => rest
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect(),
        [0xfe, 0xff, rest @ ..] => rest
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect(),
        _ => {
            return String::from_utf8(bytes.to_vec())
                .map_err(|_| "not UTF-8 or UTF-16 text".to_string());
        }
    };
    if bytes.len() % 2 != 0 {
        return Err("not UTF-16 text (odd length)".to_string());
    }
    String::from_utf16(&units).map_err(|_| "not UTF-16 text".to_string())
}

/// A configuration file that gives exactly `cfg` when read back with no other flags.
///
/// It is a snapshot: `only` lists every pass that runs and `force` the forced ones, by id, so
/// passes that a later all-strip adds to a preset do not run under it. Modes are listed for
/// passes that run, where they differ from the default, and scrub paths while scrub.paths runs:
/// settings that do nothing would be warned about when the file is read.
pub fn effective(cfg: &Config) -> ConfigFile {
    let ids = |keep: &dyn Fn(PassId) -> bool| -> Vec<String> {
        PassId::ALL
            .iter()
            .copied()
            .filter(|&p| keep(p))
            .map(|p| p.as_str().to_string())
            .collect()
    };
    let scrub_path = if cfg.is_enabled(PassId::ScrubPaths) {
        cfg.scrub_paths()
            .iter()
            .map(|s| ScrubPathEntry {
                from: s.from.clone(),
                to: s.to.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    ConfigFile {
        version: Some(VERSION),
        only: Some(ids(&|id| cfg.is_enabled(id))),
        force: ids(&|id| cfg.is_forced(id)),
        modes: PassId::ALL
            .iter()
            .copied()
            .filter(|&p| cfg.is_enabled(p))
            .filter(|&p| p.info().modes.first().is_some_and(|d| cfg.mode(p) != *d))
            .map(|p| (p.as_str().to_string(), cfg.mode(p).to_string()))
            .collect(),
        scrub_path,
        ..ConfigFile::default()
    }
}

/// `effective(cfg)` as the text of a configuration file.
pub fn render(cfg: &Config) -> String {
    let body = toml::to_string_pretty(&effective(cfg)).expect("configuration serialises");
    format!(
        "# Effective configuration of all-strip {}; use it with --config.\n{body}",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Cli, merge};

    fn cli(args: &[&str]) -> Cli {
        let all = ["astrip"].iter().chain(args).chain(&["x"]);
        Cli::try_parse_ordered_from(all).unwrap()
    }

    fn parse(text: &str) -> ConfigFile {
        ConfigFile::parse(text, "test.toml").unwrap()
    }

    /// Builds the configuration of `args` on top of the file `text` (if any).
    fn build(args: &[&str], text: Option<&str>) -> Config {
        let file = text.map(parse);
        merge(&cli(args), file.as_ref().map(|f| ("test.toml", f)))
            .unwrap()
            .cfg
    }

    fn warnings(args: &[&str], text: Option<&str>) -> Vec<String> {
        let file = text.map(parse);
        merge(&cli(args), file.as_ref().map(|f| ("test.toml", f)))
            .unwrap()
            .warnings
    }

    fn assert_same(a: &Config, b: &Config, case: &str) {
        for &p in PassId::ALL {
            assert_eq!(a.is_enabled(p), b.is_enabled(p), "{case}: {p} enabled");
            assert_eq!(a.is_forced(p), b.is_forced(p), "{case}: {p} forced");
            // The mode of a pass that is off does nothing, and is not printed.
            if a.is_enabled(p) {
                assert_eq!(a.mode(p), b.mode(p), "{case}: {p} mode");
            }
        }
        if a.is_enabled(PassId::ScrubPaths) {
            assert_eq!(a.scrub_paths(), b.scrub_paths(), "{case}: scrub paths");
        }
    }

    #[test]
    fn printed_config_reads_back_the_same() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (&[], None),
            (&["--preset", "minimal"], None),
            (&["--preset", "max"], None),
            (&["--preset", "minimal", "-e", "pe.*"], None),
            (
                &["-e", "pe.*", "-d", "pe.checksum", "--force", "pe.overlay"],
                None,
            ),
            (
                &[
                    "--only",
                    "elf.*",
                    "--force",
                    "macho.code-signature",
                    "-m",
                    "elf.build-id=zero",
                ],
                None,
            ),
            (&["--only", "pe.rich-header"], None),
            (
                &["--only", "pe.rich-header", "--force", "pe.rich-header"],
                None,
            ),
            (
                &[
                    "--preset",
                    "max",
                    "-d",
                    "elf.*",
                    "--scrub-path",
                    r"C:\Users\alice=C:\src",
                ],
                None,
            ),
            (&["--scrub-path", "/home/alice"], None),
            (&["-e", "elf.rpath"], Some(r#"disable = ["elf.rpath"]"#)),
            (
                &["-d", "scrub.paths"],
                Some("[[scrub-path]]\nfrom = \"/home/alice\"\nto = \"/src\"\n"),
            ),
            (
                &["-m", "macho.uuid=random"],
                Some(
                    "only = [\"macho.*\"]\nforce = [\"macho.rpath\"]\n[modes.macho]\nuuid = \"zero\"\n",
                ),
            ),
            // A shared file's modes for passes that --only leaves out.
            (
                &["--only", "elf.*"],
                Some("[modes]\n\"pe.timestamp\" = \"zero\"\n\"elf.build-id\" = \"zero\"\n"),
            ),
        ];
        for (args, text) in cases {
            let case = format!("{args:?} on {text:?}");
            let want = build(args, *text);
            let printed = render(&want);
            let have = build(&[], Some(&printed));
            assert_same(&want, &have, &case);
            // Read back alone, it has nothing to warn about.
            assert_eq!(warnings(&[], Some(&printed)), [] as [String; 0], "{case}");
            // A second round prints the same file.
            assert_eq!(render(&have), printed, "{case}");
        }
    }

    #[test]
    fn printed_config_is_a_closed_list() {
        let printed = effective(&build(
            &["--only", "pe.*", "--force", "pe.image-base"],
            None,
        ));
        assert_eq!(printed.version, Some(VERSION));
        assert_eq!(printed.preset, None);
        let only = printed.only.unwrap();
        assert!(only.iter().all(|id| id.starts_with("pe.")) && only.len() > 5);
        assert_eq!(printed.force, ["pe.image-base"]);
    }

    #[test]
    fn enabling_by_id_does_not_force() {
        let c = build(
            &["-e", "elf.section-headers"],
            Some(r#"enable = ["macho.code-signature"]"#),
        );
        assert!(c.is_enabled(PassId::ElfSectionHeaders) && !c.is_forced(PassId::ElfSectionHeaders));
        assert!(
            c.is_enabled(PassId::MachoCodeSignature) && !c.is_forced(PassId::MachoCodeSignature)
        );
        let c = build(
            &["--force", "elf.section-headers"],
            Some(r#"force = ["pe.image-base"]"#),
        );
        assert!(c.is_forced(PassId::ElfSectionHeaders) && c.is_forced(PassId::PeImageBase));
    }

    #[test]
    fn flags_apply_in_order() {
        let c = build(&["-d", "*", "-e", "elf.symtab"], None);
        assert!(c.is_enabled(PassId::ElfSymtab) && !c.is_enabled(PassId::ElfDebug));
        let c = build(
            &["-e", "pe.overlay", "-d", "pe.*", "-e", "pe.checksum"],
            None,
        );
        assert!(!c.is_enabled(PassId::PeOverlay) && c.is_enabled(PassId::PeChecksum));
        let c = build(&["--scrub-path", "/home/a", "-d", "scrub.paths"], None);
        assert!(!c.is_enabled(PassId::ScrubPaths));
        let c = build(&["--force", "pe.overlay", "-d", "pe.*"], None);
        assert!(!c.is_enabled(PassId::PeOverlay) && !c.is_forced(PassId::PeOverlay));
    }

    #[test]
    fn the_file_applies_the_most_specific_entry() {
        // Written in either order, an exact id beats a pattern.
        let c = build(&[], Some("disable = [\"*\"]\nenable = [\"elf.symtab\"]\n"));
        assert!(c.is_enabled(PassId::ElfSymtab) && !c.is_enabled(PassId::ElfDebug));
        let c = build(
            &[],
            Some("enable = [\"pe.*\"]\ndisable = [\"pe.checksum\"]\n"),
        );
        assert!(c.is_enabled(PassId::PeOverlay) && !c.is_enabled(PassId::PeChecksum));
        // Forcing beats a disabling pattern.
        let c = build(
            &[],
            Some("disable = [\"macho.*\"]\nforce = [\"macho.code-signature\"]\n"),
        );
        assert!(c.is_forced(PassId::MachoCodeSignature) && !c.is_enabled(PassId::MachoUuid));
    }

    #[test]
    fn flags_apply_on_top_of_the_file() {
        // A flag beats the file where they disagree.
        let c = build(&["-e", "elf.rpath"], Some(r#"disable = ["elf.rpath"]"#));
        assert!(c.is_enabled(PassId::ElfRpath));
        let c = build(&["-d", "elf.rpath"], Some(r#"enable = ["elf.rpath"]"#));
        assert!(!c.is_enabled(PassId::ElfRpath));
        let c = build(
            &["-m", "elf.build-id=random"],
            Some("[modes]\n\"elf.build-id\" = \"zero\"\n"),
        );
        assert_eq!(c.mode(PassId::ElfBuildId), "random");
        // The file's starting set is used unless a flag replaces it.
        assert!(build(&[], Some(r#"preset = "max""#)).is_enabled(PassId::GoBuildinfo));
        let c = build(&["--preset", "minimal"], Some(r#"only = ["go.*"]"#));
        assert!(c.is_enabled(PassId::PeRichHeader) && !c.is_enabled(PassId::GoBuildid));
        // Scrub paths from both are kept, the file's first.
        let c = build(
            &["--scrub-path", "/home/bob"],
            Some("[[scrub-path]]\nfrom = \"/home/alice\"\n"),
        );
        let from: Vec<_> = c.scrub_paths().iter().map(|s| s.from.as_str()).collect();
        assert_eq!(from, ["/home/alice", "/home/bob"]);
    }

    #[test]
    fn only_or_preset_replaces_the_files_selection() {
        let file = "preset = \"max\"\nenable = [\"elf.rpath\"]\nforce = [\"pe.image-base\"]\n\
                    [modes]\n\"pe.timestamp\" = \"zero\"\n\
                    [[scrub-path]]\nfrom = \"/home/alice\"\n";
        let c = build(&["--only", "pe.*"], Some(file));
        assert!(c.is_enabled(PassId::PeOverlay) && !c.is_enabled(PassId::ElfRpath));
        assert!(!c.is_forced(PassId::PeImageBase) && !c.is_enabled(PassId::ScrubPaths));
        // Modes and scrub paths stay, for when the flags turn their passes on.
        assert_eq!(c.mode(PassId::PeTimestamp), "zero");
        assert_eq!(c.scrub_paths().len(), 1);
        let c = build(&["--preset", "minimal", "-e", "scrub.paths"], Some(file));
        assert!(!c.is_enabled(PassId::ElfRpath) && c.is_enabled(PassId::ScrubPaths));
        assert_eq!(c.scrub_paths().len(), 1);
        // The replaced selection is still checked.
        for bad in [
            "enable = [\"elf.rpth\"]",
            "force = [\"pe.*\"]",
            "only = [\"pe.chksum\"]",
        ] {
            let f = parse(bad);
            for flags in [&["--only", "pe.*"][..], &["--preset", "max"]] {
                assert!(
                    merge(&cli(flags), Some(("test.toml", &f))).is_err(),
                    "{bad} {flags:?}"
                );
            }
        }
        // No warnings about the file's settings for passes the narrower run leaves out.
        assert!(warnings(&["--only", "pe.*"], Some(file)).is_empty());
    }

    #[test]
    fn settings_without_effect_are_warned_about() {
        let w = warnings(&["-m", "elf.rpath=remove"], None);
        assert!(w.iter().any(|w| w.contains("elf.rpath")), "{w:?}");
        let w = warnings(&[], Some("[modes]\n\"elf.rpath\" = \"remove\"\n"));
        assert!(w.iter().any(|w| w.contains("elf.rpath")), "{w:?}");
        let w = warnings(&["--scrub-path", "/home/a", "-d", "scrub.*"], None);
        assert!(w.iter().any(|w| w.contains("scrub.paths is off")), "{w:?}");
        assert!(warnings(&["-e", "elf.rpath", "-m", "elf.rpath=remove"], None).is_empty());
    }

    #[test]
    fn bad_settings_are_rejected() {
        for text in [
            r#"disabel = ["elf.rpath"]"#,
            "[[scrub-path]]\nfrom = \"/a\"\nfrom2 = \"/b\"\n",
            "preset = \"max\"\nonly = [\"pe.*\"]\n",
            r#"preset = "maximum""#,
            "enable = \"elf.rpath\"",
            "only = []",
            "version = 2",
            "enable = [\"elf.rpath\"]\ndisable = [\"elf.rpath\"]\n",
            "force = [\"elf.rpath\"]\ndisable = [\"elf.rpath\"]\n",
            "disable = [\"scrub.paths\"]\n[[scrub-path]]\nfrom = \"/a\"\n",
            "[modes]\n\"elf.build-id\" = 1\n",
            // One mode written both quoted and as a table.
            "[modes]\n\"elf.build-id\" = \"zero\"\n[modes.elf]\nbuild-id = \"random\"\n",
            "[modes.elf]\nbuild-id = \"random\"\n[modes]\n\"elf.build-id\" = \"zero\"\n",
            "[modes]\n\"elf.build-id\" = \"zero\"\nelf.build-id = \"random\"\n",
            "[modes]\nelf.build-id = \"random\"\n\"elf.build-id\" = \"zero\"\n",
        ] {
            let e = ConfigFile::parse(text, "test.toml").unwrap_err();
            assert!(e.starts_with("test.toml: "), "{text}: {e}");
        }
        for text in [
            r#"enable = ["nope"]"#,
            r#"force = ["pe.*"]"#,
            "[modes]\n\"elf.build-id\" = \"bogus\"\n",
            "[modes]\nelf.nope = \"zero\"\n",
            "[[scrub-path]]\nfrom = \"/a\"\nto = \"/abc\"\n",
            r#"disable = ["*"]"#,
        ] {
            let file = parse(text);
            let e = merge(&cli(&[]), Some(("test.toml", &file)))
                .err()
                .unwrap_or_else(|| panic!("{text}: accepted"));
            assert!(
                e.starts_with("test.toml: ") || e == "no passes are enabled",
                "{text}: {e}"
            );
        }
        assert!(
            Cli::try_parse_ordered_from(["astrip", "--preset", "max", "--only", "pe.*", "x"])
                .is_err()
        );
        assert!(Cli::try_parse_ordered_from(["astrip", "--print-config", "x"]).is_err());
        assert!(merge(&cli(&["-d", "*"]), None).is_err());
        assert!(merge(&cli(&["--force", "pe.*"]), None).is_err());
    }

    #[test]
    fn modes_can_be_written_as_tables() {
        for text in [
            "[modes]\n\"elf.build-id\" = \"zero\"\n",
            "[modes]\nelf.build-id = \"zero\"\n",
            "[modes.elf]\nbuild-id = \"zero\"\n",
        ] {
            assert_eq!(parse(text).modes["elf.build-id"], "zero", "{text}");
        }
    }

    #[test]
    fn utf16_files_are_read() {
        let text = "preset = \"max\"\n";
        let le: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let be: Vec<u8> = [0xfe, 0xff]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        assert_eq!(decode(&le).unwrap(), text);
        assert_eq!(decode(&be).unwrap(), text);
        assert!(decode(&le[..le.len() - 1]).is_err());
        assert!(decode(&[0xc3, 0x28]).is_err());
    }

    #[test]
    fn a_byte_order_mark_is_accepted() {
        assert_eq!(
            parse("\u{feff}preset = \"max\"").preset,
            Some(PresetArg::Max)
        );
    }
}
