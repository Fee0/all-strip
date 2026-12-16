mod common;

use common::*;
use object::Object;
use ustrip_core::Preset;

#[test]
fn default_preset_removes_unloaded_metadata() {
    let input = fixture("elf/hello");
    let orig = object::File::parse(&*input).unwrap();
    let orig_build_id = orig.build_id().unwrap().unwrap().to_vec();
    assert!(orig.section_by_name(".debug_info").is_some());

    let (out, report) = strip_with(&input, &preset(Preset::Default));
    let f = object::File::parse(&*out).unwrap();
    // Section headers are gone, so no section survives by name.
    assert_eq!(f.sections().count(), 0);
    assert!(
        !contains(&out, b"GCC: ("),
        "compiler version left in .comment"
    );
    assert!(
        !contains(&out, b"-frecord-gcc-switches"),
        "command line left"
    );
    assert!(!contains(&out, &orig_build_id), "original build-id left");
    assert!(!contains(&out, b"hello-fixture"), "package note left");
    assert!(out.len() < input.len());
    let run = passes_run(&report);
    for p in [
        "elf.symtab",
        "elf.debug",
        "elf.comment",
        "elf.build-id",
        "elf.package-note",
        "elf.section-headers",
    ] {
        assert!(run.iter().any(|r| r == p), "{p} did not run: {run:?}");
    }
}

#[test]
fn build_id_modes() {
    let input = fixture("elf/hello");
    let orig_id = object::File::parse(&*input)
        .unwrap()
        .build_id()
        .unwrap()
        .unwrap()
        .to_vec();
    let mut cfg = only(&["elf.build-id"]);
    let (hashed, _) = strip_with(&input, &cfg);
    let hashed_id = object::File::parse(&*hashed)
        .unwrap()
        .build_id()
        .unwrap()
        .unwrap()
        .to_vec();
    assert_eq!(hashed_id.len(), orig_id.len());
    assert_ne!(hashed_id, orig_id);
    // Deterministic: the same input gives the same output.
    assert_eq!(strip_with(&input, &cfg).0, hashed);
    cfg.set_mode("elf.build-id", "zero").unwrap();
    let (zeroed, _) = strip_with(&input, &cfg);
    let id = object::File::parse(&*zeroed)
        .unwrap()
        .build_id()
        .unwrap()
        .unwrap()
        .to_vec();
    assert!(id.iter().all(|&b| b == 0));
}

#[test]
fn shared_library_keeps_section_headers_unless_explicit() {
    let input = fixture("elf/libfix.so");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    let f = object::File::parse(&*out).unwrap();
    assert!(
        f.section_by_name(".dynsym").is_some(),
        "section headers must stay for libraries"
    );
    assert!(f.section_by_name(".symtab").is_none());
    assert!(f.section_by_name(".debug_info").is_none());
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers")
    );

    let (out, _) = strip_with(&input, &only(&["elf.section-headers"]));
    assert_eq!(object::File::parse(&*out).unwrap().sections().count(), 0);
}

#[test]
fn rpath_drops_absolute_components_and_zeroes_the_string() {
    let input = fixture("elf/hello");
    assert!(contains(&input, b"/home/alice/work/lib"));
    let (out, report) = strip_with(&input, &only(&["elf.rpath"]));
    assert!(
        !contains(&out, b"/home/alice/work/lib"),
        "absolute RUNPATH component left"
    );
    assert!(contains(&out, b"$ORIGIN"));
    assert!(report.changes.iter().any(|c| c.pass == "elf.rpath"));

    let mut cfg = only(&["elf.rpath"]);
    cfg.set_mode("elf.rpath", "remove").unwrap();
    let (out, _) = strip_with(&input, &cfg);
    assert!(!contains(&out, b"$ORIGIN:/home"));
    assert!(!contains(&out, b"/home/alice/work/lib"));
}

#[test]
fn go_binary_with_section_headers_inside_the_image() {
    let input = fixture("elf/gohello");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(
        out.len() < input.len() - 500_000,
        "DWARF and symbols should be gone"
    );
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "elf.section-headers")
    );
}

#[test]
fn keeps_sections_when_their_pass_is_disabled() {
    let input = fixture("elf/hello");
    let (out, _) = strip_with(&input, &only(&["elf.debug"]));
    let f = object::File::parse(&*out).unwrap();
    assert!(f.section_by_name(".debug_info").is_none());
    assert!(f.section_by_name(".symtab").is_some());
    assert!(f.section_by_name(".comment").is_some());
    // The symbol table still resolves names.
    assert!(
        f.symbols()
            .any(|s| object::ObjectSymbol::name(&s) == Ok("main"))
    );
}

#[test]
fn big_endian_and_32_bit() {
    for f in [
        "elf/standalone-ppc64be",
        "elf/standalone-i686",
        "elf/standalone-aarch64",
    ] {
        let input = fixture(f);
        let (out, report) = strip_with(&input, &preset(Preset::Max));
        assert!(report.changed(), "{f}: nothing stripped");
        assert!(!contains(&out, b"GCC: ("), "{f}: .comment left");
        object::File::parse(&*out).unwrap();
    }
}
