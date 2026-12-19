//! __LINKEDIT data other than the symbol table: function starts, data-in-code entries and the
//! export trie.

use std::collections::HashSet;

use super::parse::{
    LC_DATA_IN_CODE, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_FUNCTION_STARTS,
    MachO,
};
use super::trie;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::report::count;

/// `macho.function-starts` and `macho.data-in-code`: the data is zeroed, the command dropped.
pub(super) fn drop_tables(m: &mut MachO, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    for (cmd, id, what) in [
        (
            LC_FUNCTION_STARTS,
            PassId::MachoFunctionStarts,
            "LC_FUNCTION_STARTS",
        ),
        (LC_DATA_IN_CODE, PassId::MachoDataInCode, "LC_DATA_IN_CODE"),
    ] {
        if ctx.on(id) {
            while let Some(i) = m.find(cmd) {
                // As stored: a table past the end of the file is an error here.
                let (o, s) = (m.get32(i, 8) as usize, m.get32(i, 12) as usize);
                let n = p.zero(o..o + s)?;
                let size = m.cmds.remove(i).data.len();
                ctx.change(id, format!("removed {what}"), n + size);
            }
        }
    }
    Ok(())
}

/// Rebuilds the export trie of an executable with only the names still in the symbol table.
pub(super) fn trim_exports(
    m: &MachO,
    p: &mut Patcher,
    ctx: &mut Ctx,
    keep: &HashSet<Vec<u8>>,
) -> Result<()> {
    let loc = if let Some(i) = m.find(LC_DYLD_EXPORTS_TRIE) {
        Some((m.get32(i, 8) as usize, m.get32(i, 12) as usize))
    } else {
        m.find(LC_DYLD_INFO_ONLY)
            .or(m.find(LC_DYLD_INFO))
            .map(|i| (m.get32(i, 40) as usize, m.get32(i, 44) as usize))
    };
    let Some((off, size)) = loc.filter(|&(_, s)| s > 0) else {
        return Ok(());
    };
    let Some(entries) = trie::parse(p.get(off, size)?) else {
        ctx.skip(
            PassId::MachoExportedSymbols,
            "export trie could not be parsed",
        );
        // The symbol table lost them, but dyld still finds them all here.
        ctx.residue(
            super::EXPORTS,
            "export trie could not be parsed, so it stays as it is",
        );
        return Ok(());
    };
    let kept: Vec<_> = entries
        .iter()
        .filter(|(n, _)| keep.contains(n) || n.as_slice() == b"__mh_execute_header")
        .cloned()
        .collect();
    if kept.len() == entries.len() {
        return Ok(());
    }
    let mut t = trie::build(&kept);
    if t.len() > size {
        ctx.skip(
            PassId::MachoExportedSymbols,
            "rebuilt export trie would not fit",
        );
        // The symbol table lost them, but dyld still finds them all here.
        ctx.residue(
            super::EXPORTS,
            "rebuilt export trie would not fit, so it stays as it is",
        );
        return Ok(());
    }
    t.resize(size, 0);
    let n = p.overwrite(off, &t)?;
    ctx.change(
        PassId::MachoExportedSymbols,
        format!(
            "removed {} from the export trie",
            count(entries.len() - kept.len(), "name", "names")
        ),
        n,
    );
    Ok(())
}
