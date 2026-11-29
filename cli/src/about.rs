//! `info` and `docs`: what the family is, which of its commands are built,
//! and its documents. The family's title and class come from its deploy
//! configuration (`specs/deploy/host/repo.conf`), compiled in; the commands
//! from the command tree itself. A command whose help says "not built yet"
//! counts as not built.

use std::path::PathBuf;

use serde_json::json;

/// The deploy configuration the title and the class are read from.
const REPO_CONF: &str = include_str!("../../specs/deploy/host/repo.conf");

fn conf(key: &str) -> String {
    REPO_CONF
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
        .unwrap_or_default()
}

/// Every visible leaf command of the tree (`list certificates`) with its help.
fn leaves(c: &clap::Command, prefix: &str, out: &mut Vec<(String, String)>) {
    for s in c.get_subcommands().filter(|s| !s.is_hide_set() && s.get_name() != "help") {
        let path = if prefix.is_empty() { s.get_name().to_string() } else { format!("{prefix} {}", s.get_name()) };
        if s.has_subcommands() {
            leaves(s, &path, out);
        } else {
            let about = s.get_about().map(|a| a.to_string()).unwrap_or_default();
            out.push((path, about.lines().next().unwrap_or("").trim().to_string()));
        }
    }
}

/// `info`: the family, its version, class and title, and every command with
/// whether it is built.
pub fn info(family: &str, tree: &clap::Command, as_json: bool) {
    let mut all = Vec::new();
    leaves(tree, "", &mut all);
    let built = |about: &str| !about.contains("not built yet");
    let n_built = all.iter().filter(|(_, a)| built(a)).count();
    if as_json {
        let rows: Vec<_> = all.iter().map(|(p, a)| json!({ "command": p, "built": built(a), "about": a })).collect();
        let v = json!({
            "family": family,
            "title": conf("TITLE"),
            "class": conf("CLASS"),
            "binary": fndn_prim::place::Family::new(family).map(|f| f.command()).unwrap_or_default(),
            "version": env!("CARGO_PKG_VERSION"),
            "built": n_built,
            "commands": rows,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return;
    }
    let width = all.iter().map(|(p, _)| p.len()).max().unwrap_or(8);
    println!("{family} — {}", conf("TITLE"));
    println!("class {} · aoex-{family} {}", conf("CLASS"), env!("CARGO_PKG_VERSION"));
    println!();
    println!("{n_built} of {} command(s) built; the others answer \"not built yet\"", all.len());
    for (p, a) in &all {
        println!("  {p:<width$}  {:<9}  {a}", if built(a) { "built" } else { "not built" });
    }
}

/// Where the family's documents are: the installation, else the checkout
/// the binary was built from.
fn docs_dirs(family: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(h) = fndn_prim::place::home_given(&|k| std::env::var(k).ok()) {
        out.push(PathBuf::from(h).join(family).join("docs").join("md"));
    }
    out.push(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/md")));
    out
}

fn title_of(text: &str) -> String {
    text.lines().find_map(|l| l.strip_prefix("# ")).unwrap_or("").trim().to_string()
}

/// `docs`: the family's documents, or one of them (`--name`); the error
/// (no documents, no such document) for the caller to report, exit 1.
pub fn docs(family: &str, name: Option<&str>, as_json: bool) -> Result<(), String> {
    let dirs = docs_dirs(family);
    let Some(dir) = dirs.iter().find(|d| d.is_dir()) else {
        let looked = dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", ");
        return Err(format!("no documents (looked in {looked})"));
    };
    if let Some(n) = name.filter(|n| !n.is_empty()) {
        let p = dir.join(format!("{}.md", n.trim_end_matches(".md")));
        let Ok(text) = std::fs::read_to_string(&p) else {
            return Err(format!("no document {n} in {} — `aoex {family} docs` lists them", dir.display()));
        };
        if as_json {
            let v = json!({ "name": n, "path": p.display().to_string(), "title": title_of(&text), "text": text });
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        } else {
            print!("{text}");
        }
        return Ok(());
    }
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "md")).collect())
        .unwrap_or_default();
    names.sort();
    let rows: Vec<(String, String)> = names
        .iter()
        .map(|p| (p.file_stem().unwrap_or_default().to_string_lossy().to_string(), title_of(&std::fs::read_to_string(p).unwrap_or_default())))
        .collect();
    if as_json {
        let v = json!({ "dir": dir.display().to_string(), "documents": rows.iter().map(|(n, t)| json!({ "name": n, "title": t })).collect::<Vec<_>>() });
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    } else {
        let width = rows.iter().map(|(n, _)| n.len()).max().unwrap_or(8);
        for (n, t) in &rows {
            println!("{n:<width$}  {t}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests: info
    #[test]
    fn the_title_and_class_come_from_repo_conf() {
        assert!(!conf("TITLE").is_empty());
        assert!(!conf("CLASS").is_empty());
    }

    // tests: docs
    #[test]
    fn the_checkout_documents_are_listed_and_read() {
        let family = env!("CARGO_PKG_NAME").trim_start_matches("aoex-");
        assert!(docs(family, None, false).is_ok());
        assert!(docs(family, Some("commands"), true).is_ok());
        assert!(docs(family, Some("no-such-document"), false).is_err());
    }
}
