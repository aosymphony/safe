//! THE OLD-VERSUS-NEW DIFFERENTIAL TESTS (hand-written) of the roots copies this crate carried that moved to
//! `fndn_prim::place`: each runs the copy as it stood and its replacement over the same worlds; they may differ
//! only by the expected divergences of their class (fndn-prim fixtures/expected-divergences.tsv).
// ── the differential kit of this crate's hand-written roots tests ──
#[allow(unused_imports)]
use std::path::{Path, PathBuf};

#[allow(unused_imports)]
use fndn_prim::fixtures::{assert_divergences, assert_roots_divergences, place_case, place_cases, place_kind, PlaceCase};
#[allow(unused_imports)]
use fndn_prim::place::Roots;

const AOENV: &str = "ao.env is not read";
const TEST: &str = "under a test the live /dat/ao";
const BLANK: &str = "a blank AO_DATA or AO_HOME is taken as given";

#[allow(dead_code)]
fn roots(w: &PlaceCase) -> Roots {
    Roots::resolve(&|k| w.var(k), &|p| w.read(p), w.exe.as_deref())
}

/// The roots matrix through `old` and `new`: a world may differ by its
/// kind (blank, test, aoenv) or, where `var` is not given, by `unset_why`
/// (the copy's own default); nothing else.
#[allow(dead_code)]
fn check<O: PartialEq + std::fmt::Debug>(copy: &str, var: &str, old: impl Fn(&PlaceCase) -> O, new: impl Fn(&PlaceCase) -> O, unset_why: &str) {
    let inputs = place_cases();
    let mut expected: Vec<(String, String)> = Vec::new();
    for l in &inputs {
        let w = place_case(l);
        if old(&w) == new(&w) {
            continue;
        }
        let why = match place_kind(l) {
            "blank" => BLANK,
            "test" => TEST,
            "aoenv" => AOENV,
            _ if w.var(var).is_none_or(|v| v.trim().is_empty()) => unset_why,
            _ => continue,
        };
        expected.push((l.clone(), why.to_string()));
    }
    let refs: Vec<(&str, &str)> = expected.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    assert_divergences("roots", copy, &inputs, |l| old(&place_case(l)), |l| new(&place_case(l)), &refs);
}

/// A family-binary world: a private directory with `bin/`, `home/bin/`,
/// `plugins/` and `beside/`, the family's command placed where `label`
/// says, and the environment of that world. Labels: override-file,
/// override-missing, path, home-bin, plugin-dir, none.
#[allow(dead_code)]
struct BinWorld {
    dir: PathBuf,
}

#[allow(dead_code)]
impl BinWorld {
    const LABELS: &'static [&'static str] = &["override-file", "override-missing", "path", "home-bin", "plugin-dir", "none"];

    fn new(tag: &str) -> BinWorld {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("prim-bin-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["bin", "home/bin", "plugins", "over"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        BinWorld { dir }
    }

    /// The world of `label` for `family` (`cmd` = its command): the
    /// environment as pairs; files placed.
    fn env(&self, label: &str, family: &str, cmd: &str) -> Vec<(String, String)> {
        for d in ["bin", "home/bin", "plugins", "over"] {
            let _ = std::fs::remove_file(self.dir.join(d).join(cmd));
        }
        let put = |d: &str| std::fs::write(self.dir.join(d).join(cmd), "#!/bin/sh\n").unwrap();
        let var = format!("AOEX_{}_BIN", family.to_ascii_uppercase());
        let mut env = vec![("AO_HOME".to_string(), self.dir.join("home").display().to_string()), ("PATH".to_string(), self.dir.join("bin").display().to_string())];
        match label {
            "override-file" => {
                put("over");
                env.push((var, self.dir.join("over").join(cmd).display().to_string()));
            }
            "override-missing" => env.push((var, self.dir.join("over").join("missing").display().to_string())),
            "path" => put("bin"),
            "home-bin" => put("home/bin"),
            "plugin-dir" => {
                put("plugins");
                env.push(("AO_PLUGIN_DIR".to_string(), self.dir.join("plugins").display().to_string()));
            }
            _ => {}
        }
        env
    }
}

impl Drop for BinWorld {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[allow(dead_code)]
fn lookup(env: &[(String, String)]) -> impl Fn(&str) -> Option<String> + '_ {
    move |k| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
}

/// `fndn_prim::place::family_bin` in a world (no running program known).
#[allow(dead_code)]
fn place_bin(env: &[(String, String)], family: &str) -> Result<PathBuf, fndn_prim::place::BinError> {
    let e = lookup(env);
    let roots = Roots::resolve(&e, &|_| None, None);
    fndn_prim::place::family_bin_with(&e, &roots, &fndn_prim::place::Family::new(family).unwrap())
}

/// The family-binary differential: each label of [`BinWorld::LABELS`]
/// through `old` and `new`; `expected` names the labels that may differ
/// with their why.
#[allow(dead_code)]
fn check_bin<O: PartialEq + std::fmt::Debug>(copy: &str, family: &str, old: impl Fn(&[(String, String)]) -> O, new: impl Fn(&[(String, String)]) -> O, expected: &[(&str, &str)]) {
    let w = BinWorld::new(family);
    let cmd = fndn_prim::place::Family::new(family).unwrap().command();
    let inputs: Vec<String> = BinWorld::LABELS.iter().map(|s| s.to_string()).collect();
    let outs: Vec<(String, O, O)> = inputs.iter().map(|l| {
        let env = w.env(l, family, &cmd);
        (l.clone(), old(&env), new(&env))
    }).collect();
    let o = |l: &str| outs.iter().find(|(x, _, _)| x == l).map(|(_, a, _)| format!("{a:?}")).unwrap();
    let n = |l: &str| outs.iter().find(|(x, _, _)| x == l).map(|(_, _, b)| format!("{b:?}")).unwrap();
    // paths of the world are made relative so that old and new compare by place
    let strip = |s: String| s.replace(&w.dir.display().to_string(), "<world>");
    assert_divergences("roots", copy, &inputs, |l| strip(o(l)), |l| strip(n(l)), expected);
}

#[test]
fn about_binary_is_the_family_command() {
    // cli/src/about.rs info: "binary" was format!("aoex-{family}")
    let fams: Vec<String> = ["safe", "prot", "wfen"].map(String::from).to_vec();
    assert_divergences("roots", "op/safe cli about.rs info", &fams, |f| format!("aoex-{f}"), |f| fndn_prim::place::Family::new(f).map(|f| f.command()).unwrap_or_default(), &[]);
}
