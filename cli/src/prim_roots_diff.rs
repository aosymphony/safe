//! THE OLD-VERSUS-NEW DIFFERENTIAL TESTS of the AO_DATA/AO_HOME resolvers this crate
//! carried and that moved to `fndn_prim::place`: each test runs the copy as it stood
//! (its expression over the world's variables) and the place call that replaced it over
//! the roots matrix (`fndn_prim::fixtures::place_cases`); they may differ only by the
//! expected divergences of class roots (fndn-prim fixtures/expected-divergences.tsv).
#[allow(unused_imports)]
use std::path::{Path, PathBuf};

use fndn_prim::fixtures::{assert_roots_divergences, PlaceCase};
use fndn_prim::place::Roots;

const KINDS: &[(&str, &str)] = &[("aoenv", "ao.env is not read"), ("test", "under a test the live /dat/ao"), ("blank", "a blank AO_DATA or AO_HOME is taken as given")];

fn roots(w: &PlaceCase) -> Roots {
    Roots::resolve(&|k| w.var(k), &|p| w.read(p), w.exe.as_deref())
}

#[test]
fn about_docs_dirs() {
    // cli/src/about.rs docs_dirs (H_GIVEN:empty)
    assert_roots_divergences("roots", "op/safe cli about.rs docs_dirs", |w| w.var("AO_HOME").filter(|v| !v.is_empty()).map(PathBuf::from), |w| fndn_prim::place::home_given(&|k| w.var(k)), KINDS);
}

#[test]
fn ops_new() {
    // cli/src/ops.rs new (H_GIVEN:empty)
    assert_roots_divergences("roots", "op/safe cli ops.rs new", |w| w.var("AO_HOME").filter(|v| !v.is_empty()).map(PathBuf::from), |w| fndn_prim::place::home_given(&|k| w.var(k)), KINDS);
}

#[test]
fn ops_new_2() {
    // cli/src/ops.rs new (D_DEF:empty)
    assert_roots_divergences("roots", "op/safe cli ops.rs new", |w| PathBuf::from(w.var("AO_DATA").filter(|v| !v.is_empty()).unwrap_or_else(|| "/dat/ao".into())), |w| roots(w).data().to_path_buf(), KINDS);
}
