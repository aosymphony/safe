//! THE OLD-VERSUS-NEW DIFFERENTIAL TESTS (hand-written) of the roots copies this crate carried that moved to
//! `fndn_prim::place`: each runs the copy as it stood and its replacement over the same worlds; they may differ
//! only by the expected divergences of their class (fndn-prim fixtures/expected-divergences.tsv).

use fndn_prim::fixtures::assert_divergences;
use fndn_prim::place_kit::roots;

#[test]
fn about_binary_is_the_family_command() {
    // cli/src/about.rs info: "binary" was format!("aoex-{family}")
    let fams: Vec<String> = ["safe", "prot", "wfen"].map(String::from).to_vec();
    assert_divergences("roots", "op/safe cli about.rs info", &fams, |f| format!("aoex-{f}"), |f| fndn_prim::place::Family::new(f).map(|f| f.command()).unwrap_or_default(), &[]);
}
