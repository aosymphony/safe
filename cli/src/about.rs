//! `info` and `docs`: what the family is and its documents (cli_about).

use cli_about::About;

const ABOUT: About = About {
    family: "safe",
    repo_conf: include_str!("../../specs/deploy/host/repo.conf"),
    version: env!("CARGO_PKG_VERSION"),
    checkout_docs: concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/md"),
};

pub fn info(tree: &clap::Command, as_json: bool) {
    cli_about::info(&ABOUT, tree, as_json);
}

pub fn docs(name: Option<&str>, as_json: bool) -> Result<(), String> {
    cli_about::docs(&ABOUT, name, as_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests: info
    // tests: docs
    #[test]
    fn the_documents_of_the_checkout_are_listed_and_read() {
        assert!(ABOUT.repo_conf.lines().any(|l| l.starts_with("TITLE=")) && ABOUT.repo_conf.lines().any(|l| l.starts_with("CLASS=")));
        assert_eq!(env!("CARGO_PKG_NAME"), format!("aoex-{}", ABOUT.family));
        assert!(docs(None, false).is_ok());
        assert!(docs(Some("commands"), true).is_ok());
        assert!(docs(Some("no-such-document"), false).is_err());
    }
}
