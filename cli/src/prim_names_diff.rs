//! THE DIFFERENTIAL TEST of the secret-name move (class `secret-names`):
//! the inventory's own word list (module `legacy`, verbatim) against the
//! fleet's one rule plus the inventory's word `key` (inventory::secret_like)
//! over the corpus `fixtures/secret-names.tsv` and the key names; they may
//! differ only by the expected divergences of op/fndn
//! `fixtures/expected-divergences.tsv` (copy `op/safe cli inventory.rs secret_like`).

#[allow(dead_code)]
mod legacy {
    pub(super) fn secret_like(base: &str) -> bool {
        const WORDS: &[&str] = &[
            "password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "secret_key", "private_key", "passphrase", "client_secret", "hmac_secret", "x509cert",
            "mysapsso2", "key",
        ];
        let k = base.to_ascii_lowercase().replace('-', "_");
        WORDS.iter().any(|w| k == *w || k.ends_with(&format!("_{w}")))
    }
}

#[test]
fn secret_like_old_vs_new() {
    let inputs = fndn_prim::fixtures::names_with(&["key", "tls_key", "ssh-key", "signing_key", "monkey", "keyring", "db.password"]);
    fndn_prim::fixtures::assert_divergences(
        "secret-names",
        "op/safe cli inventory.rs secret_like",
        &inputs,
        legacy::secret_like,
        crate::inventory::secret_like,
        &[
            ("PGPASSWORD", "PGPASSWORD"),
            ("dbpasswd", "dbpasswd"),
            ("ssh_keypassphrase", "ssh_keypassphrase"),
            ("clientsecret", "clientsecret"),
            ("authtoken", "authtoken"),
            ("_password_", "_password_"),
            ("clientSecret", "clientSecret"),
            ("accessToken", "accessToken"),
            ("DB_PASSWORD_PROD", "DB_PASSWORD_PROD"),
            ("x.password", "a dotted base"),
            ("db.password", "a dotted base"),
        ],
    );
}
