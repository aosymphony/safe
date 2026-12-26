//! THE PUBLIC HALF OF A FOUND PRIVATE KEY — what `trace secret` compares.
//!
//! A private key is never compared, shown or kept: it is parsed in a
//! zeroising buffer, its PUBLIC key is derived, and the private bytes are
//! dropped. What this module hands out is public by its nature:
//!
//! * the SSH fingerprint (`SHA256:…`, exactly what `ssh-keygen -lf`
//!   prints: the SHA-256 of the public key in SSH's wire form, base64
//!   without padding) — matched against `authorized_keys` lines;
//! * the public-key hash (the SHA-256 of the DER SubjectPublicKeyInfo, what
//!   `openssl pkey -pubout -outform der | sha256sum` prints) — matched
//!   against the SubjectPublicKeyInfo of X.509 certificates.
//!
//! Read: OpenSSH's own format (`OPENSSH PRIVATE KEY` — its public key is in
//! the clear even when a passphrase protects the private half), PKCS#1
//! (`RSA PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`) and PKCS#8 (`PRIVATE KEY`)
//! with RSA, ECDSA P-256/P-384/P-521 and Ed25519 keys, on AO's crypto
//! provider (aws-lc-rs). A PEM key under a passphrase gives no public key:
//! the caller says `unknown`, with that reason.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::KeyPair;
use base64::Engine;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A public key in the two forms it is compared in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Public {
    /// SSH's name of the key type (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`)
    pub algorithm: String,
    /// the public key in SSH's wire form (what an `authorized_keys` line holds in base64)
    pub ssh_blob: Vec<u8>,
    /// the DER SubjectPublicKeyInfo; empty for a key type X.509 has no form for here
    pub spki: Vec<u8>,
}

impl Public {
    /// `SHA256:<base64 without padding>` — as `ssh-keygen -lf` prints it.
    pub(crate) fn ssh_fingerprint(&self) -> String {
        ssh_fingerprint(&self.ssh_blob)
    }

    /// The SHA-256 of the SubjectPublicKeyInfo in hex; `None`: no X.509 form.
    pub(crate) fn spki_sha256(&self) -> Option<String> {
        (!self.spki.is_empty()).then(|| hex(&Sha256::digest(&self.spki)))
    }
}

pub(crate) fn ssh_fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ── PEM ─────────────────────────────────────────────────────────────

/// One PEM block: its label, the decoded bytes (zeroised when dropped), the
/// line of its BEGIN (1-based), and whether a passphrase protects it
/// (`Proc-Type: 4,ENCRYPTED`, or the label `ENCRYPTED PRIVATE KEY`).
pub(crate) struct Pem {
    pub label: String,
    pub der: Zeroizing<Vec<u8>>,
    pub line: usize,
    pub encrypted: bool,
    /// the block's own text, its lines trimmed and joined by `\n`
    pub text: Zeroizing<String>,
}

/// A block being read: its label, the line of its BEGIN, its base64, its
/// text, whether a header says it is encrypted.
type OpenBlock = (String, usize, Zeroizing<String>, Zeroizing<String>, bool);

/// The PEM blocks of a text. Lines may be indented (a YAML block) or carry
/// a list dash or quotes around them; a block without its END is left out.
pub(crate) fn pem_blocks(text: &str) -> Vec<Pem> {
    let clean = |l: &str| l.trim().trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | '\\')).trim().to_string();
    let mut out = Vec::new();
    let mut open: Option<OpenBlock> = None;
    for (i, raw) in text.lines().enumerate() {
        // a JSON string holds a PEM on one line with `\n` written out
        for piece in raw.split("\\n") {
            let l = clean(piece);
            let begin = l.find("-----BEGIN ").and_then(|at| l[at + 11..].find("-----").map(|end| l[at + 11..at + 11 + end].to_string()));
            if let Some(label) = begin {
                open = Some((label.clone(), i + 1, Zeroizing::new(String::new()), Zeroizing::new(format!("-----BEGIN {label}-----")), false));
                continue;
            }
            let Some((label, line, b64, body, enc)) = open.as_mut() else { continue };
            if l.contains(&format!("-----END {label}-----")) {
                body.push_str(&format!("\n-----END {label}-----"));
                let der = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).map(Zeroizing::new);
                if let Ok(der) = der {
                    out.push(Pem { label: label.clone(), der, line: *line, encrypted: *enc || label.contains("ENCRYPTED"), text: std::mem::replace(body, Zeroizing::new(String::new())) });
                }
                open = None;
                continue;
            }
            if l.is_empty() {
                continue;
            }
            body.push('\n');
            body.push_str(&l);
            if l.contains(':') {
                // an RFC 1421 header (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: …`)
                *enc |= l.contains("ENCRYPTED");
            } else {
                b64.push_str(&l);
            }
        }
    }
    out
}

// ── DER, as little as the two forms need ────────────────────────────

/// (tag, content, the whole TLV, the rest)
pub(crate) type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// One TLV at the start of `d`: (tag, content, the whole TLV, the rest).
pub(crate) fn tlv(d: &[u8]) -> Option<Tlv<'_>> {
    let (&tag, rest) = d.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, head) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
    };
    if d.len() < head + len {
        return None;
    }
    Some((tag, &d[head..head + len], &d[..head + len], &d[head + len..]))
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// A positive INTEGER's content: minimal, a zero in front of a set high bit
/// — which is SSH's `mpint` too.
fn positive(bytes: &[u8]) -> Vec<u8> {
    let b: Vec<u8> = bytes.iter().copied().skip_while(|x| *x == 0).collect();
    match b.first() {
        None => vec![0],
        Some(x) if x & 0x80 != 0 => std::iter::once(0).chain(b).collect(),
        Some(_) => b,
    }
}

const OID_RSA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
const OID_EC: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
/// (SSH's curve name, the curve's OID, the length of an uncompressed point)
const CURVES: &[(&str, &[u8], usize)] = &[
    ("nistp256", &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 65),
    ("nistp384", &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22], 97),
    ("nistp521", &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23], 133),
];

fn spki(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    let bits: Vec<u8> = std::iter::once(0).chain(key.iter().copied()).collect();
    der(0x30, &[der(0x30, algorithm), der(0x03, &bits)].concat())
}

// ── SSH's wire form ─────────────────────────────────────────────────

fn ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn take_string<'a>(d: &mut &'a [u8]) -> Option<&'a [u8]> {
    if d.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize;
    if d.len() < 4 + n {
        return None;
    }
    let s = &d[4..4 + n];
    *d = &d[4 + n..];
    Some(s)
}

fn rsa_public(n: &[u8], e: &[u8]) -> Public {
    let (n, e) = (positive(n), positive(e));
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-rsa");
    ssh_string(&mut blob, &e);
    ssh_string(&mut blob, &n);
    let key = der(0x30, &[der(0x02, &n), der(0x02, &e)].concat());
    Public { algorithm: "ssh-rsa".into(), ssh_blob: blob, spki: spki(OID_RSA, &key) }
}

fn ec_public(point: &[u8]) -> Option<Public> {
    let (curve, oid, _) = CURVES.iter().find(|(_, _, len)| *len == point.len())?;
    if point.first() != Some(&4) {
        return None;
    }
    let algorithm = format!("ecdsa-sha2-{curve}");
    let mut blob = Vec::new();
    ssh_string(&mut blob, algorithm.as_bytes());
    ssh_string(&mut blob, curve.as_bytes());
    ssh_string(&mut blob, point);
    Some(Public { algorithm, ssh_blob: blob, spki: spki(&[OID_EC, *oid].concat(), point) })
}

fn ed25519_public(key: &[u8]) -> Option<Public> {
    if key.len() != 32 {
        return None;
    }
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, key);
    Some(Public { algorithm: "ssh-ed25519".into(), ssh_blob: blob, spki: spki(OID_ED25519, key) })
}

/// A public key from SSH's wire form (an `authorized_keys` blob, the public
/// half inside an OpenSSH private key). A type without an X.509 form here
/// (a security key, DSA) keeps its blob — its fingerprint still compares.
pub(crate) fn from_ssh_blob(blob: &[u8]) -> Option<Public> {
    let mut d = blob;
    let kind = std::str::from_utf8(take_string(&mut d)?).ok()?.to_string();
    match kind.as_str() {
        "ssh-rsa" => {
            let e = take_string(&mut d)?;
            let n = take_string(&mut d)?;
            Some(rsa_public(n, e))
        }
        "ssh-ed25519" => ed25519_public(take_string(&mut d)?),
        k if k.starts_with("ecdsa-sha2-nistp") => {
            let _curve = take_string(&mut d)?;
            ec_public(take_string(&mut d)?)
        }
        k if k.starts_with("ssh-") || k.starts_with("sk-") || k.starts_with("ecdsa-") => Some(Public { algorithm: kind, ssh_blob: blob.to_vec(), spki: Vec::new() }),
        _ => None,
    }
}

// ── a private key's public half ─────────────────────────────────────

fn from_rsa(k: &aws_lc_rs::signature::RsaKeyPair) -> Result<Public, String> {
    // RFC 8017 RSAPublicKey: SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    let bytes = k.public_key().as_ref().to_vec();
    let parts = tlv(&bytes).and_then(|(_, seq, _, _)| {
        let (_, n, _, rest) = tlv(seq)?;
        let (_, e, _, _) = tlv(rest)?;
        Some((n.to_vec(), e.to_vec()))
    });
    let (n, e) = parts.ok_or("the RSA public key could not be read")?;
    let mut p = rsa_public(&n, &e);
    // the provider's own SubjectPublicKeyInfo, where it gives one
    if let Ok(x) = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(k.public_key()) {
        p.spki = x.as_ref().to_vec();
    }
    Ok(p)
}

fn ec_of(der: &[u8], pkcs8: bool) -> Option<Public> {
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING};
    for alg in [&ECDSA_P256_SHA256_ASN1_SIGNING, &ECDSA_P384_SHA384_ASN1_SIGNING, &ECDSA_P521_SHA512_ASN1_SIGNING] {
        let k = if pkcs8 { EcdsaKeyPair::from_pkcs8(alg, der) } else { EcdsaKeyPair::from_private_key_der(alg, der) };
        if let Ok(k) = k {
            return ec_public(k.public_key().as_ref());
        }
    }
    None
}

/// The public half inside OpenSSH's private key format (PROTOCOL.key):
/// `openssh-key-v1\0`, cipher, kdf, kdf options, the number of keys, then
/// the public key — in the clear, whatever protects the private half.
fn openssh_public(der: &[u8]) -> Option<Public> {
    let mut d = der.strip_prefix(b"openssh-key-v1\0")?;
    for _ in 0..3 {
        take_string(&mut d)?;
    }
    if d.len() < 4 || u32::from_be_bytes([d[0], d[1], d[2], d[3]]) < 1 {
        return None;
    }
    d = &d[4..];
    from_ssh_blob(take_string(&mut d)?)
}

/// The public key of a PEM private key block; `Err`: why there is none.
pub(crate) fn public_of(pem: &Pem) -> Result<Public, String> {
    use aws_lc_rs::signature::{Ed25519KeyPair, RsaKeyPair};
    let unreadable = || "the key block could not be read as a key of its kind".to_string();
    match pem.label.as_str() {
        "OPENSSH PRIVATE KEY" => openssh_public(&pem.der).ok_or_else(unreadable),
        _ if pem.encrypted => Err("the key is protected by a passphrase: its public key cannot be derived without it".into()),
        "RSA PRIVATE KEY" => RsaKeyPair::from_der(&pem.der).map_err(|_| unreadable()).and_then(|k| from_rsa(&k)),
        "EC PRIVATE KEY" => ec_of(&pem.der, false).ok_or_else(unreadable),
        "PRIVATE KEY" => {
            if let Ok(k) = RsaKeyPair::from_pkcs8(&pem.der) {
                return from_rsa(&k);
            }
            if let Some(p) = ec_of(&pem.der, true) {
                return Ok(p);
            }
            if let Ok(k) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pem.der) {
                return ed25519_public(k.public_key().as_ref()).ok_or_else(unreadable);
            }
            Err("the key is of a kind not read here (RSA, ECDSA P-256/P-384/P-521 and Ed25519 are)".into())
        }
        other => Err(format!("no trace for a key block of the kind `{other}`")),
    }
}

// ── authorized_keys ─────────────────────────────────────────────────

/// The keys of an `authorized_keys` text: (line, key type, fingerprint).
/// Options in front of the key type are passed over; a line that holds no
/// key is left out.
pub(crate) fn authorized_keys(text: &str) -> Vec<(usize, String, String)> {
    let known = |w: &str| w.starts_with("ssh-") || w.starts_with("ecdsa-sha2-") || w.starts_with("sk-ssh-") || w.starts_with("sk-ecdsa-");
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = l.split_whitespace().collect();
        for w in words.windows(2) {
            if !known(w[0]) {
                continue;
            }
            if let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(w[1]) {
                // the blob names its own type: the word in front must agree
                let mut d = blob.as_slice();
                if take_string(&mut d).is_some_and(|k| k == w[0].as_bytes()) {
                    out.push((i + 1, w[0].to_string(), ssh_fingerprint(&blob)));
                    break;
                }
            }
        }
    }
    out
}

// ── X.509 ───────────────────────────────────────────────────────────

/// A certificate's public facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Certificate {
    /// the subject's common name (empty: none)
    pub subject: String,
    /// the SHA-256 of its SubjectPublicKeyInfo, hex
    pub spki_sha256: String,
}

fn common_name(name: &[u8]) -> String {
    // Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value }
    let mut rest = name;
    let mut cn = String::new();
    while let Some((_, set, _, after)) = tlv(rest) {
        let mut inner = set;
        while let Some((_, atv, _, more)) = tlv(inner) {
            if let Some((0x06, oid, _, value)) = tlv(atv) {
                if oid == [0x55, 0x04, 0x03] {
                    if let Some((_, text, _, _)) = tlv(value) {
                        cn = String::from_utf8_lossy(text).to_string();
                    }
                }
            }
            inner = more;
        }
        rest = after;
    }
    cn
}

/// The facts of one DER certificate.
pub(crate) fn certificate(der_bytes: &[u8]) -> Option<Certificate> {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?,
    // serial, signature, issuer, validity, subject, subjectPublicKeyInfo, … }, … }
    let (0x30, cert, _, _) = tlv(der_bytes)? else { return None };
    let (0x30, mut tbs, _, _) = tlv(cert)? else { return None };
    if let Some((0xa0, _, _, rest)) = tlv(tbs) {
        tbs = rest;
    }
    let mut fields = Vec::new();
    for _ in 0..6 {
        let (_, content, whole, rest) = tlv(tbs)?;
        fields.push((content, whole));
        tbs = rest;
    }
    // serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    Some(Certificate { subject: common_name(fields[4].0), spki_sha256: hex(&Sha256::digest(fields[5].1)) })
}

/// The certificates of a PEM text.
pub(crate) fn certificates(text: &str) -> Vec<Certificate> {
    pem_blocks(text).iter().filter(|p| p.label == "CERTIFICATE").filter_map(|p| certificate(&p.der)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // PUBLIC keys made for these tests by ssh-keygen (their private halves
    // were never kept), with the fingerprint `ssh-keygen -lf` printed and
    // the SHA-256 of `ssh-keygen -e -m PKCS8 | openssl pkey -pubin -outform der`.
    const ED25519: (&str, &str) = ("AAAAC3NzaC1lZDI1NTE5AAAAIB4Lehd/H3Dd+7nccoZ+AV/tVk9TZVmjysydtqXXjW/g", "SHA256:JekvRGSFg+GS9aCT6h82Jzrg5PtVn+DUvqyUkyZ59qc");
    const RSA: (&str, &str, &str) = (
        "AAAAB3NzaC1yc2EAAAADAQABAAABAQD2rfEh2uVgP7hWvh+GHQlclHx4pVIBW3+Un3a3pT2U57aAEU416mgxAItFisAn2XJ4I/RYNcG58/F4vClDOgmJ+7/caujfwIM8zQCFqkSNJIVwnyx7ahXFSqkg3lp7+v4Rto+Wffw1OO0N1EZSL7GqoRB8JPDgOP/2z1mbVbzrzqj1r7a/zli/WBqaR6eKJh1SDVQdW2P9ebydM7pP1jLJ+imfxtPjAT71Fi0TXstt3kcXI7Zo5sKh8LSxW21HziyubkLfbl8TladRfiCf5/hvqInJ387y4gHw+kVm8mCb41N1zo3th4zhazNd0Fn8r/whuKWlzhGVIWNzIJyz1YLT",
        "SHA256:SrYH/i6gRLO+c662OFiq6YSla1Qd9o8SzE13Edd6IrQ",
        "f237a3d421ce6d553e5590a27ac8dfcb1fbcceebcbd979b4339c6f523adbc799",
    );
    const P256: (&str, &str, &str) = (
        "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKz8U5bQJEwH5kp/h+hZogh6saCHqXMk21QTXJJaeSUuZBNP9WFp7MjN6So6i7zXPJ6L+RLGn2jh/2wnRBceZLg=",
        "SHA256:FRTA4sEpVNwgFXXivQOYwIaEzLL37h8Qe3RA3Ag1qkU",
        "6115854eec06c83afe6c1d93422e84e410ded7f70418dc32411049971aee0fed",
    );
    const P384: (&str, &str, &str) = (
        "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLYuZYOwYd+oVnA8kmQTj1W3Gv5vpXMB3vsXe1dC+WVN2D8KHD5X/eS5b3upygpGTSePZa838bgU+TTiC9U20Id7EMdfgglYQVSdJl6Qrsi6nsXZgLfgYIJmUXVhBCauXQ==",
        "SHA256:EsBOR6bYXkvCNy5iAfxFAmGeZqJKPko4mW7Wdf6qFy0",
        "e8892021876af23031d159250bb2eab4c9658b1f12c605b50e1c2a94d85b5016",
    );

    fn blob(b64: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD.decode(b64).unwrap()
    }

    fn pem_of(label: &str, der: &[u8]) -> String {
        let b = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    // tests: trace secret
    #[test]
    fn the_fingerprint_is_what_ssh_keygen_prints_and_the_key_hash_what_openssl_gives() {
        assert_eq!(ssh_fingerprint(&blob(ED25519.0)), ED25519.1);
        for (b64, fp, spki_sha) in [RSA, P256, P384] {
            let p = from_ssh_blob(&blob(b64)).unwrap();
            assert_eq!(p.ssh_fingerprint(), fp);
            assert_eq!(p.ssh_blob, blob(b64), "the wire form is built back byte for byte");
            assert_eq!(p.spki_sha256().as_deref(), Some(spki_sha));
        }
        let e = from_ssh_blob(&blob(ED25519.0)).unwrap();
        assert_eq!((e.algorithm.as_str(), e.spki.len()), ("ssh-ed25519", 44));
        assert_eq!(from_ssh_blob(b"no key"), None);
    }

    // tests: trace secret
    #[test]
    fn authorized_keys_lines_are_read_with_options_comments_and_nonsense() {
        let text = format!(
            "# a comment\n\nssh-ed25519 {} ops@node\ncommand=\"/usr/bin/true\",no-pty ssh-rsa {} backup\nssh-ed25519 not-base64!! broken\nssh-rsa {} the-type-word-lies\n",
            ED25519.0, RSA.0, ED25519.0
        );
        let keys = authorized_keys(&text);
        assert_eq!(keys, vec![(3, "ssh-ed25519".to_string(), ED25519.1.to_string()), (4, "ssh-rsa".to_string(), RSA.1.to_string())]);
    }

    // tests: trace secret
    #[test]
    fn a_private_key_gives_its_public_half_in_every_form_read() {
        use aws_lc_rs::signature::{EcdsaKeyPair, Ed25519KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING};
        let rng = aws_lc_rs::rand::SystemRandom::new();
        // keys of this test run, never written anywhere
        let ed = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let text = pem_of("PRIVATE KEY", ed.as_ref());
        let blocks = pem_blocks(&text);
        assert_eq!((blocks.len(), blocks[0].label.as_str(), blocks[0].line, blocks[0].encrypted), (1, "PRIVATE KEY", 1, false));
        let p = public_of(&blocks[0]).unwrap();
        let want = Ed25519KeyPair::from_pkcs8(ed.as_ref()).unwrap();
        assert_eq!(p, ed25519_public(want.public_key().as_ref()).unwrap());
        assert_eq!(p.algorithm, "ssh-ed25519");
        for (alg, name) in [(&ECDSA_P256_SHA256_ASN1_SIGNING, "ecdsa-sha2-nistp256"), (&ECDSA_P384_SHA384_ASN1_SIGNING, "ecdsa-sha2-nistp384")] {
            let ec = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let p = public_of(&pem_blocks(&pem_of("PRIVATE KEY", ec.as_ref()))[0]).unwrap();
            assert_eq!(p.algorithm, name);
            let pair = EcdsaKeyPair::from_pkcs8(alg, ec.as_ref()).unwrap();
            let x509 = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(pair.public_key()).unwrap();
            assert_eq!(p.spki, x509.as_ref(), "the SubjectPublicKeyInfo built here is the provider's");
            assert_eq!(from_ssh_blob(&p.ssh_blob).unwrap(), p);
        }
        // the public half of OpenSSH's own format is read without the private one
        let mut container = b"openssh-key-v1\0".to_vec();
        for s in [&b"aes256-ctr"[..], b"bcrypt", b"kdf-options"] {
            ssh_string(&mut container, s);
        }
        container.extend(1u32.to_be_bytes());
        ssh_string(&mut container, &blob(ED25519.0));
        ssh_string(&mut container, b"what stands here is encrypted and is never read");
        let text = pem_of("OPENSSH PRIVATE KEY", &container);
        assert_eq!(public_of(&pem_blocks(&text)[0]).unwrap().ssh_fingerprint(), ED25519.1);
    }

    // tests: trace secret
    #[test]
    fn a_key_under_a_passphrase_or_of_an_unread_kind_says_why_there_is_no_public_key() {
        let legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let b = pem_blocks(legacy);
        assert!(b[0].encrypted);
        assert!(public_of(&b[0]).unwrap_err().contains("passphrase"));
        let p8 = pem_of("ENCRYPTED PRIVATE KEY", b"not read");
        assert!(public_of(&pem_blocks(&p8)[0]).unwrap_err().contains("passphrase"));
        assert!(public_of(&pem_blocks(&pem_of("DSA PRIVATE KEY", b"x"))[0]).unwrap_err().contains("no trace for a key block of the kind `DSA PRIVATE KEY`"));
        assert!(public_of(&pem_blocks(&pem_of("PRIVATE KEY", b"no key at all"))[0]).unwrap_err().contains("not read here"));
        assert!(public_of(&pem_blocks(&pem_of("RSA PRIVATE KEY", b"no key at all"))[0]).unwrap_err().contains("could not be read"));
    }

    // tests: trace secret
    #[test]
    fn a_pem_block_is_found_indented_quoted_and_on_one_json_line() {
        let der_bytes = b"sixteen bytes!!!sixteen bytes!!!sixteen bytes!!!sixteen bytes!!!x";
        let plain = pem_of("PRIVATE KEY", der_bytes);
        let indented: String = std::iter::once("tls:\n  key: |\n".to_string()).chain(plain.lines().map(|l| format!("    {l}\n"))).collect();
        let b = pem_blocks(&indented);
        assert_eq!((b.len(), b[0].line, b[0].der.as_slice()), (1, 3, &der_bytes[..]));
        assert_eq!(b[0].text.as_str(), plain.trim_end(), "the block's text, its lines trimmed");
        let json = format!("{{\"key\": \"{}\"}}", plain.trim_end().replace('\n', "\\n"));
        let b = pem_blocks(&json);
        assert_eq!((b.len(), b[0].line, b[0].der.as_slice()), (1, 1, &der_bytes[..]));
        assert_eq!(b[0].text.as_str(), plain.trim_end());
        assert!(pem_blocks("-----BEGIN PRIVATE KEY-----\nAAAA\n").is_empty(), "a block without its END is none");
    }

    // tests: trace secret
    #[test]
    fn a_certificates_key_hash_and_common_name_are_read_from_its_der() {
        // a certificate's frame built here around a real SubjectPublicKeyInfo
        let key = from_ssh_blob(&blob(P256.0)).unwrap();
        let name = der(0x30, &der(0x31, &der(0x30, &[der(0x06, &[0x55, 0x04, 0x03]), der(0x0c, b"gui.example.net")].concat())));
        let tbs = der(
            0x30,
            &[der(0xa0, &der(0x02, &[2])), der(0x02, &[1]), der(0x30, &[]), der(0x30, &[]), der(0x30, &[]), name, key.spki.clone(), der(0xa3, &[])].concat(),
        );
        let cert = der(0x30, &[tbs, der(0x30, &[]), der(0x03, &[0])].concat());
        let c = certificate(&cert).unwrap();
        assert_eq!((c.subject.as_str(), c.spki_sha256.as_str()), ("gui.example.net", P256.2));
        let text = format!("{}{}", pem_of("CERTIFICATE", &cert), pem_of("CERTIFICATE", b"no certificate"));
        assert_eq!(certificates(&text), vec![c]);
        assert_eq!(certificate(&[0x30, 0x82, 0xff]), None);
    }
}
