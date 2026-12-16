//! ENVELOPE ENCRYPTION OF A FILE. Each file gets a data key of its own; the
//! key-encryption key (KEK) that wraps it never leaves its backend.
//!
//! Two files come out:
//!
//! - the encrypted file, fndn's segmented stream (`AOCRYPT1`): every byte
//!   authenticated, a cut or reordered file is found;
//! - `<file>.key`, the data key WRAPPED under the KEK. The stream's header
//!   holds the wrapped key too, but it is part of what the stream
//!   authenticates and can never change; after a rotation of the KEK the key
//!   file is wrapped anew (`end key`), the data is not encrypted again.
//!
//! A key file that is lost is replaced by the header's copy for as long as
//! the KEK's version of that day unwraps.
//!
//! Whoever reads sees a whole file or none: both are written beside their
//! place and renamed, and a decrypted file appears only after its last
//! segment was authenticated. Neither call replaces a file that is there.

use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use fndn_crypto::stream::{read_header, DataKey, DecryptReader, EncryptWriter, StreamHeader};
use safe_core::{Dek, KeyRef, KeyVersion, Result, SafeError, WrappedDek};

/// What the stream says it is: no name, no path.
const CONTEXT: &str = "safe file";

fn at(p: &Path, e: impl std::fmt::Display) -> SafeError {
    SafeError::io(p.display(), e)
}

/// The key file of an encrypted file: `<file>.key`.
pub fn key_file(sealed: &Path) -> PathBuf {
    let mut n = sealed.as_os_str().to_owned();
    n.push(".key");
    PathBuf::from(n)
}

/// A new file beside `path`, 0600, put in place by [`Draft::publish`]; gone
/// when dropped before.
struct Draft {
    tmp: PathBuf,
    path: PathBuf,
    file: fs::File,
}

impl Draft {
    fn new(path: &Path) -> Result<Draft> {
        let name = path.file_name().ok_or_else(|| at(path, "no file name"))?.to_string_lossy();
        let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
        let file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| at(&tmp, e))?;
        Ok(Draft { tmp, path: path.to_path_buf(), file })
    }

    /// In place, unless something is there already: a hard link never
    /// replaces a file.
    fn publish(self) -> Result<()> {
        self.file.sync_all().and_then(|()| fs::hard_link(&self.tmp, &self.path)).map_err(|e| at(&self.path, e))?;
        let dir = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| at(dir, e))
    }
}

impl Drop for Draft {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.tmp);
    }
}

/// `out` and its key file are free, `plain` is a file that is not encrypted.
pub fn may_seal(plain: &Path, out: &Path) -> Result<()> {
    if !fs::metadata(plain).map_err(|e| at(plain, e))?.is_file() {
        return Err(at(plain, "no regular file"));
    }
    if fndn_crypto::stream::file_is_encrypted(plain) {
        return Err(at(plain, "encrypted already"));
    }
    for p in [out.to_path_buf(), key_file(out)] {
        if p.symlink_metadata().is_ok() {
            return Err(at(&p, "is there already — nothing is replaced"));
        }
    }
    Ok(())
}

/// ENCRYPTS `plain` into `out` under `dek`; its wrapped form goes into the
/// key file. `known` runs when the key file is in place and before the
/// first byte is encrypted: there the caller notes the key file, so that a
/// rotation that ends while a long file is encrypted wraps it anew. The plain file stays as it is.
pub fn seal(plain: &Path, out: &Path, dek: &Dek, wrapped: &WrappedDek, known: impl FnOnce(&Path) -> Result<()>) -> Result<u64> {
    may_seal(plain, out)?;
    let key = DataKey::new(dek.expose().clone(), wrapped.envelope.clone()).map_err(|e| at(out, e))?;
    let holder = key_file(out);
    safe_keys::write_holder(&holder, wrapped)?;
    let sealed = known(&holder).and_then(|()| {
        let draft = Draft::new(out)?;
        let mut from = BufReader::new(fs::File::open(plain).map_err(|e| at(plain, e))?);
        let mut w = EncryptWriter::new(BufWriter::new(&draft.file), &key, CONTEXT).map_err(|e| at(out, e))?;
        let n = io::copy(&mut from, &mut w).map_err(|e| at(out, e))?;
        w.finish().and_then(|mut f| f.flush()).map_err(|e| at(out, e))?;
        draft.publish().map(|()| n)
    });
    if sealed.is_err() {
        let _ = fs::remove_file(&holder);
    }
    sealed
}

/// An encrypted file, its header read.
pub struct Sealed {
    path: PathBuf,
    header: StreamHeader,
    aad: [u8; 32],
    rest: BufReader<fs::File>,
    /// Where the wrapped key was read: the key file, or the header.
    pub from_key_file: bool,
    pub wrapped: WrappedDek,
}

/// Opens `path` and finds its wrapped data key: the key file, else the
/// header's copy.
pub fn open(path: &Path) -> Result<Sealed> {
    let mut rest = BufReader::new(fs::File::open(path).map_err(|e| at(path, e))?);
    let (header, aad, _) = read_header(&mut rest).map_err(|e| at(path, e))?;
    let holder = key_file(path);
    let there = holder.symlink_metadata().is_ok();
    let wrapped = if there {
        safe_keys::read_holder(&holder)?
    } else {
        WrappedDek { kek: KeyRef::parse(&header.envelope.key_id)?, version: KeyVersion(version_in(&header.envelope.wrapped_dek)), envelope: header.envelope.clone() }
    };
    Ok(Sealed { path: path.to_path_buf(), header, aad, rest, from_key_file: there, wrapped })
}

/// The version a wrapped key names itself (`…:v3:…`), for messages; 0 = none.
fn version_in(wrapped: &[u8]) -> u32 {
    std::str::from_utf8(wrapped).ok().and_then(|t| t.split(':').nth(1)?.strip_prefix('v')?.parse().ok()).unwrap_or(0)
}

impl Sealed {
    /// DECRYPTS into `out` with the data key its wrapped form opened to. A
    /// changed, cut or foreign file leaves nothing at `out`.
    pub fn unseal(self, out: &Path, dek: &Dek) -> Result<u64> {
        if out.symlink_metadata().is_ok() {
            return Err(at(out, "is there already — nothing is replaced"));
        }
        // the stream compares the header's envelope only; the key is judged by every segment's tag
        let key = DataKey::new(dek.expose().clone(), self.header.envelope.clone()).map_err(|e| at(&self.path, e))?;
        let draft = Draft::new(out)?;
        let opened = (|| -> io::Result<u64> {
            let mut r = DecryptReader::with_header(self.rest, &self.header, self.aad, &key)?;
            let mut w = BufWriter::new(&draft.file);
            let n = io::copy(&mut (&mut r as &mut dyn Read), &mut w)?;
            w.flush()?;
            Ok(n)
        })();
        let n = opened.map_err(|e| at(&self.path, e))?;
        draft.publish()?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fndn_crypto::stream::KeyEnvelope;
    use fndn_crypto::SymmetricKey;

    fn dek(n: u8, wrapped: &str) -> (Dek, WrappedDek) {
        let kek = KeyRef::parse("safe://bao/kek/acme/r10y").unwrap();
        (Dek::from_key(SymmetricKey::from_bytes([n; 32])), WrappedDek { version: KeyVersion(1), envelope: KeyEnvelope { algorithm: "aes-256-gcm".into(), provider: "safe".into(), key_id: kek.canonical(), wrapped_dek: wrapped.as_bytes().to_vec() }, kek })
    }

    fn names(d: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        v.sort();
        v
    }

    #[test]
    fn a_file_goes_there_and_back_whole_or_not_at_all() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let (k, w) = dek(7, "vault:v1:abc");
        for (i, len) in [0usize, 1, 65_536, 200_001].into_iter().enumerate() {
            let (plain, sealed, back) = (d.join(format!("p{i}")), d.join(format!("s{i}")), d.join(format!("b{i}")));
            let text: Vec<u8> = (0..len).map(|x| (x % 251) as u8).collect();
            fs::write(&plain, &text).unwrap();
            let mut noted = None;
            assert_eq!(seal(&plain, &sealed, &k, &w, |h| { assert!(h.exists() && !sealed.exists(), "noted before the data is there"); noted = Some(h.to_path_buf()); Ok(()) }).unwrap(), len as u64);
            assert_eq!(noted, Some(key_file(&sealed)));
            assert_eq!(fs::metadata(&sealed).unwrap().permissions().mode() & 0o777, 0o600);
            let o = open(&sealed).unwrap();
            assert!(o.from_key_file && o.wrapped == w);
            assert_eq!(o.unseal(&back, &k).unwrap(), len as u64);
            assert_eq!(fs::read(&back).unwrap(), text);
            assert_eq!(fs::metadata(&back).unwrap().permissions().mode() & 0o777, 0o600);
            // nothing is replaced, nothing is encrypted twice
            assert!(open(&sealed).unwrap().unseal(&back, &k).is_err());
            assert!(seal(&plain, &sealed, &k, &w, |_| Ok(())).is_err());
            assert!(seal(&sealed, &d.join("twice"), &k, &w, |_| Ok(())).unwrap_err().to_string().contains("encrypted already"));
        }
        // the key file is gone: the header's copy
        fs::remove_file(d.join("s3.key")).unwrap();
        let o = open(&d.join("s3")).unwrap();
        assert!(!o.from_key_file && o.wrapped == w);
        // a wrong key, every kind of change, a cut at any place: no output
        let good = fs::read(d.join("s3")).unwrap();
        let refused = |bytes: &[u8], key: &Dek, what: &str| {
            fs::write(d.join("bad"), bytes).unwrap();
            let r = open(&d.join("bad")).and_then(|o| o.unseal(&d.join("out"), key));
            assert!(r.is_err() && !d.join("out").exists(), "{what}");
        };
        refused(&good, &dek(8, "x").0, "another data key");
        for at in [20, good.len() / 2, good.len() - 1] {
            let mut b = good.clone();
            b[at] ^= 1;
            refused(&b, &k, "a changed byte");
        }
        let seg = good.len() - (200_001 % 65_536) - 16;
        for cut in [good.len() - 1, seg, 12, 0] {
            refused(&good[..cut], &k, "a cut file");
        }
        let longer = [good.as_slice(), b"x"].concat();
        refused(&longer, &k, "a byte more");
        assert!(names(d).iter().all(|n| !n.ends_with(".tmp")), "{:?}", names(d));
    }

    #[test]
    fn a_holder_that_cannot_be_noted_leaves_nothing() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("p"), b"text").unwrap();
        let (k, w) = dek(7, "vault:v1:abc");
        assert!(seal(&d.join("p"), &d.join("s"), &k, &w, |_| Err(SafeError::Refused("no".into()))).is_err());
        assert_eq!(names(d), ["p"]);
    }
}
