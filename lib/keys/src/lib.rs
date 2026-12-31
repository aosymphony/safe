//! # safe-keys — the life of a key-encryption key (KEK)
//!
//! A KEK lives in its backend and never leaves it; what AO keeps is THE
//! LEDGER — `$AO_DATA/state/safe/keys/<short>.json` (0600 in a 0700
//! directory), one record per key, no key material:
//!
//! - its ROTATIONS: from which version to which, when, until when the old
//!   one still unwraps (THE OVERLAP), under whose approval, whether it ended;
//! - its HOLDERS: the files that hold a data key wrapped under it
//!   ([`WrappedDek`] as JSON). Data encrypted under a data key is never
//!   encrypted again by a rotation: the holder's wrapped key is wrapped anew.
//!
//! A ROTATION ([`rotate`]) is written down before the backend is asked, so an
//! answer that never came is found again: the next look compares the record
//! with the versions the backend names.
//!
//! THE END ([`end`]) of the old versions: not before the overlap is over,
//! and not before EVERY holder carries a data key of the newest version — a
//! holder that cannot be wrapped anew keeps the old version alive. The end
//! itself is the backend's: the old version unwraps nothing from then on.
//!
//! EACH NODE HAS ITS OWN LEDGER: a holder is known where it was written. A
//! node that has holders and no rotation of its own wraps them anew too
//! (`end` there), and ends nothing.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use safe_core::{AccessContext, KeyBackend, KeyRef, KeyState, KeyVersion, Result, SafeError, WrappedDek};

/// The overlap when none is named: seven days.
pub const DEFAULT_OVERLAP_SECS: u64 = 7 * 86400;

/// Where a rotation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    /// the backend was asked; its answer is not recorded yet
    Asked,
    /// old and new version unwrap
    Overlap,
    /// the old version unwraps nothing any more
    Ended,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Asked => "asked",
            Stage::Overlap => "overlap",
            Stage::Ended => "ended",
        }
    }
}

/// One rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub from: KeyVersion,
    pub to: KeyVersion,
    pub stage: Stage,
    /// seconds since the epoch
    pub at: u64,
    /// the end of the overlap
    pub overlap_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<u64>,
    pub by: String,
    /// the four-eyes approval that covers the rotation AND the end of the
    /// old version after the overlap (empty: none was needed)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ticket: String,
}

/// One key of the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    pub key: KeyRef,
    #[serde(default)]
    pub rotations: Vec<Rotation>,
    #[serde(default)]
    pub holders: BTreeSet<PathBuf>,
}

impl KeyRecord {
    fn new(key: &KeyRef) -> KeyRecord {
        KeyRecord { key: key.clone(), rotations: Vec::new(), holders: BTreeSet::new() }
    }

    /// The rotations whose old version still unwraps.
    pub fn open(&self) -> impl Iterator<Item = &Rotation> {
        self.rotations.iter().filter(|r| r.stage != Stage::Ended)
    }

    /// The newest version a rotation made whose overlap is over at `now`:
    /// every version before it may end.
    pub fn due(&self, now: u64) -> Option<KeyVersion> {
        // an older version ends only when every rotation up to it is past its overlap
        let mut first = None;
        for r in self.open().filter(|r| r.stage == Stage::Overlap) {
            if r.overlap_until > now {
                break;
            }
            first = Some(r.to);
        }
        first
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The ledger of one node.
pub struct Ledger {
    dir: PathBuf,
}

/// The ledger held for a change: one rotation or end at a time on a node.
pub struct Held<'a> {
    ledger: &'a Ledger,
    _lock: fs::File,
}

fn io(at: &Path, e: impl std::fmt::Display) -> SafeError {
    SafeError::io(at.display(), e)
}

/// Writes `text` beside `path` and renames it over: whoever reads sees the
/// old content or the new one.
fn write_private(path: &Path, text: &[u8], mode: u32) -> Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| io(path, "no file name"))?;
    let dir = path.parent().ok_or_else(|| io(path, "no directory"))?;
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let done = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    done.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        io(path, e)
    })
}

impl Ledger {
    pub fn of_data(ao_data: &Path) -> Ledger {
        Ledger { dir: ao_data.join("state").join("safe").join("keys") }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, key: &KeyRef) -> PathBuf {
        let h = Sha256::digest(key.canonical().as_bytes());
        let short: String = h.iter().take(8).map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("{short}.json"))
    }

    /// Take the ledger for a change (waits for another process's change).
    pub fn hold(&self) -> Result<Held<'_>> {
        if !self.dir.is_dir() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir).map_err(|e| io(&self.dir, e))?;
        }
        let p = self.dir.join(".lock");
        let f = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(&p).map_err(|e| io(&p, e))?;
        f.lock().map_err(|e| io(&p, e))?;
        Ok(Held { ledger: self, _lock: f })
    }

    /// The record of `key` (`None`: never rotated and held by nobody here).
    pub fn get(&self, key: &KeyRef) -> Result<Option<KeyRecord>> {
        let p = self.path(key);
        match fs::read_to_string(&p) {
            Ok(t) => {
                let r: KeyRecord = serde_json::from_str(&t).map_err(|e| io(&p, e))?;
                if r.key != *key {
                    return Err(io(&p, format!("the record of {} where {}'s belongs", r.key, key)));
                }
                Ok(Some(r))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&p, e)),
        }
    }

    /// Every key of the ledger, by reference.
    pub fn all(&self) -> Result<Vec<KeyRecord>> {
        let rd = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io(&self.dir, e)),
        };
        let mut out = Vec::new();
        for p in rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")) {
            out.push(serde_json::from_str::<KeyRecord>(&fs::read_to_string(&p).map_err(|e| io(&p, e))?).map_err(|e| io(&p, e))?);
        }
        out.sort_by_key(|r| r.key.canonical());
        Ok(out)
    }
}

impl Held<'_> {
    fn record(&self, key: &KeyRef) -> Result<KeyRecord> {
        Ok(self.ledger.get(key)?.unwrap_or_else(|| KeyRecord::new(key)))
    }

    fn put(&self, r: &KeyRecord) -> Result<()> {
        write_private(&self.ledger.path(&r.key), &serde_json::to_vec_pretty(r).map_err(|e| io(&self.ledger.dir, e))?, 0o600)
    }

    /// A file holds a data key wrapped under `key` from now on.
    pub fn add_holder(&self, key: &KeyRef, file: &Path) -> Result<()> {
        let file = std::path::absolute(file).map_err(|e| io(file, e))?;
        let mut r = self.record(key)?;
        if r.holders.insert(file) {
            self.put(&r)?;
        }
        Ok(())
    }

    /// The file holds none any more.
    pub fn remove_holder(&self, key: &KeyRef, file: &Path) -> Result<()> {
        let file = std::path::absolute(file).map_err(|e| io(file, e))?;
        let mut r = self.record(key)?;
        if r.holders.remove(&file) {
            self.put(&r)?;
        }
        Ok(())
    }
}

/// A wrapped data key in a file (JSON; no secret, yet 0600 when made new).
pub fn read_holder(file: &Path) -> Result<WrappedDek> {
    let t = fs::read_to_string(file).map_err(|e| io(file, e))?;
    serde_json::from_str(&t).map_err(|e| io(file, format!("no wrapped data key: {e}")))
}

/// Writes a wrapped data key; a file that is there keeps its mode.
pub fn write_holder(file: &Path, w: &WrappedDek) -> Result<()> {
    let mode = fs::metadata(file).map(|m| m.mode() & 0o777).unwrap_or(0o600);
    let mut t = serde_json::to_vec_pretty(w).map_err(|e| io(file, e))?;
    t.push(b'\n');
    write_private(file, &t, mode)
}

/// The record's `asked` rotations judged by what the backend says now: made
/// (the overlap runs) or never made (dropped).
fn reconcile(r: &mut KeyRecord, s: &KeyState) -> bool {
    let before = r.rotations.clone();
    r.rotations.retain_mut(|x| {
        if x.stage == Stage::Asked {
            if s.latest < x.to {
                return false;
            }
            x.stage = Stage::Overlap;
        }
        // ended at the backend by its own operators
        if x.stage == Stage::Overlap && s.oldest_usable >= x.to {
            x.stage = Stage::Ended;
            x.ended_at.get_or_insert_with(now);
        }
        true
    });
    r.rotations != before
}

/// Who asks for a rotation, and under what.
#[derive(Debug, Clone, Default)]
pub struct Asked {
    pub by: String,
    pub approval: String,
    pub ticket: String,
}

/// ROTATE: a new version of `key`; the version before it unwraps until
/// `overlap_secs` are over. `expected` is the version the caller (and the
/// approval) saw: another one by now refuses the rotation.
pub async fn rotate(ledger: &Ledger, b: &dyn KeyBackend, key: &KeyRef, overlap_secs: u64, expected: KeyVersion, who: &Asked, ctx: &AccessContext) -> Result<Rotation> {
    let held = ledger.hold()?;
    let s = b.state(key, ctx).await?;
    if s.latest != expected {
        return Err(SafeError::Backend { backend: key.backend().into(), message: format!("{key}: version {} is the newest now, not {} — nothing rotated", s.latest.0, expected.0) });
    }
    let mut r = held.record(key)?;
    reconcile(&mut r, &s);
    let at = now();
    r.rotations.push(Rotation { from: s.latest, to: KeyVersion(s.latest.0 + 1), stage: Stage::Asked, at, overlap_until: at.saturating_add(overlap_secs), ended_at: None, by: who.by.clone(), approval: who.approval.clone(), ticket: who.ticket.clone() });
    held.put(&r)?;
    let made = b.rotate(key, ctx).await?;
    let last = r.rotations.last_mut().ok_or_else(|| io(ledger.dir(), "the record lost its rotation"))?;
    if made < last.to {
        return Err(SafeError::Backend { backend: key.backend().into(), message: format!("{key}: the backend answered a rotation and still names version {}", made.0) });
    }
    last.to = made;
    last.stage = Stage::Overlap;
    let out = last.clone();
    held.put(&r)?;
    Ok(out)
}

/// What an end did (or, as a dry run, would do).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EndReport {
    /// the first version that still unwraps afterwards (`None`: nothing ended)
    pub ended_before: Option<KeyVersion>,
    /// the holders wrapped anew
    pub rewrapped: Vec<PathBuf>,
    /// the holders of the newest version already
    pub current: Vec<PathBuf>,
    /// the holders whose file is gone, forgotten on request
    pub forgotten: Vec<PathBuf>,
    /// the holders that keep the old version alive, and why
    pub blocked: Vec<(PathBuf, String)>,
    /// what stands against the end on other nodes, a line each
    pub elsewhere: Vec<String>,
    /// the end of the overlap that still runs
    pub overlap_until: Option<u64>,
}

/// END the old versions of `key`: every holder wrapped anew under the newest
/// version, then — when the overlap is over and no holder is left behind —
/// the versions before it ended at the backend. `forget_missing`: a holder
/// whose file is gone does not count. `dry`: looked at, nothing changed.
pub async fn end(ledger: &Ledger, b: &dyn KeyBackend, key: &KeyRef, at: u64, forget_missing: bool, dry: bool, ctx: &AccessContext) -> Result<EndReport> {
    end_unless(ledger, b, key, at, forget_missing, dry, &|_| Vec::new(), ctx).await
}

/// [`end`], and before a version ends `elsewhere` is asked what stands
/// against it on other nodes: the holders here are wrapped anew all the same,
/// so two nodes that wait for each other both come through.
#[allow(clippy::too_many_arguments)]
pub async fn end_unless(ledger: &Ledger, b: &dyn KeyBackend, key: &KeyRef, at: u64, forget_missing: bool, dry: bool, elsewhere: &(dyn Fn(KeyVersion) -> Vec<String> + Sync), ctx: &AccessContext) -> Result<EndReport> {
    // a dry run leaves no ledger behind where there is none
    let held = if dry { None } else { Some(ledger.hold()?) };
    let s = b.state(key, ctx).await?;
    let mut r = ledger.get(key)?.unwrap_or_else(|| KeyRecord::new(key));
    let mut changed = reconcile(&mut r, &s);
    let mut out = EndReport::default();
    for f in r.holders.clone() {
        let w = match read_holder(&f) {
            Ok(w) => w,
            Err(_) if forget_missing && !f.exists() => {
                r.holders.remove(&f);
                changed = true;
                out.forgotten.push(f);
                continue;
            }
            Err(e) => {
                out.blocked.push((f, e.to_string()));
                continue;
            }
        };
        if w.kek != *key {
            out.blocked.push((f, format!("it holds a data key of {}", w.kek)));
        } else if w.version >= s.latest {
            out.current.push(f);
        } else if dry {
            out.rewrapped.push(f);
        } else {
            match b.rewrap(&w, ctx).await {
                Ok(n) if n.version >= s.latest => match write_holder(&f, &n) {
                    Ok(()) => out.rewrapped.push(f),
                    Err(e) => out.blocked.push((f, e.to_string())),
                },
                Ok(n) => out.blocked.push((f, format!("the backend wrapped it under version {} again", n.version.0))),
                Err(e) => out.blocked.push((f, e.to_string())),
            }
        }
    }
    out.overlap_until = r.open().map(|x| x.overlap_until).filter(|u| *u > at).max();
    let due = r.due(at).filter(|_| out.blocked.is_empty());
    if let Some(first) = due {
        out.elsewhere = elsewhere(first);
    }
    if let Some(first) = due.filter(|_| out.elsewhere.is_empty()) {
        if !dry {
            b.end_before(key, first, ctx).await?;
            for x in r.rotations.iter_mut().filter(|x| x.stage == Stage::Overlap && x.to <= first) {
                x.stage = Stage::Ended;
                x.ended_at = Some(at);
            }
            changed = true;
        }
        out.ended_before = Some(first);
    }
    if let (Some(h), true) = (&held, changed) {
        h.put(&r)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
