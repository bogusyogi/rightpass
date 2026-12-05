//! The broker's view of the owner's revocation list: a file cache, an optional online source, and the freshness the
//! admission rule needs (`rightpass_workload::gate`).
//!
//! * The cache is `<state>/revocations.json`: `{"verified_at": <unix seconds>, "document": <signed list>}`. It is read again
//!   whenever the file changes, so `rp-broker apply-revocations` takes effect in a running broker.
//! * The online source is one `https://` URL the operator named. The broker fetches it on a call when its last attempt is
//!   older than [`MIN_REFETCH_SECS`], so with the source reachable a revocation takes effect within that many seconds of
//!   the owner publishing it. One fetch is bounded to [`FETCH_SECS`] seconds and one list to [`MAX_LIST_BYTES`].
//! * Every list is verified against the pinned owner key and the owner's device id, and must not be older (by `seq`) than
//!   the one held. A list that fails any of that counts as the source not answering.
//! * Without an online source (`Check::NotConfigured`) there is no staleness rule: the operator applies lists by hand and
//!   the credential's expiry is the bound.
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use rightkit_http::{Client, ClientConfig, Request};
use rightpass_workload::gate::Check;
use rightpass_workload::revocation::List;
use rightpass_workload::signed::Signed;
use serde_json::{json, Value};

use crate::state::{read_optional, write_private};

/// The shortest gap between two fetches of the online source.
pub const MIN_REFETCH_SECS: u64 = 5;
/// The time one fetch may take, end to end.
const FETCH_SECS: u64 = 3;
/// The longest list the source may send.
const MAX_LIST_BYTES: usize = 256 * 1024;

/// One `https://host/path` the operator named. No port, no user information, no query, no fragment. The HTTP client is
/// made for each fetch (one every few seconds at most), so nothing here is shared between the broker's threads.
pub struct Source {
    host: String,
    url: String,
}

impl Source {
    pub fn new(url: &str) -> Result<Source, String> {
        let bad = || {
            "--revocation-url must be https://<host>/<path> with no port, query or login"
                .to_string()
        };
        let rest = url.strip_prefix("https://").ok_or_else(bad)?;
        let (host, path) = match rest.split_once('/') {
            Some((host, path)) => (host, path),
            None => (rest, ""),
        };
        let host_ok = host.contains('.')
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        let path_ok = path.len() <= 256
            && path.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'~')
            });
        if !host_ok || !path_ok {
            return Err(bad());
        }
        Ok(Source {
            host: host.to_string(),
            url: url.to_string(),
        })
    }

    /// The source's answer as text, or why there is none. Never longer than [`MAX_LIST_BYTES`].
    fn fetch(&self) -> Result<String, &'static str> {
        let client =
            Client::new(ClientConfig::first_party(vec![self.host.clone()]).https_only(true));
        let request = Request::get(self.url.clone())
            .timeout(Duration::from_secs(FETCH_SECS))
            .deadline(Duration::from_secs(FETCH_SECS))
            .max_response_bytes(MAX_LIST_BYTES);
        let response = client
            .send_any(&request)
            .map_err(|_| "the revocation source did not answer")?;
        if response.status != 200 {
            return Err("the revocation source did not answer with a list");
        }
        String::from_utf8(response.body)
            .map_err(|_| "the revocation source sent text that is not valid")
    }
}

struct State {
    list: Option<List>,
    /// When a list last verified, by fetch or by `apply`.
    verified_at: u64,
    /// The last time the online source was asked, and whether it answered with a valid list.
    last_attempt: u64,
    online: bool,
    /// The cache file's modification time when it was last read.
    file_seen: Option<SystemTime>,
}

pub struct Revocations {
    file: PathBuf,
    pinned: [u8; 32],
    issuer_id: String,
    source: Option<Source>,
    state: Mutex<State>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// A cache file's list and the time it verified, or why it is not used.
fn read_cache(file: &Path, pinned: &[u8; 32], issuer_id: &str) -> Option<(List, u64)> {
    let text = read_optional(file).ok().flatten()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let verified_at = value.get("verified_at")?.as_u64()?;
    let signed: Signed = serde_json::from_value(value.get("document")?.clone()).ok()?;
    let list = List::open(&signed, pinned, issuer_id).ok()?;
    Some((list, verified_at))
}

impl Revocations {
    /// `enrolled_at` is when the owner signed the credential: with nothing cached it is the last moment the owner's word
    /// is known to be current.
    pub fn load(
        file: PathBuf,
        pinned: [u8; 32],
        issuer_id: String,
        source: Option<Source>,
        enrolled_at: u64,
    ) -> Revocations {
        let cached = read_cache(&file, &pinned, &issuer_id);
        let file_seen = modified(&file);
        let (list, verified_at) = match cached {
            Some((list, at)) => (Some(list), at.max(enrolled_at)),
            None => (None, enrolled_at),
        };
        Revocations {
            file,
            pinned,
            issuer_id,
            source,
            state: Mutex::new(State {
                list,
                verified_at,
                last_attempt: 0,
                online: false,
                file_seen,
            }),
        }
    }

    /// Accepts a list the operator supplied (or the online source sent): verified, not older than the one held, and
    /// written to the cache. `now` becomes the time the broker last knew the list to be current.
    pub fn apply(&self, text: &str, now: u64) -> Result<u64, String> {
        let mut state = lock(&self.state);
        self.accept(&mut state, text, now)
    }

    fn accept(&self, state: &mut State, text: &str, now: u64) -> Result<u64, String> {
        let signed = Signed::parse(text).map_err(str::to_string)?;
        let list = List::open(&signed, &self.pinned, &self.issuer_id).map_err(str::to_string)?;
        if state.list.as_ref().is_some_and(|held| list.seq < held.seq) {
            return Err("the revocation list is older than the one this machine holds".to_string());
        }
        let seq = list.seq;
        let cache = json!({ "verified_at": now, "document": signed });
        write_private(&self.file, cache.to_string().as_bytes())?;
        state.list = Some(list);
        state.verified_at = now;
        state.file_seen = modified(&self.file);
        Ok(seq)
    }

    /// Whether credential `id` is revoked, and how fresh that knowledge is. Called on every agent call.
    pub fn standing(&self, id: &str, grace_secs: u64, now: u64) -> (bool, Check) {
        let mut state = lock(&self.state);
        // A list applied from the command line, by another process.
        let on_disk = modified(&self.file);
        if on_disk != state.file_seen {
            if let Some((list, at)) = read_cache(&self.file, &self.pinned, &self.issuer_id) {
                let newer = state.list.as_ref().is_none_or(|held| list.seq >= held.seq);
                if newer {
                    state.list = Some(list);
                    state.verified_at = state.verified_at.max(at);
                }
            }
            state.file_seen = on_disk;
        }
        let check = match &self.source {
            None => Check::NotConfigured,
            Some(source) => {
                let due = state.last_attempt == 0
                    || now.saturating_sub(state.last_attempt) >= MIN_REFETCH_SECS;
                if due {
                    state.last_attempt = now;
                    state.online = match source.fetch() {
                        Ok(text) => self.accept(&mut state, &text, now).is_ok(),
                        Err(_) => false,
                    };
                }
                if state.online {
                    Check::Online
                } else {
                    Check::Cached {
                        verified_at: state.verified_at,
                        grace_secs,
                    }
                }
            }
        };
        let revoked = state.list.as_ref().is_some_and(|list| list.is_revoked(id));
        (revoked, check)
    }

    /// The sequence number of the list held, if any.
    pub fn held_seq(&self) -> Option<u64> {
        lock(&self.state).list.as_ref().map(|list| list.seq)
    }
}
