//! File-sharing helpers shared by the 1:1 and group modes of the test client.
//!
//! The LIBRARY decides nothing about whether to take a file: it only shows
//! an offer. The policy lives here, in the app:
//!
//! * default: ask. The offer is listed with a number and you answer with
//!   `/accept [N]` or `/decline [N]` (`/y` and `/n` answer the oldest one).
//!   A plain `y` line is NOT used, so it can never be mistaken for chat text;
//! * `--auto-accept` / `--auto-deny` for scripts (not both);
//! * if input ends (Ctrl-D, closed pipe) while offers are still open, they
//!   are declined: nothing is ever downloaded without a yes.
//!
//! Downloads go to `--download-dir`, default `~/.symbolon/downloads`: the same
//! root as the identity and group state, so removing the program's data is one
//! folder. Names are sanitized and an existing file is never overwritten.

use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use symbolon::file::{sanitize_name, FileOffer, FileSink, PartFileSink};

use super::{die, flag};

/// "Start downloading the file with this key into this sink."
pub type AcceptFn<K> = dyn Fn(&K, Box<dyn FileSink>) -> symbolon::error::Result<()>;

/// What to do with an incoming offer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    Ask,
    AutoAccept,
    AutoDeny,
}

/// Read `--auto-accept` / `--auto-deny` (default: ask).
pub fn policy(args: &[String]) -> Policy {
    let yes = args.iter().any(|a| a == "--auto-accept");
    let no = args.iter().any(|a| a == "--auto-deny");
    match (yes, no) {
        (true, true) => die("--auto-accept and --auto-deny contradict each other"),
        (true, false) => Policy::AutoAccept,
        (false, true) => Policy::AutoDeny,
        _ => Policy::Ask,
    }
}

/// `--download-dir D`, default `~/.symbolon/downloads`.
pub fn download_dir(args: &[String]) -> PathBuf {
    if let Some(d) = flag(args, "--download-dir") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".symbolon").join("downloads")
}

/// `1.5 MiB`, `812 B`, ...
pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

/// A guess at the file type from the first bytes the offer carries, falling
/// back to the extension. It is only a hint: the sender chose both.
pub fn kind_hint(prefix: &[u8], name: Option<&str>) -> &'static str {
    let starts = |m: &[u8]| prefix.starts_with(m);
    let ext = name
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") {
        return match ext.as_str() {
            "docx" => "Word document (zip container)",
            "xlsx" => "Excel workbook (zip container)",
            "pptx" => "PowerPoint (zip container)",
            "jar" => "Java archive (zip container)",
            _ => "zip archive",
        };
    }
    if starts(&[0x1f, 0x8b]) {
        return if name.is_some_and(|n| n.ends_with(".tar.gz") || n.ends_with(".tgz")) {
            "tar.gz archive"
        } else {
            "gzip data"
        };
    }
    if starts(b"%PDF") {
        return "PDF document";
    }
    if starts(b"\x89PNG") {
        return "PNG image";
    }
    if starts(&[0xff, 0xd8, 0xff]) {
        return "JPEG image";
    }
    if starts(b"GIF8") {
        return "GIF image";
    }
    if starts(b"\x7fELF") {
        return "ELF program (Linux)";
    }
    if starts(b"MZ") {
        return "Windows program";
    }
    if starts(b"\xd0\xcf\x11\xe0") {
        return "old Office document (doc/xls/ppt)";
    }
    if starts(b"7z\xbc\xaf") {
        return "7-Zip archive";
    }
    if starts(b"Rar!") {
        return "RAR archive";
    }
    if starts(b"BZh") {
        return "bzip2 data";
    }
    if starts(&[0xfd, b'7', b'z', b'X', b'Z']) {
        return "xz data";
    }
    if starts(b"SQLite format 3") {
        return "SQLite database";
    }
    if prefix.len() > 262 && &prefix[257..262] == b"ustar" {
        return "tar archive";
    }
    if starts(b"#!") {
        return "script";
    }
    if !prefix.is_empty()
        && prefix
            .iter()
            .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return "text";
    }
    if prefix.is_empty() {
        return "empty or unknown";
    }
    "unknown type"
}

/// One line describing an offer: `name (1.5 MiB, PDF document)`.
pub fn describe(offer: &FileOffer) -> String {
    format!(
        "{} ({}, {})",
        offer.name.as_deref().unwrap_or("(no name)"),
        human_size(offer.size),
        kind_hint(&offer.prefix, offer.name.as_deref())
    )
}

/// Create the download folder (owner-only) and open the file to write in it.
///
/// * Never overwrites: if a finished file has the name, `1-name`, `2-name`,
///   ... is tried.
/// * Resumes: a leftover `name.part` of exactly the right size is reopened
///   instead of starting over. The library re-hashes it and keeps only chunks
///   that match, so a wrong or damaged leftover just costs a full download.
/// * Never shares: a name another running download is already writing to is
///   skipped (`in_use`), so two downloads cannot write one file.
///
/// The last value says whether an earlier partial file is being continued.
pub fn open_sink(
    dir: &Path,
    offer: &FileOffer,
    in_use: &[PathBuf],
) -> io::Result<(Box<dyn FileSink>, PathBuf, bool)> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)?;
    let name = offer
        .name
        .as_deref()
        .and_then(sanitize_name)
        .unwrap_or_else(|| {
            let id = offer.id();
            format!("file-{:02x}{:02x}{:02x}{:02x}", id[0], id[1], id[2], id[3])
        });
    for n in 0..1000u32 {
        let candidate = if n == 0 {
            dir.join(&name)
        } else {
            dir.join(format!("{n}-{name}"))
        };
        if in_use.contains(&candidate) || candidate.exists() {
            continue;
        }
        let mut part = candidate.clone().into_os_string();
        part.push(".part");
        if Path::new(&part).symlink_metadata().is_ok() {
            // A leftover: continue it if it fits, otherwise try the next name.
            match PartFileSink::resume(&candidate, offer.size) {
                Ok(sink) => return Ok((Box::new(sink), candidate, true)),
                Err(_) => continue,
            }
        }
        match PartFileSink::create(&candidate, offer.size) {
            Ok(sink) => return Ok((Box::new(sink), candidate, false)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many files with that name",
    ))
}

/// Offers waiting for an answer, numbered in the order they arrived.
struct Pending<K> {
    next: u32,
    list: Vec<(u32, K, FileOffer)>,
}

/// Where each started download is going, and how far it was reported.
struct Active {
    path: PathBuf,
    name: String,
    decile: u32,
}

/// All the file state of one chat (1:1 or group), keyed by `K`.
pub struct Files<K> {
    pub policy: Policy,
    pub dir: PathBuf,
    pending: Mutex<Pending<K>>,
    active: Mutex<HashMap<K, Active>>,
}

impl<K: Clone + Eq + Hash> Files<K> {
    pub fn new(args: &[String]) -> Files<K> {
        Files {
            policy: policy(args),
            dir: download_dir(args),
            pending: Mutex::new(Pending {
                next: 1,
                list: Vec::new(),
            }),
            active: Mutex::new(HashMap::new()),
        }
    }

    /// Start downloading `offer` through `accept`, recording where it goes.
    fn start(&self, key: &K, offer: &FileOffer, accept: &AcceptFn<K>) -> Option<PathBuf> {
        let in_use: Vec<PathBuf> = self
            .active
            .lock()
            .unwrap()
            .values()
            .map(|a| a.path.clone())
            .collect();
        let (sink, path, resumed) = match open_sink(&self.dir, offer, &in_use) {
            Ok(x) => x,
            Err(e) => {
                println!("[cannot save into {}: {e}]", self.dir.display());
                return None;
            }
        };
        self.active.lock().unwrap().insert(
            key.clone(),
            Active {
                path: path.clone(),
                name: offer.name.clone().unwrap_or_else(|| "(no name)".into()),
                decile: 0,
            },
        );
        if let Err(e) = accept(key, sink) {
            self.active.lock().unwrap().remove(key);
            // The empty .part file we just made is of no use; one we were
            // resuming holds earlier work, so it stays.
            if !resumed {
                let mut part = path.clone().into_os_string();
                part.push(".part");
                let _ = std::fs::remove_file(part);
            }
            println!("[cannot accept the file: {e}]");
            return None;
        }
        if resumed {
            println!("[continuing an earlier partial download of this file]");
        }
        Some(path)
    }

    /// An offer arrived from `who`: apply the policy.
    pub fn offered(
        &self,
        key: K,
        who: &str,
        offer: &FileOffer,
        accept: &AcceptFn<K>,
        decline: &dyn Fn(&K),
    ) {
        let what = describe(offer);
        match self.policy {
            Policy::AutoDeny => {
                decline(&key);
                println!("[file offer from {who}: {what}] auto-declined");
            }
            Policy::AutoAccept => {
                if let Some(path) = self.start(&key, offer, accept) {
                    println!(
                        "[file offer from {who}: {what}] auto-accepted -> {}",
                        path.display()
                    );
                }
            }
            Policy::Ask => {
                let mut p = self.pending.lock().unwrap();
                let n = p.next;
                p.next += 1;
                p.list.push((n, key, offer.clone()));
                println!("[file offer #{n} from {who}: {what}]");
                println!("  /accept {n}  or  /decline {n}   (/y and /n answer the oldest)");
            }
        }
    }

    /// `/accept [N]`, `/decline [N]`, `/y`, `/n`.
    pub fn answer(&self, n: Option<u32>, yes: bool, accept: &AcceptFn<K>, decline: &dyn Fn(&K)) {
        let taken = {
            let mut p = self.pending.lock().unwrap();
            let pos = match n {
                Some(n) => p.list.iter().position(|(i, _, _)| *i == n),
                None if p.list.is_empty() => None,
                None => Some(0),
            };
            pos.map(|i| p.list.remove(i))
        };
        let Some((n, key, offer)) = taken else {
            println!("[no such file offer waiting]");
            return;
        };
        if yes {
            if let Some(path) = self.start(&key, &offer, accept) {
                println!("[accepted #{n}: downloading to {}]", path.display());
            }
        } else {
            decline(&key);
            println!("[declined #{n}; the sender is not told]");
        }
    }

    /// Input ended: decline whatever is still unanswered.
    pub fn decline_all(&self, decline: &dyn Fn(&K)) {
        let list: Vec<_> = self.pending.lock().unwrap().list.drain(..).collect();
        if !list.is_empty() {
            println!("[{} file offer(s) declined: input closed]", list.len());
        }
        for (_, key, _) in list {
            decline(&key);
        }
    }

    /// The sender took the offer back, or the offer was deleted.
    pub fn withdrawn(&self, key: &K) {
        self.pending
            .lock()
            .unwrap()
            .list
            .retain(|(_, k, _)| k != key);
        if self.active.lock().unwrap().remove(key).is_some() {
            println!("[the offer was withdrawn; download cancelled]");
        } else {
            println!("[a file offer was withdrawn]");
        }
    }

    /// Print progress at every 10%.
    pub fn progress(&self, key: &K, done: u32, total: u32) {
        let mut a = self.active.lock().unwrap();
        if let Some(act) = a.get_mut(key) {
            let decile = (done as u64 * 10 / total.max(1) as u64) as u32;
            if decile > act.decile {
                act.decile = decile;
                println!("[file {}] {}%", act.name, decile * 10);
            }
        }
    }

    pub fn complete(&self, key: &K) {
        if let Some(act) = self.active.lock().unwrap().remove(key) {
            println!("[file saved] {}", act.path.display());
        }
    }

    pub fn failed(&self, key: &K, reason: &str) {
        if let Some(act) = self.active.lock().unwrap().remove(key) {
            println!(
                "[file failed] {}: {reason} (what was verified stays in {}.part)",
                act.name,
                act.path.display()
            );
        }
    }
}
