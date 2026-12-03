//! Plain data the UI draws. No egui types in here, so the networking
//! side can fill it in from another thread later without caring how
//! it is painted.

#[derive(Clone, Copy, PartialEq)]
pub enum Link {
    Offline,
    Connecting,
    Secure,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Status {
    Sent,
    Delivered,
    Read,
}

#[derive(Clone, Copy, PartialEq)]
pub enum FileState {
    Offered,
    Receiving,
    Done,
    Failed,
    Declined,
}

#[derive(Clone)]
pub struct FileCard {
    pub id: Option<symbolon::file::FileId>,
    pub mine: bool,
    pub name: String,
    pub size: u64,
    pub done: u64,
    pub state: FileState,
    pub time: String,
}

#[derive(Clone)]
pub enum Item {
    Note(String),
    Text { mine: bool, text: String, time: String, status: Option<Status> },
    File(FileCard),
}

#[derive(Clone)]
pub struct Chat {
    pub peer: String,
    pub fingerprint: String,
    pub state: Link,
    pub items: Vec<Item>,
    pub wire: Vec<WireLine>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Dir {
    In,
    Out,
}

#[derive(Clone)]
pub struct WireLine {
    pub dir: Dir,
    pub layer: String,
    pub what: String,
    pub bytes: Option<usize>,
}

pub fn human_size(n: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 3 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", U[i]) }
}

/// "96ad ec35 ac25 bbbb": the first 16 hex characters in groups of four.
/// Enough to compare by eye; the full value is what is actually pinned.
pub fn short_fp(full: &str) -> String {
    let hex: String = full.chars().filter(|c| c.is_ascii_hexdigit()).take(16).collect();
    hex.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
}
