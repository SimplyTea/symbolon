//! Everything that touches the library or the disk, kept away from the
//! drawing code. Work happens on background threads and reports back through
//! a channel of [`Ev`]; the UI only ever reads that channel, so it never
//! blocks on a handshake, a hash or a key derivation.

use crate::model::*;
use eframe::egui;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};
use symbolon::direct::{Direct, DirectConfig, DirectEvent};
use symbolon::file::{sanitize_name, FileId, FileOffer, FileSink, FileSource, PartFileSink, DEFAULT_CHUNK_SIZE};
use symbolon::identity::{Identity, PeerRegistry};
use symbolon::persistence::EncryptedIdentity;
use symbolon::session::{Role, Session, SessionConfig};
use symbolon::trace::{FnTracer, TraceEvent};
use ed25519_dalek::VerifyingKey;

/// What a background thread can tell the UI.
pub enum Ev {
    Unlocked(Result<Arc<Identity>, String>),
    Link(usize, Link),
    Note(usize, String),
    Connected(usize, Arc<Direct>),
    Text(usize, String),
    /// An offer arrived from the peer.
    Offered(usize, FileId, String, u64),
    /// We offered a file (hashing finished).
    Sent(usize, FileId, String, u64),
    Progress(usize, FileId, u32, u32),
    Complete(usize, FileId),
    Failed(usize, FileId, String),
    Withdrawn(usize, FileId),
    Wire(usize, WireLine),
}

/// A sender that also wakes the UI, so it repaints when something happens
/// instead of polling on a timer.
#[derive(Clone)]
pub struct Tx {
    pub tx: Sender<Ev>,
    pub ctx: egui::Context,
}
impl Tx {
    pub fn send(&self, ev: Ev) {
        let _ = self.tx.send(ev);
        self.ctx.request_repaint();
    }
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}
pub fn root_dir() -> PathBuf {
    home().join(".symbolon")
}
pub fn flag(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}
pub fn id_path() -> PathBuf {
    flag("--id").map(PathBuf::from).unwrap_or_else(|| root_dir().join("id.enc"))
}
pub fn download_dir() -> PathBuf {
    flag("--download-dir").map(PathBuf::from).unwrap_or_else(|| root_dir().join("downloads"))
}

/// Unlock the identity file, or create it if there is none. Argon2id makes
/// this take about a second, hence the thread.
pub fn unlock(pass: String, create: bool, tx: Tx) {
    std::thread::spawn(move || {
        let path = id_path();
        let r = if create {
            let id = Identity::generate();
            path.parent()
                .map(std::fs::create_dir_all)
                .transpose()
                .map_err(|e| e.to_string())
                .and_then(|_| EncryptedIdentity::save(&id, &path, &pass).map_err(|e| e.to_string()))
                .map(|_| Arc::new(id))
        } else {
            // A wrong passphrase and a damaged file are deliberately the same error.
            EncryptedIdentity::load(&path, &pass)
                .map(Arc::new)
                .map_err(|_| "wrong passphrase, or the file is damaged".to_string())
        };
        tx.send(Ev::Unlocked(r));
    });
}

pub struct Params {
    pub chat: usize,
    pub listen: bool,
    pub addr: String,
    pub peer: VerifyingKey,
    pub identity: Arc<Identity>,
    pub cancel: Arc<AtomicBool>,
}

fn now() -> String {
    chrono::Local::now().format("%H:%M").to_string()
}
pub fn stamp() -> String {
    now()
}

/// Dial or listen, run the handshake, then pump events until the link ends.
pub fn connect(p: Params, tx: Tx) {
    std::thread::spawn(move || {
        let chat = p.chat;
        tx.send(Ev::Link(chat, Link::Connecting));
        if let Err(e) = run(&p, &tx) {
            tx.send(Ev::Note(chat, format!("connection ended: {e}")));
        }
        tx.send(Ev::Link(chat, Link::Offline));
    });
}

fn wire(tx: &Tx, chat: usize, dir: Dir, layer: &str, what: String) {
    tx.send(Ev::Wire(chat, WireLine { dir, layer: layer.into(), what, bytes: None }));
}

fn run(p: &Params, tx: &Tx) -> Result<(), String> {
    let chat = p.chat;
    let stream = if p.listen {
        let l = TcpListener::bind(&p.addr).map_err(|e| format!("cannot bind {}: {e}", p.addr))?;
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
        tx.send(Ev::Note(chat, format!("listening on {}", l.local_addr().map(|a| a.to_string()).unwrap_or_default())));
        loop {
            if p.cancel.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            match l.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).map_err(|e| e.to_string())?;
                    break s;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => return Err(e.to_string()),
            }
        }
    } else {
        use std::net::ToSocketAddrs;
        let a = p.addr.to_socket_addrs().map_err(|e| format!("bad address: {e}"))?.next().ok_or("address did not resolve")?;
        TcpStream::connect_timeout(&a, Duration::from_secs(8)).map_err(|e| format!("cannot connect to {}: {e}", p.addr))?
    };

    let mut reg = PeerRegistry::new();
    reg.trust(p.peer);

    let t2 = tx.clone();
    let tracer = FnTracer::new(move |e: &TraceEvent| match e {
        TraceEvent::MessageQueued { seq } => wire(&t2, chat, Dir::Out, "session", format!("message #{seq} queued")),
        TraceEvent::DataReceived { seq } => wire(&t2, chat, Dir::In, "session", format!("message #{seq} received")),
        TraceEvent::Retransmitted { count } => wire(&t2, chat, Dir::Out, "session", format!("retransmitted {count}")),
        TraceEvent::PongReceived { rtt } => wire(&t2, chat, Dir::In, "session", format!("heartbeat, rtt {:.1} ms", rtt.as_secs_f64() * 1000.0)),
        TraceEvent::FrameRejected => wire(&t2, chat, Dir::In, "frame", "rejected a bad frame".into()),
        TraceEvent::LinkDead { .. } | TraceEvent::LinkClosed => t2.send(Ev::Link(chat, Link::Offline)),
        _ => {}
    });
    let config = SessionConfig { tracer: Arc::new(tracer), ..SessionConfig::default() };

    let t3 = tx.clone();
    let mut progress = move |hp: symbolon::handshake::HandshakeProgress| {
        wire(&t3, chat, Dir::Out, "handshake", format!("{hp:?}"));
    };
    let role = if p.listen { Role::Responder } else { Role::Initiator };
    let started = Instant::now();
    let session = Session::establish_with(stream, role, &p.identity, &reg, config, Some(&mut progress))
        .map_err(|e| format!("handshake failed: {e}"))?;
    let session = Arc::new(session);
    let direct = Arc::new(Direct::new(session.clone(), DirectConfig::default()).map_err(|e| e.to_string())?);
    tx.send(Ev::Note(
        chat,
        format!("Secure session established in {:.0} ms · protocol v{}", started.elapsed().as_secs_f64() * 1000.0, session.negotiated_version()),
    ));
    tx.send(Ev::Connected(chat, direct.clone()));
    tx.send(Ev::Link(chat, Link::Secure));

    loop {
        match direct.next_event() {
            Ok(DirectEvent::Text(b)) => tx.send(Ev::Text(chat, String::from_utf8_lossy(&b).into_owned())),
            Ok(DirectEvent::FileOffered { file, offer }) => {
                let name = offer.name.as_deref().and_then(sanitize_name).unwrap_or_else(|| "unnamed file".into());
                tx.send(Ev::Offered(chat, file, name, offer.size));
            }
            Ok(DirectEvent::FileProgress { file, done, total }) => tx.send(Ev::Progress(chat, file, done, total)),
            Ok(DirectEvent::FileComplete { file }) => tx.send(Ev::Complete(chat, file)),
            Ok(DirectEvent::FileFailed { file, reason }) => tx.send(Ev::Failed(chat, file, reason.to_string())),
            Ok(DirectEvent::FileWithdrawn { file }) => tx.send(Ev::Withdrawn(chat, file)),
            Err(_) => return Ok(()),
        }
    }
}

/// Hash and offer a file without freezing the window.
pub fn send_file(chat: usize, direct: Arc<Direct>, path: PathBuf, tx: Tx) {
    std::thread::spawn(move || {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
        let src = match FileSource::open(&path) {
            Ok(s) => s,
            Err(e) => return tx.send(Ev::Note(chat, format!("cannot read {name}: {e}"))),
        };
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        match direct.offer_file(Arc::new(src), Some(&name), DEFAULT_CHUNK_SIZE) {
            Ok(id) => tx.send(Ev::Sent(chat, id, name, size)),
            Err(e) => tx.send(Ev::Note(chat, format!("cannot send {name}: {e}"))),
        }
    });
}

/// Open the download target: never overwrites, picks `1-name` on a clash,
/// and continues a leftover `.part` of the same size.
pub fn open_sink(offer: &FileOffer) -> std::io::Result<(Box<dyn FileSink>, PathBuf)> {
    let dir = download_dir();
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(&dir)?;
    let name = offer.name.as_deref().and_then(sanitize_name).unwrap_or_else(|| format!("file-{:02x}{:02x}", offer.root[0], offer.root[1]));
    for n in 0..1000u32 {
        let cand = if n == 0 { dir.join(&name) } else { dir.join(format!("{n}-{name}")) };
        if cand.exists() {
            continue;
        }
        let mut part = cand.clone().into_os_string();
        part.push(".part");
        if Path::new(&part).symlink_metadata().is_ok() {
            if let Ok(s) = PartFileSink::resume(&cand, offer.size) {
                return Ok((Box::new(s), cand));
            }
            continue;
        }
        if let Ok(s) = PartFileSink::create(&cand, offer.size) {
            return Ok((Box::new(s), cand));
        }
    }
    Err(std::io::Error::other("no free file name"))
}
