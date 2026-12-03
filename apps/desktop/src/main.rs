//! Symbolon desktop: a window around the library's 1:1 chat and file transfer.
//! This file holds the app state and applies events from the network threads;
//! drawing is in `ui.rs`, library calls are in `net.rs`.

mod demo;
mod model;
mod net;
mod theme;
mod ui;

use eframe::egui;
use model::*;
use net::{Ev, Tx};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use symbolon::direct::Direct;
use symbolon::identity::{decode_public_key, encode_public_key, Identity};

pub enum Stage {
    Unlock,
    Main,
}

#[derive(Default)]
pub struct UnlockForm {
    pub pass: String,
    pub pass2: String,
    pub error: String,
    pub busy: bool,
}

#[derive(Default)]
pub struct ConnForm {
    pub open: bool,
    pub name: String,
    pub listen: bool,
    pub addr: String,
    pub peer_key: String,
    pub error: String,
}

/// What belongs to a chat but is not plain data: the live library handle
/// and the flag that stops a listener that is still waiting.
pub struct Live {
    pub direct: Option<Arc<Direct>>,
    pub cancel: Arc<AtomicBool>,
}

pub struct App {
    pub stage: Stage,
    pub unlock: UnlockForm,
    pub conn: ConnForm,
    pub chats: Vec<Chat>,
    pub live: HashMap<usize, Live>,
    pub selected: usize,
    pub draft: String,
    pub show_wire: bool,
    pub demo: bool,
    pub identity: Option<Arc<Identity>>,
    pub my_key: String,
    pub my_fp: String,
    pub has_identity_file: bool,
    /// From the command line: connect as soon as the identity is unlocked.
    pub auto: Option<(bool, String, String, String)>,
    pub rx: Receiver<Ev>,
    pub tx: Tx,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, demo: bool) -> Self {
        theme::apply(&cc.egui_ctx);
        let (tx, rx) = channel();
        let tx = Tx { tx, ctx: cc.egui_ctx.clone() };
        let mut app = Self {
            stage: if demo { Stage::Main } else { Stage::Unlock },
            unlock: UnlockForm::default(),
            conn: ConnForm::default(),
            chats: if demo { demo::sample() } else { Vec::new() },
            live: HashMap::new(),
            selected: 0,
            draft: String::new(),
            show_wire: demo,
            demo,
            identity: None,
            my_key: String::new(),
            my_fp: if demo { "c0de 12ab 98f0 7733".into() } else { String::new() },
            has_identity_file: net::id_path().exists(),
            auto: None,
            rx,
            tx,
        };
        // Launch flags, for scripts and for people who prefer the shell:
        //   --pass-file F          unlock without typing
        //   --connect A | --listen A   then start a connection
        //   --trust HEX [--name N]     the peer's public key and a label
        if let Some(f) = net::flag("--pass-file") {
            if let Ok(p) = std::fs::read_to_string(f) {
                app.unlock.pass = p.trim_end().to_string();
                app.unlock.pass2 = app.unlock.pass.clone();
                app.submit_unlock();
            }
        }
        let (c, l) = (net::flag("--connect"), net::flag("--listen"));
        if let (Some(addr), Some(key)) = (c.clone().or(l.clone()), net::flag("--trust")) {
            app.auto = Some((l.is_some(), addr, key, net::flag("--name").unwrap_or_default()));
        }
        app
    }

    pub fn submit_unlock(&mut self) {
        if self.unlock.pass.is_empty() {
            self.unlock.error = "enter a passphrase".into();
            return;
        }
        if !self.has_identity_file && self.unlock.pass != self.unlock.pass2 {
            self.unlock.error = "the two passphrases differ".into();
            return;
        }
        self.unlock.busy = true;
        self.unlock.error.clear();
        net::unlock(self.unlock.pass.clone(), !self.has_identity_file, self.tx.clone());
    }

    /// Validate the form and start a connection in a new chat.
    pub fn start_connection(&mut self) {
        let Some(id) = self.identity.clone() else { return };
        let peer = match decode_public_key(self.conn.peer_key.trim()) {
            Ok(k) => k,
            Err(_) => {
                self.conn.error = "that is not a valid public key (64 hex characters)".into();
                return;
            }
        };
        if self.conn.addr.trim().is_empty() {
            self.conn.error = "enter an address, like 192.168.1.20:7000".into();
            return;
        }
        let n = self.chats.len();
        let name = if self.conn.name.trim().is_empty() { format!("Peer {}", n + 1) } else { self.conn.name.trim().to_string() };
        self.chats.push(Chat {
            peer: name,
            fingerprint: short_fp(&symbolon::identity::fingerprint(&peer).to_string()),
            state: Link::Connecting,
            items: vec![],
            wire: vec![],
        });
        let cancel = Arc::new(AtomicBool::new(false));
        self.live.insert(n, Live { direct: None, cancel: cancel.clone() });
        self.selected = n;
        net::connect(
            net::Params { chat: n, listen: self.conn.listen, addr: self.conn.addr.trim().to_string(), peer, identity: id, cancel },
            self.tx.clone(),
        );
        self.conn = ConnForm::default();
    }

    pub fn send_text(&mut self) {
        let text = std::mem::take(&mut self.draft);
        if text.trim().is_empty() {
            return;
        }
        let sel = self.selected;
        let Some(d) = self.live.get(&sel).and_then(|l| l.direct.clone()) else {
            self.note(sel, "not connected yet".into());
            self.draft = text;
            return;
        };
        match d.send_text(text.as_bytes()) {
            Ok(_) => self.push(sel, Item::Text { mine: true, text, time: net::stamp(), status: Some(Status::Sent) }),
            Err(e) => {
                self.note(sel, format!("not sent: {e}"));
                self.draft = text;
            }
        }
    }

    pub fn send_files(&mut self, paths: Vec<std::path::PathBuf>) {
        let sel = self.selected;
        let Some(d) = self.live.get(&sel).and_then(|l| l.direct.clone()) else {
            self.note(sel, "connect first, then drop the file".into());
            return;
        };
        for p in paths {
            net::send_file(sel, d.clone(), p, self.tx.clone());
        }
    }

    pub fn accept(&mut self, chat: usize, id: symbolon::file::FileId) {
        let Some(d) = self.live.get(&chat).and_then(|l| l.direct.clone()) else { return };
        let Some(offer) = d.incoming_offer(&id) else {
            return self.set_file(chat, id, |f| f.state = FileState::Failed);
        };
        match net::open_sink(&offer).map_err(|e| e.to_string()).and_then(|(sink, _)| d.accept_file(&id, sink).map_err(|e| e.to_string())) {
            Ok(()) => self.set_file(chat, id, |f| f.state = FileState::Receiving),
            Err(e) => {
                self.set_file(chat, id, |f| f.state = FileState::Failed);
                self.note(chat, format!("cannot accept: {e}"));
            }
        }
    }

    pub fn decline(&mut self, chat: usize, id: symbolon::file::FileId) {
        if let Some(d) = self.live.get(&chat).and_then(|l| l.direct.clone()) {
            d.decline_file(&id);
        }
        self.set_file(chat, id, |f| f.state = FileState::Declined);
    }

    fn push(&mut self, chat: usize, item: Item) {
        if let Some(c) = self.chats.get_mut(chat) {
            c.items.push(item);
        }
    }
    fn note(&mut self, chat: usize, t: String) {
        self.push(chat, Item::Note(t));
    }
    fn set_file(&mut self, chat: usize, id: symbolon::file::FileId, f: impl FnOnce(&mut FileCard)) {
        if let Some(c) = self.chats.get_mut(chat) {
            for it in c.items.iter_mut() {
                if let Item::File(card) = it {
                    if card.id == Some(id) {
                        f(card);
                        return;
                    }
                }
            }
        }
    }

    fn apply(&mut self, ev: Ev) {
        match ev {
            Ev::Unlocked(Ok(id)) => {
                self.my_key = encode_public_key(&id.public_key());
                self.my_fp = short_fp(&id.fingerprint().to_string());
                self.identity = Some(id);
                self.stage = Stage::Main;
                self.unlock = UnlockForm::default();
                if let Some((listen, addr, key, name)) = self.auto.take() {
                    self.conn = ConnForm { open: false, name, listen, addr, peer_key: key, error: String::new() };
                    self.start_connection();
                }
            }
            Ev::Unlocked(Err(e)) => {
                self.unlock.busy = false;
                self.unlock.error = e;
            }
            Ev::Link(c, l) => {
                if let Some(ch) = self.chats.get_mut(c) {
                    ch.state = l;
                }
            }
            Ev::Note(c, t) => self.note(c, t),
            Ev::Connected(c, d) => {
                if let Some(l) = self.live.get_mut(&c) {
                    l.direct = Some(d);
                }
            }
            Ev::Text(c, t) => self.push(c, Item::Text { mine: false, text: t, time: net::stamp(), status: None }),
            Ev::Offered(c, id, name, size) => self.push(
                c,
                Item::File(FileCard { id: Some(id), mine: false, name, size, done: 0, state: FileState::Offered, time: net::stamp() }),
            ),
            Ev::Sent(c, id, name, size) => self.push(
                c,
                Item::File(FileCard { id: Some(id), mine: true, name, size, done: 0, state: FileState::Offered, time: net::stamp() }),
            ),
            Ev::Progress(c, id, done, total) => self.set_file(c, id, |f| {
                f.state = FileState::Receiving;
                f.done = (f.size as f64 * done as f64 / total.max(1) as f64) as u64;
            }),
            Ev::Complete(c, id) => self.set_file(c, id, |f| {
                f.state = FileState::Done;
                f.done = f.size;
            }),
            Ev::Failed(c, id, why) => {
                self.set_file(c, id, |f| f.state = FileState::Failed);
                self.note(c, format!("transfer failed: {why}"));
            }
            Ev::Withdrawn(c, id) => self.set_file(c, id, |f| f.state = FileState::Declined),
            Ev::Wire(c, w) => {
                if let Some(ch) = self.chats.get_mut(c) {
                    ch.wire.push(w);
                    if ch.wire.len() > 500 {
                        ch.wire.remove(0);
                    }
                }
            }
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Stop any listener still waiting for a peer.
        for l in self.live.values() {
            l.cancel.store(true, Ordering::Relaxed);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(ev) = self.rx.try_recv() {
            self.apply(ev);
        }
        if matches!(self.stage, Stage::Unlock) {
            ui::unlock(self, ui);
            return;
        }
        // Files dropped on the window go to the open chat.
        let dropped: Vec<_> = ui.ctx().input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        if !dropped.is_empty() {
            self.send_files(dropped);
        }
        ui::sidebar(self, ui);
        if self.show_wire {
            ui::wire_panel(self, ui);
        }
        ui::chat(self, ui);
        ui::new_connection(self, ui);
    }
}

fn main() -> eframe::Result {
    let demo = std::env::args().any(|a| a == "--demo");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 700.0])
            .with_min_inner_size([760.0, 480.0])
            .with_title("Symbolon"),
        ..Default::default()
    };
    eframe::run_native("Symbolon", options, Box::new(move |cc| Ok(Box::new(App::new(cc, demo)))))
}
