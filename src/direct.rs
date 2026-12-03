//! One-to-one chat on top of a [`Session`]: text and file sharing.
//!
//! A bare [`Session`] carries opaque bytes; groups give those bytes their own
//! tags. `Direct` does the same for a two-person chat. It is a thin, optional
//! layer: an app that wants raw bytes keeps using `Session` directly.
//!
//! # Wire format
//!
//! Every message starts with ONE type byte, then a body:
//!
//! | Type | Name | Body |
//! |---:|---|---|
//! | 0 | Text | the message bytes |
//! | 1 | Offer | a file offer ([`FileOffer::encode`]) |
//! | 2 | Frame | a file frame ([`FileFrame::encode`]) |
//! | 3 | Withdraw | the 32-byte file id: "I am no longer offering this" |
//!
//! No signature is needed on any of them: the session already authenticates
//! every message as coming from this peer (see `docs/FILES.md`, 1:1 checks).
//!
//! # Files
//!
//! The same mechanism as in groups ([`crate::file`]) with one simplification:
//! there is only one possible source, the peer who offered it. A source that
//! sends something failing a check ends the download with
//! [`DirectEvent::FileFailed`]; there is no one to fall back to.
//!
//! # Driving it
//!
//! Like everything else here the library does not start threads for you:
//! call [`Direct::next_event`] in a loop (it blocks until something happens)
//! or [`Direct::try_next_event`] to poll. File frames are handled inside those
//! calls, so serving a file and downloading one both need the loop to run.
//! `send_text`, `offer_file`, `accept_file` and the rest may be called from
//! other threads at the same time.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::error::{ChatError, Result};
use crate::file::{
    prepare, ChunkSource, FileFrame, FileId, FileOffer, FileReceiver, FileServer, FileSink,
    Manifest, DEFAULT_MAX_FILE_SIZE, HARD_MAX_FILE_SIZE, MAX_CHUNKS_PER_REQUEST, WINDOW,
};
use crate::session::Session;

const TYPE_TEXT: u8 = 0;
const TYPE_OFFER: u8 = 1;
const TYPE_FRAME: u8 = 2;
const TYPE_WITHDRAW: u8 = 3;

/// How many incoming offers we remember at once. A peer that offers more than
/// this has the extra offers ignored, so it cannot make us hold unbounded
/// memory by offering files forever.
pub const MAX_PENDING_OFFERS: usize = 256;

/// Settings for a [`Direct`] chat.
#[derive(Clone, Debug)]
pub struct DirectConfig {
    /// Largest file we agree to download (default 1 GiB, ceiling 4 GiB).
    /// Bigger offers are shown but [`Direct::accept_file`] refuses them.
    pub max_file_size: u64,
    /// How many downloads may run at once (default 4).
    pub max_concurrent_downloads: usize,
}

impl Default for DirectConfig {
    fn default() -> Self {
        DirectConfig {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            max_concurrent_downloads: 4,
        }
    }
}

/// What happened in the chat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectEvent {
    /// A text message.
    Text(Vec<u8>),
    /// The peer offers a file. Nothing is downloaded: show the name, size and
    /// type, and call [`Direct::accept_file`] to start. Ignoring or
    /// [`Direct::decline_file`] tells the peer nothing.
    FileOffered { file: FileId, offer: FileOffer },
    /// Download progress (sent when the whole percentage changes).
    FileProgress { file: FileId, done: u32, total: u32 },
    /// Every chunk is verified and the sink has been finished.
    FileComplete { file: FileId },
    /// The download stopped. The sink keeps what was verified.
    FileFailed { file: FileId, reason: &'static str },
    /// The peer took its offer back (and stopped serving the file).
    FileWithdrawn { file: FileId },
}

struct Download {
    receiver: FileReceiver,
    last_pct: u32,
}

#[derive(Default)]
struct State {
    /// Offers the PEER made to us, not yet declined or withdrawn.
    incoming: HashMap<FileId, FileOffer>,
    /// Files WE offered and are serving.
    serving: HashMap<FileId, Arc<FileServer>>,
    downloads: HashMap<FileId, Download>,
    /// Events produced while handling frames, not yet handed out.
    queue: VecDeque<DirectEvent>,
}

/// A one-to-one chat over an established session.
pub struct Direct {
    session: Arc<Session>,
    config: DirectConfig,
    state: Mutex<State>,
}

/// Prefix a body with its type byte.
fn typed(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + body.len());
    v.push(kind);
    v.extend_from_slice(body);
    v
}

impl Direct {
    /// Wrap a session. Fails if the config asks for more than the hard cap.
    pub fn new(session: Arc<Session>, config: DirectConfig) -> Result<Direct> {
        if config.max_file_size > HARD_MAX_FILE_SIZE {
            return Err(ChatError::InvalidConfig(
                "max_file_size is above the 4 GiB ceiling",
            ));
        }
        Ok(Direct {
            session,
            config,
            state: Mutex::new(State::default()),
        })
    }

    /// The session underneath (to close it, read its peer, and so on).
    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }

    // ------------------------------------------------------------------
    // Sending
    // ------------------------------------------------------------------

    /// Send a text message. Returns the session's sequence number for it (so
    /// an app can watch for its acknowledgement).
    pub fn send_text(&self, text: &[u8]) -> Result<u64> {
        self.session.send(&typed(TYPE_TEXT, text))
    }

    /// Offer a file. Hashes it once, starts serving it and tells the peer.
    /// Returns the file's id (its hash root), which names it in later calls.
    /// Nothing leaves until the peer accepts.
    pub fn offer_file(
        &self,
        source: Arc<dyn ChunkSource>,
        name: Option<&str>,
        chunk_size: u32,
    ) -> Result<FileId> {
        let (offer, manifest) = prepare(source.as_ref(), name, chunk_size)?;
        let id = offer.id();
        let server = FileServer::new(source, offer.clone(), manifest)?;
        // Serve BEFORE announcing, so a fast request is not answered "no".
        self.state
            .lock()
            .unwrap()
            .serving
            .insert(id, Arc::new(server));
        if let Err(e) = self.session.send(&typed(TYPE_OFFER, &offer.encode())) {
            self.state.lock().unwrap().serving.remove(&id);
            return Err(e);
        }
        Ok(id)
    }

    /// Take an offer back: stop serving the file and tell the peer.
    pub fn withdraw_file(&self, file: &FileId) -> Result<()> {
        let was = self.state.lock().unwrap().serving.remove(file);
        if was.is_none() {
            return Err(ChatError::FileTransfer("that file is not on offer"));
        }
        self.session.send(&typed(TYPE_WITHDRAW, file)).map(|_| ())
    }

    /// Say yes to the peer's offer: start downloading into `sink`.
    ///
    /// Fails (and starts nothing) if there is no such offer, it is over
    /// [`DirectConfig::max_file_size`], it is already downloading, or too many
    /// downloads are running.
    pub fn accept_file(&self, file: &FileId, sink: Box<dyn FileSink>) -> Result<()> {
        {
            let mut st = self.state.lock().unwrap();
            let offer = st
                .incoming
                .get(file)
                .cloned()
                .ok_or(ChatError::FileTransfer("no such file offer"))?;
            if st.downloads.contains_key(file) {
                return Err(ChatError::FileTransfer("this file is already downloading"));
            }
            if st.downloads.len() >= self.config.max_concurrent_downloads {
                return Err(ChatError::FileTransfer("too many downloads are running"));
            }
            let receiver = FileReceiver::new(offer, sink, self.config.max_file_size)?;
            st.downloads.insert(
                *file,
                Download {
                    receiver,
                    last_pct: 0,
                },
            );
        }
        let sent = self.send_frame(FileFrame::ManifestRequest { file: *file });
        if sent.is_err() {
            self.state.lock().unwrap().downloads.remove(file);
        }
        sent
    }

    /// Say no: forget the offer and cancel its download. Local and silent;
    /// the peer is not told.
    pub fn decline_file(&self, file: &FileId) {
        let mut st = self.state.lock().unwrap();
        st.incoming.remove(file);
        st.downloads.remove(file);
    }

    /// The peer's offer for `file`, if we still have it.
    pub fn incoming_offer(&self, file: &FileId) -> Option<FileOffer> {
        self.state.lock().unwrap().incoming.get(file).cloned()
    }

    // ------------------------------------------------------------------
    // Receiving
    // ------------------------------------------------------------------

    /// Wait for the next thing worth telling the app about. File frames
    /// (serving and downloading) are handled in here, so keep calling it.
    /// Errors when the session is closed.
    pub fn next_event(&self) -> Result<DirectEvent> {
        loop {
            if let Some(e) = self.state.lock().unwrap().queue.pop_front() {
                return Ok(e);
            }
            let bytes = self.session.recv()?;
            self.handle(&bytes);
        }
    }

    /// Like [`Direct::next_event`] but never waits: `None` if nothing is
    /// ready.
    pub fn try_next_event(&self) -> Option<DirectEvent> {
        loop {
            if let Some(e) = self.state.lock().unwrap().queue.pop_front() {
                return Some(e);
            }
            let bytes = self.session.try_recv()?;
            self.handle(&bytes);
        }
    }

    /// Handle one incoming message. Anything malformed is dropped: the
    /// message was authenticated, so only the peer itself could have sent it,
    /// and one bad message must not end the chat.
    fn handle(&self, bytes: &[u8]) {
        let Some((&kind, body)) = bytes.split_first() else {
            return;
        };
        match kind {
            TYPE_TEXT => self.push(DirectEvent::Text(body.to_vec())),
            TYPE_OFFER => {
                let Ok(offer) = FileOffer::decode(body) else {
                    return;
                };
                // Same door check as in groups, at the 4 GiB ceiling.
                if offer.validate(HARD_MAX_FILE_SIZE).is_err() {
                    return;
                }
                let id = offer.id();
                let mut st = self.state.lock().unwrap();
                if st.incoming.contains_key(&id) || st.incoming.len() >= MAX_PENDING_OFFERS {
                    return; // a repeat, or too many open offers
                }
                st.incoming.insert(id, offer.clone());
                st.queue
                    .push_back(DirectEvent::FileOffered { file: id, offer });
            }
            TYPE_WITHDRAW => {
                let Ok(file) = <FileId>::try_from(body) else {
                    return;
                };
                let mut st = self.state.lock().unwrap();
                // Only an offer we were shown can be withdrawn.
                if st.incoming.remove(&file).is_some() {
                    st.downloads.remove(&file);
                    st.queue.push_back(DirectEvent::FileWithdrawn { file });
                }
            }
            TYPE_FRAME => {
                if let Ok(frame) = FileFrame::decode(body) {
                    self.handle_frame(frame);
                }
            }
            _ => {} // an unknown type: ignore
        }
    }

    fn push(&self, e: DirectEvent) {
        self.state.lock().unwrap().queue.push_back(e);
    }

    fn handle_frame(&self, frame: FileFrame) {
        let file = frame.file();
        match frame {
            // The peer asks us for something: only files we offered.
            FileFrame::ManifestRequest { .. } => {
                let server = self.state.lock().unwrap().serving.get(&file).cloned();
                let _ = self.send_frame(match server {
                    Some(s) => FileFrame::Manifest {
                        file,
                        manifest: s.manifest_bytes(),
                    },
                    None => FileFrame::Unavailable { file },
                });
            }
            FileFrame::ChunkRequest { indices, .. } => {
                let server = self.state.lock().unwrap().serving.get(&file).cloned();
                let Some(server) = server else {
                    let _ = self.send_frame(FileFrame::Unavailable { file });
                    return;
                };
                for index in indices.into_iter().take(MAX_CHUNKS_PER_REQUEST) {
                    match server.chunk(index) {
                        Ok(data) => {
                            let _ = self.send_frame(FileFrame::Chunk { file, index, data });
                        }
                        Err(_) => {
                            let _ = self.send_frame(FileFrame::Unavailable { file });
                            break;
                        }
                    }
                }
            }
            // The peer answers something we asked.
            reply => self.handle_reply(file, reply),
        }
    }

    fn handle_reply(&self, file: FileId, frame: FileFrame) {
        let mut to_send = None;
        {
            let mut st = self.state.lock().unwrap();
            let State {
                downloads,
                queue,
                incoming,
                ..
            } = &mut *st;
            let Some(dl) = downloads.get_mut(&file) else {
                return; // not downloading this: ignore
            };
            let step = match frame {
                FileFrame::Manifest { manifest, .. } => Manifest::decode(&manifest)
                    .and_then(|m| dl.receiver.set_manifest(m))
                    // Keep whatever an earlier attempt left (re-hashed, never trusted).
                    .and_then(|_| dl.receiver.reuse_existing()),
                FileFrame::Chunk { index, data, .. } => dl.receiver.receive_chunk(index, &data),
                FileFrame::Unavailable { .. } => {
                    downloads.remove(&file);
                    incoming.remove(&file); // finished with: it may be offered again
                    queue.push_back(DirectEvent::FileFailed {
                        file,
                        reason: "the peer no longer has the file",
                    });
                    return;
                }
                _ => return,
            };
            match step {
                Ok(p) => {
                    if p.complete {
                        downloads.remove(&file);
                        incoming.remove(&file); // done: the same file may be offered again
                        queue.push_back(DirectEvent::FileComplete { file });
                    } else {
                        let pct = (p.done as u64 * 100 / p.total.max(1) as u64) as u32;
                        if pct != dl.last_pct {
                            dl.last_pct = pct;
                            queue.push_back(DirectEvent::FileProgress {
                                file,
                                done: p.done,
                                total: p.total,
                            });
                        }
                        let wanted = dl.receiver.next_requests(WINDOW);
                        if !wanted.is_empty() {
                            to_send = Some(FileFrame::ChunkRequest {
                                file,
                                indices: wanted,
                            });
                        }
                    }
                }
                Err(e) => {
                    downloads.remove(&file);
                    incoming.remove(&file);
                    queue.push_back(DirectEvent::FileFailed {
                        file,
                        reason: match e {
                            ChatError::FileTransfer(_) | ChatError::MalformedMessage(_) => {
                                "the peer sent data that failed a check"
                            }
                            _ => "could not write the file",
                        },
                    });
                }
            }
        }
        if let Some(f) = to_send {
            let _ = self.send_frame(f);
        }
    }

    fn send_frame(&self, frame: FileFrame) -> Result<()> {
        self.session
            .send(&typed(TYPE_FRAME, &frame.encode()))
            .map(|_| ())
    }
}
