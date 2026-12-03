//! Drawing code: sidebar, chat, wire panel.

use crate::model::*;
use crate::theme::*;
use crate::App;
use eframe::egui::{self, Align, Color32, CornerRadius, Frame, Layout, Margin, Panel, RichText, Sense, Stroke, Ui, vec2};

fn dot(ui: &mut Ui, c: Color32) {
    let (r, _) = ui.allocate_exact_size(vec2(9.0, 9.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, c);
}

fn link_color(s: Link) -> Color32 {
    match s {
        Link::Secure => ACCENT,
        Link::Connecting => WARN,
        Link::Offline => MUTED,
    }
}

fn link_text(s: Link) -> &'static str {
    match s {
        Link::Secure => "secure",
        Link::Connecting => "connecting",
        Link::Offline => "offline",
    }
}

pub fn sidebar(app: &mut App, ui: &mut Ui) {
    Panel::left("sidebar")
        .exact_size(250.0)
        .resizable(false)
        .frame(Frame::new().fill(PANEL).inner_margin(Margin::same(14)).stroke(Stroke::new(1.0, LINE)))
        .show(ui, |ui| {
            ui.label(RichText::new("Symbolon").heading().strong());
            ui.label(RichText::new("end-to-end, no servers").small().color(MUTED));
            ui.add_space(10.0);
            for i in 0..app.chats.len() {
                let sel = i == app.selected;
                let (name, st) = (app.chats[i].peer.clone(), app.chats[i].state);
                let fill = if sel { RAISED } else { Color32::TRANSPARENT };
                let r = Frame::new()
                    .fill(fill)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            dot(ui, link_color(st));
                            ui.label(RichText::new(name).strong());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new(link_text(st)).small().color(MUTED));
                            });
                        });
                    })
                    .response
                    .interact(Sense::click());
                if r.clicked() {
                    app.selected = i;
                }
            }
            ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                ui.checkbox(&mut app.show_wire, "Wire panel");
                ui.add_space(4.0);
                ui.label(RichText::new(&app.my_fp).monospace().small().color(MUTED));
                ui.label(RichText::new("your fingerprint").small().color(MUTED));
                ui.add_space(8.0);
                let new_btn = egui::Button::new(RichText::new("New connection").strong().color(BG)).fill(ACCENT);
                if !app.demo && ui.add_sized([ui.available_width(), 32.0], new_btn).clicked() {
                    app.conn.open = true;
                }
            });
        });
}

pub fn wire_panel(app: &mut App, ui: &mut Ui) {
    Panel::right("wire")
        .default_size(330.0)
        .frame(Frame::new().fill(PANEL).inner_margin(Margin::same(12)).stroke(Stroke::new(1.0, LINE)))
        .show(ui, |ui| {
            ui.label(RichText::new("On the wire").strong());
            ui.label(RichText::new("what the library reports about the link: steps and sequence numbers, never keys or plaintext").small().color(MUTED));
            ui.add_space(6.0);
            egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                for w in app.chats.get(app.selected).map(|c| c.wire.as_slice()).unwrap_or(&[]) {
                    ui.horizontal_wrapped(|ui| {
                        let (arrow, c) = if w.dir == Dir::Out { ("→", ACCENT) } else { ("←", WARN) };
                        ui.label(RichText::new(arrow).color(c).monospace());
                        ui.label(RichText::new(&w.layer).monospace().small().color(MUTED));
                        ui.label(RichText::new(&w.what).small());
                        if let Some(b) = w.bytes {
                            ui.label(RichText::new(human_size(b as u64)).monospace().small().color(MUTED));
                        }
                    });
                }
            });
        });
}

pub fn chat(app: &mut App, ui: &mut Ui) {
    egui::CentralPanel::default().frame(Frame::new().fill(BG)).show(ui, |ui| {
        let sel = app.selected;
        let Some((peer, fp, state)) = app.chats.get(sel).map(|c| (c.peer.clone(), c.fingerprint.clone(), c.state)) else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new(if app.demo { "No conversations yet" } else { "Press New connection to start" }).color(MUTED));
            });
            return;
        };
        Frame::new().inner_margin(Margin::symmetric(18, 12)).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(&peer).heading().strong());
                    ui.label(RichText::new(&fp).monospace().small().color(MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    Frame::new().fill(RAISED).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(10, 4)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            dot(ui, link_color(state));
                            ui.label(RichText::new(link_text(state)).small());
                        });
                    });
                });
            });
        });
        ui.separator();
        Panel::bottom("composer").frame(Frame::new().inner_margin(Margin::symmetric(18, 12))).show(ui, |ui| {
            ui.horizontal(|ui| {
                let w = ui.available_width() - 80.0;
                let r = ui.add_sized(
                    [w, 34.0],
                    egui::TextEdit::singleline(&mut app.draft).hint_text("Message, or drop a file here").margin(Margin::symmetric(10, 8)),
                );
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let send = ui.add_sized([70.0, 34.0], egui::Button::new(RichText::new("Send").strong().color(BG)).fill(ACCENT));
                if (send.clicked() || enter) && !app.demo {
                    app.send_text();
                    r.request_focus();
                }
            });
        });
        // Buttons inside cards only record what was pressed; it is applied
        // after drawing, when the chat list is no longer borrowed.
        let mut acts: Vec<(symbolon::file::FileId, bool)> = Vec::new();
        egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
            ui.add_space(8.0);
            for item in &app.chats[sel].items {
                match item {
                    Item::Note(t) => {
                        ui.vertical_centered(|ui| ui.label(RichText::new(t).small().color(MUTED)));
                    }
                    Item::Text { mine, text, time, status } => bubble(ui, *mine, |ui| {
                        ui.label(text);
                        meta(ui, time, *status);
                    }),
                    Item::File(f) => bubble(ui, f.mine, |ui| {
                        if let Some(accepted) = file_card(ui, f) {
                            if let Some(id) = f.id {
                                acts.push((id, accepted));
                            }
                        }
                    }),
                }
            }
            ui.add_space(8.0);
        });
        for (id, yes) in acts {
            if yes { app.accept(sel, id) } else { app.decline(sel, id) }
        }
    });
}

/// One chat bubble, right-aligned for me, left-aligned for them.
fn bubble(ui: &mut Ui, mine: bool, add: impl FnOnce(&mut Ui)) {
    let layout = if mine { Layout::top_down(Align::Max) } else { Layout::top_down(Align::Min) };
    ui.with_layout(layout, |ui| {
        ui.add_space(2.0);
        Frame::new()
            .fill(if mine { ACCENT_DIM } else { RAISED })
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(12, 8))
            .outer_margin(Margin::symmetric(18, 0))
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(460.0));
                add(ui);
            });
    });
}

fn meta(ui: &mut Ui, time: &str, st: Option<Status>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(time).small().color(MUTED));
        if let Some(s) = st {
            let t = match s {
                Status::Sent => "sent",
                Status::Delivered => "delivered",
                Status::Read => "read",
            };
            ui.label(RichText::new(t).small().color(if s == Status::Read { ACCENT } else { MUTED }));
        }
    });
}

/// Draws a file card. Returns Some(true) for Accept, Some(false) for Decline.
fn file_card(ui: &mut Ui, f: &FileCard) -> Option<bool> {
    let mut act = None;
    ui.set_width(300.0);
    ui.horizontal(|ui| {
        // A small painted page icon: the bundled fonts have no file glyph.
        let (r, _) = ui.allocate_exact_size(vec2(22.0, 28.0), Sense::hover());
        ui.painter().rect_stroke(r, CornerRadius::same(4), Stroke::new(1.5, ACCENT), egui::StrokeKind::Inside);
        for k in 0..3 {
            let y = r.top() + 10.0 + k as f32 * 5.0;
            ui.painter().line_segment([egui::pos2(r.left() + 5.0, y), egui::pos2(r.right() - 5.0, y)], Stroke::new(1.0, ACCENT));
        }
        ui.vertical(|ui| {
            ui.label(RichText::new(&f.name).strong());
            ui.label(RichText::new(human_size(f.size)).small().color(MUTED));
        });
    });
    match f.state {
        FileState::Offered if f.mine => {
            ui.label(RichText::new("offered · sent in chunks once they accept").small().color(MUTED));
        }
        FileState::Offered => {
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(RichText::new("Accept").strong().color(BG)).fill(ACCENT)).clicked() {
                    act = Some(true);
                }
                if ui.button("Decline").clicked() {
                    act = Some(false);
                }
            });
        }
        FileState::Declined => {
            ui.label(RichText::new("declined or withdrawn").small().color(MUTED));
        }
        FileState::Receiving => {
            let p = f.done as f32 / f.size.max(1) as f32;
            // The track would be the same colour as the card, so darken it locally.
            ui.scope(|ui| {
                ui.visuals_mut().extreme_bg_color = BG;
                ui.add(egui::ProgressBar::new(p).desired_width(300.0).fill(ACCENT));
            });
            ui.label(RichText::new(format!("{:.0}% · every chunk verified", p * 100.0)).small().color(MUTED));
        }
        FileState::Done => {
            ui.label(RichText::new("complete · hash verified").small().color(ACCENT));
        }
        FileState::Failed => {
            ui.label(RichText::new("failed").small().color(BAD));
        }
    }
    meta(ui, &f.time, None);
    act
}

/// First screen: unlock the identity file, or create one on first run.
pub fn unlock(app: &mut App, ui: &mut Ui) {
    egui::CentralPanel::default().frame(Frame::new().fill(BG)).show(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.22);
            ui.label(RichText::new("Symbolon").size(30.0).strong());
            ui.label(RichText::new("end-to-end, no servers").color(MUTED));
            ui.add_space(24.0);
            let creating = !app.has_identity_file;
            ui.label(RichText::new(if creating { "Create your identity" } else { "Unlock your identity" }).strong());
            if creating {
                ui.label(RichText::new("Pick a passphrase. It encrypts your key on this machine;\nthere is no recovery if you forget it.").small().color(MUTED));
            }
            ui.add_space(8.0);
            let mut go = false;
            let f = ui.add_sized([300.0, 34.0], egui::TextEdit::singleline(&mut app.unlock.pass).password(true).hint_text("passphrase").margin(Margin::symmetric(10, 8)));
            go |= f.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !creating;
            if creating {
                let f2 = ui.add_sized([300.0, 34.0], egui::TextEdit::singleline(&mut app.unlock.pass2).password(true).hint_text("repeat passphrase").margin(Margin::symmetric(10, 8)));
                go |= f2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            }
            let label = if app.unlock.busy { "Working…" } else if creating { "Create" } else { "Unlock" };
            if ui.add_enabled(!app.unlock.busy, egui::Button::new(RichText::new(label).strong().color(BG)).fill(ACCENT).min_size(vec2(300.0, 34.0))).clicked() {
                go = true;
            }
            if go && !app.unlock.busy {
                app.submit_unlock();
            }
            if !app.unlock.error.is_empty() {
                ui.label(RichText::new(&app.unlock.error).color(BAD));
            }
        });
    });
}

/// The "New connection" dialog.
pub fn new_connection(app: &mut App, ui: &mut Ui) {
    if !app.conn.open {
        return;
    }
    let mut open = true;
    let mut start = false;
    egui::Window::new("New connection")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .open(&mut open)
        .show(ui.ctx(), |ui| {
            ui.set_width(380.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut app.conn.listen, false, "Connect to a peer");
                ui.selectable_value(&mut app.conn.listen, true, "Wait for a peer");
            });
            ui.label(RichText::new("Name").small().color(MUTED));
            ui.add(egui::TextEdit::singleline(&mut app.conn.name).desired_width(f32::INFINITY).hint_text("e.g. Pi"));
            ui.label(RichText::new(if app.conn.listen { "Listen on" } else { "Their address" }).small().color(MUTED));
            ui.add(egui::TextEdit::singleline(&mut app.conn.addr).desired_width(f32::INFINITY).hint_text(if app.conn.listen { "0.0.0.0:7000" } else { "192.168.1.20:7000" }));
            ui.label(RichText::new("Their public key (they send it to you; you pin it)").small().color(MUTED));
            ui.add(egui::TextEdit::singleline(&mut app.conn.peer_key).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace).hint_text("64 hex characters"));
            ui.add_space(4.0);
            ui.label(RichText::new("Your public key (send this to them)").small().color(MUTED));
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}…", &app.my_key[..app.my_key.len().min(24)])).monospace().small());
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(app.my_key.clone());
                }
            });
            if !app.conn.error.is_empty() {
                ui.label(RichText::new(&app.conn.error).color(BAD));
            }
            ui.add_space(4.0);
            if ui.add(egui::Button::new(RichText::new(if app.conn.listen { "Start listening" } else { "Connect" }).strong().color(BG)).fill(ACCENT).min_size(vec2(380.0, 32.0))).clicked() {
                start = true;
            }
        });
    if start {
        app.start_connection();
    } else if !open {
        app.conn = crate::ConnForm::default();
    }
}
