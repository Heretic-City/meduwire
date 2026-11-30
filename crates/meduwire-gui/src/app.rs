use std::sync::{mpsc, Arc};
use eframe::egui;
use meduwire_cli::{ClientEvent, MessengerClient};
use meduwire_crypto::AUTH_TYPE_STARKNET;
use meduwire_storage::Storage;
use tokio::sync::Mutex as TokioMutex;

const DEFAULT_RELAY_URL: &str = "wss://relay.meduwire.com";
const DEFAULT_DB_PATH: &str = "meduwire.db";

#[derive(Debug, Clone, PartialEq)]
pub enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ContactEntry {
    pub display_name: String,
    pub routing_id: [u8; 32],
    pub starknet_address: String,
    pub is_starknet_verified: bool,
    pub unread_count: u32,
}

#[derive(Debug, Clone)]
pub struct MessageEntry {
    pub id: Option<i64>,
    pub sender_name: String,
    pub text: String,
    pub is_outbound: bool,
    pub timestamp_unix: u64,
}

enum UiEvent {
    Status(ConnectionStatus),
    Error(String),
    ClientReady {
        invite_uri: String,
        routing_id_hex: String,
        contacts: Vec<ContactEntry>,
    },
    InboundMessage {
        sender: [u8; 32],
        plaintext: String,
        timestamp: u64,
    },
    ContactAdded(ContactEntry),
    ContactRemoved([u8; 32]),
    MessagesLoaded(Vec<MessageEntry>),
    BackupExported(String),
    LoggedOut,
}

enum BackendCmd {
    LoginExisting {
        relay_url: String,
    },
    InitLocal {
        display_name: String,
        relay_url: String,
    },
    InitStarknet {
        display_name: String,
        relay_url: String,
        address_hex: String,
        sig_hex: Option<String>,
    },
    RestoreBackup {
        backup_blob: String,
        passphrase: String,
        relay_url: String,
    },
    ExportBackup {
        passphrase: String,
    },
    Logout,
    AddContact {
        invite_or_cert: String,
        alias: String,
    },
    RemoveContact([u8; 32]),
    SelectContact([u8; 32]),
    SendMessage {
        recipient: [u8; 32],
        text: String,
    },
    DeleteMessage(i64),
    Reconnect(String),
}

pub struct MeduWireApp {
    rt: tokio::runtime::Runtime,
    cmd_tx: mpsc::Sender<BackendCmd>,
    ui_rx: mpsc::Receiver<UiEvent>,

    // Onboarding / Login state
    onboarded: bool,
    has_saved_account: bool,
    show_starknet_advanced: bool,
    show_restore_backup: bool,
    display_name_input: String,
    starknet_addr_input: String,
    starknet_sig_input: String,
    restore_blob_input: String,
    restore_pass_input: String,
    onboarding_error: Option<String>,

    // Main app state
    relay_url: String,
    invite_uri: String,
    routing_id_hex: String,
    invite_copied: bool,
    contacts: Vec<ContactEntry>,
    selected_contact: Option<usize>,
    messages: Vec<MessageEntry>,
    compose_text: String,
    search_text: String,
    connection_status: ConnectionStatus,
    status_banner: Option<String>,
    burn_on_tap: bool,

    // Modals
    show_add_contact_modal: bool,
    add_contact_input: String,
    add_contact_alias: String,
    add_contact_error: Option<String>,
    show_settings_modal: bool,
    settings_relay_input: String,
    backup_pass_input: String,
    backup_exported_text: Option<String>,
}

/// Format a UNIX timestamp (seconds) strictly in UTC (`YYYY-MM-DD HH:MM:SS UTC`).
fn format_utc_timestamp(unix_secs: u64) -> String {
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01)
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year, m, d, hour, minute, second
    )
}

async fn connect_and_pump(
    mut client: MessengerClient,
    client_arc: Arc<TokioMutex<Option<MessengerClient>>>,
    ui_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
) {
    let invite_uri = client.export_invite_uri();
    let routing_id_hex = hex::encode(client.routing_id());
    let contacts = load_contacts_from_storage(&client.storage);
    let _ = ui_tx.send(UiEvent::ClientReady {
        invite_uri,
        routing_id_hex,
        contacts,
    });
    let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Connecting));
    ctx.request_repaint();

    let ev_rx = client.event_rx.take();
    match client.connect().await {
        Ok(()) => {
            let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Connected));
        }
        Err(e) => {
            let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Disconnected));
            let _ = ui_tx.send(UiEvent::Error(format!("Relay connect failed: {e}")));
        }
    }
    *client_arc.lock().await = Some(client);
    ctx.request_repaint();
    if let Some(rx) = ev_rx {
        forward_client_events(rx, ui_tx, ctx).await;
    }
}

impl MeduWireApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let (cmd_tx, cmd_rx) = mpsc::channel::<BackendCmd>();
        let (ui_tx, ui_rx) = mpsc::channel::<UiEvent>();
        let ctx = cc.egui_ctx.clone();

        let has_saved_account = Storage::open(DEFAULT_DB_PATH)
            .ok()
            .and_then(|s| s.load_local_cert().ok().flatten().map(|_| ()))
            .is_some();

        let onboarded = has_saved_account;

        let bg_handle = rt.handle().clone();
        std::thread::spawn(move || {
            let client_arc: Arc<TokioMutex<Option<MessengerClient>>> =
                Arc::new(TokioMutex::new(None));

            if has_saved_account {
                if let Ok(storage) = Storage::open(DEFAULT_DB_PATH) {
                    if let Ok(client) =
                        MessengerClient::init_local(storage, DEFAULT_RELAY_URL, "Me")
                    {
                        let c_arc = Arc::clone(&client_arc);
                        let u_tx = ui_tx.clone();
                        let e_ctx = ctx.clone();
                        bg_handle.spawn(connect_and_pump(client, c_arc, u_tx, e_ctx));
                    }
                }
            }

            while let Ok(cmd) = cmd_rx.recv() {
                let c_arc = Arc::clone(&client_arc);
                let u_tx = ui_tx.clone();
                let e_ctx = ctx.clone();
                match cmd {
                    BackendCmd::LoginExisting { relay_url } => {
                        bg_handle.spawn(async move {
                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => match MessengerClient::init_local(
                                    storage,
                                    &relay_url,
                                    "Me",
                                ) {
                                    Ok(client) => {
                                        connect_and_pump(client, c_arc, u_tx, e_ctx).await;
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                        e_ctx.request_repaint();
                                    }
                                },
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                    e_ctx.request_repaint();
                                }
                            }
                        });
                    }
                    BackendCmd::InitLocal {
                        display_name,
                        relay_url,
                    } => {
                        bg_handle.spawn(async move {
                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => match MessengerClient::init_local(
                                    storage,
                                    &relay_url,
                                    &display_name,
                                ) {
                                    Ok(client) => {
                                        connect_and_pump(client, c_arc, u_tx, e_ctx).await;
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                        e_ctx.request_repaint();
                                    }
                                },
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                    e_ctx.request_repaint();
                                }
                            }
                        });
                    }
                    BackendCmd::InitStarknet {
                        display_name,
                        relay_url,
                        address_hex,
                        sig_hex,
                    } => {
                        bg_handle.spawn(async move {
                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => match MessengerClient::init_starknet(
                                    storage,
                                    &relay_url,
                                    &display_name,
                                    &address_hex,
                                    sig_hex.as_deref(),
                                ) {
                                    Ok(client) => {
                                        connect_and_pump(client, c_arc, u_tx, e_ctx).await;
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                        e_ctx.request_repaint();
                                    }
                                },
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                    e_ctx.request_repaint();
                                }
                            }
                        });
                    }
                    BackendCmd::RestoreBackup {
                        backup_blob,
                        passphrase,
                        relay_url,
                    } => {
                        bg_handle.spawn(async move {
                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => {
                                    if let Err(e) =
                                        storage.import_identity_backup(&backup_blob, &passphrase)
                                    {
                                        let _ = u_tx.send(UiEvent::Error(format!(
                                            "Restore failed: {e}"
                                        )));
                                        e_ctx.request_repaint();
                                        return;
                                    }
                                    match MessengerClient::init_local(storage, &relay_url, "Me") {
                                        Ok(client) => {
                                            connect_and_pump(client, c_arc, u_tx, e_ctx).await;
                                        }
                                        Err(e) => {
                                            let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                            e_ctx.request_repaint();
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                    e_ctx.request_repaint();
                                }
                            }
                        });
                    }
                    BackendCmd::ExportBackup { passphrase } => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                match client.storage.export_identity_backup(&passphrase) {
                                    Ok(blob) => {
                                        let _ = u_tx.send(UiEvent::BackupExported(blob));
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(format!(
                                            "Backup failed: {e}"
                                        )));
                                    }
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::Logout => {
                        bg_handle.spawn(async move {
                            let mut guard = c_arc.lock().await;
                            if let Some(mut client) = guard.take() {
                                client.disconnect();
                            }
                            let _ = u_tx.send(UiEvent::Status(ConnectionStatus::Disconnected));
                            let _ = u_tx.send(UiEvent::LoggedOut);
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::AddContact {
                        invite_or_cert,
                        alias,
                    } => {
                        bg_handle.spawn(async move {
                            let mut guard = c_arc.lock().await;
                            if let Some(client) = guard.as_mut() {
                                match client.add_contact_from_invite(&invite_or_cert, &alias) {
                                    Ok(row) => {
                                        let is_sn = client
                                            .storage
                                            .load_peer_cert(&row.routing_id)
                                            .ok()
                                            .flatten()
                                            .map(|c| c.auth_type == AUTH_TYPE_STARKNET)
                                            .unwrap_or(false);
                                        let _ = u_tx.send(UiEvent::ContactAdded(ContactEntry {
                                            display_name: row.display_name,
                                            routing_id: row.routing_id,
                                            starknet_address: row.starknet_address,
                                            is_starknet_verified: is_sn,
                                            unread_count: 0,
                                        }));
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(format!(
                                            "Add contact failed: {e}"
                                        )));
                                    }
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::RemoveContact(rid) => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                if let Err(e) = client.storage.delete_contact(&rid) {
                                    let _ = u_tx.send(UiEvent::Error(format!(
                                        "Remove contact failed: {e}"
                                    )));
                                } else {
                                    let _ = u_tx.send(UiEvent::ContactRemoved(rid));
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::SelectContact(rid) => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                load_and_send_messages(client, &rid, &u_tx, &e_ctx);
                            }
                        });
                    }
                    BackendCmd::SendMessage { recipient, text } => {
                        bg_handle.spawn(async move {
                            let mut guard = c_arc.lock().await;
                            if let Some(client) = guard.as_mut() {
                                if let Err(e) = client.send_msg(&recipient, &text).await {
                                    let _ = u_tx.send(UiEvent::Error(format!("Send failed: {e}")));
                                    e_ctx.request_repaint();
                                } else {
                                    load_and_send_messages(client, &recipient, &u_tx, &e_ctx);
                                }
                            }
                        });
                    }
                    BackendCmd::DeleteMessage(msg_id) => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                let _ = client.storage.delete_message(msg_id);
                            }
                        });
                    }
                    BackendCmd::Reconnect(new_url) => {
                        bg_handle.spawn(async move {
                            let mut guard = c_arc.lock().await;
                            if let Some(client) = guard.as_mut() {
                                client.disconnect();
                                client.relay_url = new_url;
                                let _ = u_tx.send(UiEvent::Status(ConnectionStatus::Connecting));
                                e_ctx.request_repaint();
                                match client.connect().await {
                                    Ok(()) => {
                                        let _ = u_tx.send(UiEvent::Status(
                                            ConnectionStatus::Connected,
                                        ));
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Status(
                                            ConnectionStatus::Disconnected,
                                        ));
                                        let _ = u_tx.send(UiEvent::Error(format!(
                                            "Reconnect failed: {e}"
                                        )));
                                    }
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                }
            }
        });

        Self {
            rt,
            cmd_tx,
            ui_rx,
            onboarded,
            has_saved_account,
            show_starknet_advanced: false,
            show_restore_backup: false,
            display_name_input: String::new(),
            starknet_addr_input: String::new(),
            starknet_sig_input: String::new(),
            restore_blob_input: String::new(),
            restore_pass_input: String::new(),
            onboarding_error: None,
            relay_url: DEFAULT_RELAY_URL.to_string(),
            invite_uri: String::new(),
            routing_id_hex: String::new(),
            invite_copied: false,
            contacts: Vec::new(),
            selected_contact: None,
            messages: Vec::new(),
            compose_text: String::new(),
            search_text: String::new(),
            connection_status: ConnectionStatus::Disconnected,
            status_banner: None,
            burn_on_tap: false,
            show_add_contact_modal: false,
            add_contact_input: String::new(),
            add_contact_alias: String::new(),
            add_contact_error: None,
            show_settings_modal: false,
            settings_relay_input: DEFAULT_RELAY_URL.to_string(),
            backup_pass_input: String::new(),
            backup_exported_text: None,
        }
    }

    fn drain_ui_events(&mut self) {
        while let Ok(ev) = self.ui_rx.try_recv() {
            match ev {
                UiEvent::Status(st) => {
                    self.connection_status = st;
                }
                UiEvent::Error(msg) => {
                    self.status_banner = Some(msg.clone());
                    self.onboarding_error = Some(msg);
                }
                UiEvent::ClientReady {
                    invite_uri,
                    routing_id_hex,
                    contacts,
                } => {
                    self.onboarded = true;
                    self.has_saved_account = true;
                    self.invite_uri = invite_uri;
                    self.routing_id_hex = routing_id_hex;
                    self.contacts = contacts;
                    self.onboarding_error = None;
                    self.status_banner = None;
                }
                UiEvent::InboundMessage {
                    sender,
                    plaintext,
                    timestamp,
                } => {
                    if let Some(idx) = self.contacts.iter().position(|c| c.routing_id == sender) {
                        if self.selected_contact == Some(idx) {
                            let _ = self.cmd_tx.send(BackendCmd::SelectContact(sender));
                        } else {
                            self.contacts[idx].unread_count += 1;
                        }
                    } else {
                        let sender_hex = hex::encode(sender);
                        self.contacts.push(ContactEntry {
                            display_name: format!("Peer {}", &sender_hex[..8]),
                            routing_id: sender,
                            starknet_address: String::new(),
                            is_starknet_verified: false,
                            unread_count: 1,
                        });
                        let _ = plaintext;
                        let _ = timestamp;
                    }
                }
                UiEvent::ContactAdded(entry) => {
                    if !self.contacts.iter().any(|c| c.routing_id == entry.routing_id) {
                        self.contacts.push(entry);
                    }
                    self.show_add_contact_modal = false;
                }
                UiEvent::ContactRemoved(rid) => {
                    if let Some(idx) = self.contacts.iter().position(|c| c.routing_id == rid) {
                        self.contacts.remove(idx);
                        if self.selected_contact == Some(idx) {
                            self.selected_contact = None;
                            self.messages.clear();
                        } else if let Some(sel) = self.selected_contact {
                            if sel > idx {
                                self.selected_contact = Some(sel - 1);
                            }
                        }
                    }
                }
                UiEvent::MessagesLoaded(msgs) => {
                    self.messages = msgs;
                }
                UiEvent::BackupExported(blob) => {
                    self.backup_exported_text = Some(blob);
                }
                UiEvent::LoggedOut => {
                    self.onboarded = false;
                    self.selected_contact = None;
                    self.contacts.clear();
                    self.messages.clear();
                    self.invite_uri.clear();
                    self.routing_id_hex.clear();
                    self.show_settings_modal = false;
                    self.backup_exported_text = None;
                }
            }
        }
    }

    fn render_onboarding(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(50.0);
                ui.label(egui::RichText::new("MeduWire").size(34.0).strong());
                ui.label(
                    egui::RichText::new("by Heretic City")
                        .size(14.0)
                        .color(ui.visuals().weak_text_color()),
                );
                ui.add_space(24.0);

                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(20.0))
                    .show(ui, |ui| {
                        ui.set_max_width(420.0);

                        if self.has_saved_account {
                            if ui
                                .add_sized(
                                    [380.0, 36.0],
                                    egui::Button::new(
                                        egui::RichText::new("Log Back In (Saved Account)")
                                            .size(15.0)
                                            .strong(),
                                    ),
                                )
                                .clicked()
                            {
                                self.onboarding_error = None;
                                let _ = self.cmd_tx.send(BackendCmd::LoginExisting {
                                    relay_url: self.relay_url.clone(),
                                });
                            }
                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(8.0);
                        }

                        ui.label("Display Name");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.display_name_input)
                                .hint_text("e.g. Alice")
                                .desired_width(380.0),
                        );
                        ui.add_space(12.0);

                        if ui
                            .add_sized(
                                [380.0, 36.0],
                                egui::Button::new(
                                    egui::RichText::new("Create Account").size(15.0).strong(),
                                ),
                            )
                            .clicked()
                        {
                            let name = if self.display_name_input.trim().is_empty() {
                                "Anon".to_string()
                            } else {
                                self.display_name_input.trim().to_string()
                            };
                            self.onboarding_error = None;
                            let _ = self.cmd_tx.send(BackendCmd::InitLocal {
                                display_name: name,
                                relay_url: self.relay_url.clone(),
                            });
                        }

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.small_button("Restore from Backup").clicked() {
                                self.show_restore_backup = !self.show_restore_backup;
                            }
                            if ui
                                .small_button("Advanced: Connect Starknet Account")
                                .clicked()
                            {
                                self.show_starknet_advanced = !self.show_starknet_advanced;
                            }
                        });

                        if self.show_restore_backup {
                            ui.separator();
                            ui.label("Encrypted Backup (meduwire-backup-v1:...)");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.restore_blob_input)
                                    .hint_text("meduwire-backup-v1:...")
                                    .desired_width(380.0),
                            );
                            ui.add_space(4.0);
                            ui.label("Backup Passphrase");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.restore_pass_input)
                                    .password(true)
                                    .desired_width(380.0),
                            );
                            ui.add_space(6.0);
                            if ui.button("Restore & Log In").clicked() {
                                let _ = self.cmd_tx.send(BackendCmd::RestoreBackup {
                                    backup_blob: self.restore_blob_input.trim().to_string(),
                                    passphrase: self.restore_pass_input.clone(),
                                    relay_url: self.relay_url.clone(),
                                });
                            }
                        }

                        if self.show_starknet_advanced {
                            ui.separator();
                            ui.label("Starknet Mainnet Address (0x...)");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.starknet_addr_input)
                                    .hint_text("0x04...")
                                    .desired_width(380.0),
                            );
                            ui.add_space(6.0);
                            ui.label("SNIP-12 Signature (comma-separated felts, optional)");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.starknet_sig_input)
                                    .hint_text("0x...,0x...")
                                    .desired_width(380.0),
                            );
                            ui.add_space(8.0);
                            if ui.button("Connect Starknet Account").clicked() {
                                let name = if self.display_name_input.trim().is_empty() {
                                    "StarknetUser".to_string()
                                } else {
                                    self.display_name_input.trim().to_string()
                                };
                                let sig = if self.starknet_sig_input.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.starknet_sig_input.trim().to_string())
                                };
                                let _ = self.cmd_tx.send(BackendCmd::InitStarknet {
                                    display_name: name,
                                    relay_url: self.relay_url.clone(),
                                    address_hex: self.starknet_addr_input.trim().to_string(),
                                    sig_hex: sig,
                                });
                            }
                        }

                        if let Some(err) = &self.onboarding_error {
                            ui.add_space(8.0);
                            ui.label(egui::RichText::new(err).color(egui::Color32::RED));
                        }
                    });
            });
        });
    }

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("contacts_panel")
            .default_width(275.0)
            .min_width(220.0)
            .max_width(360.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(egui::RichText::new("MeduWire").heading().strong());
                        ui.label(egui::RichText::new("by Heretic City").small().weak());
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (color, label) = match self.connection_status {
                            ConnectionStatus::Connected => {
                                (egui::Color32::from_rgb(50, 205, 50), "Online")
                            }
                            ConnectionStatus::Connecting => {
                                (egui::Color32::from_rgb(235, 180, 40), "Connecting")
                            }
                            ConnectionStatus::Disconnected => {
                                (egui::Color32::from_rgb(220, 60, 60), "Offline")
                            }
                        };
                        ui.label(egui::RichText::new(format!("● {label}")).small().color(color));
                    });
                });

                ui.add_space(4.0);
                if !self.invite_uri.is_empty() {
                    let btn_label = if self.invite_copied {
                        "✓ Invite Link Copied"
                    } else {
                        "Copy Invite Link"
                    };
                    if ui
                        .add_sized([ui.available_width(), 26.0], egui::Button::new(btn_label))
                        .clicked()
                    {
                        ui.output_mut(|o| o.copied_text = self.invite_uri.clone());
                        self.invite_copied = true;
                    }
                }
                ui.separator();

                ui.add(
                    egui::TextEdit::singleline(&mut self.search_text)
                        .hint_text("Search contacts...")
                        .desired_width(f32::INFINITY),
                );
                ui.separator();

                let mut newly_selected: Option<usize> = None;
                let mut remove_rid: Option<[u8; 32]> = None;

                egui::ScrollArea::vertical()
                    .id_source("contact_scroll")
                    .max_height(ui.available_height() - 48.0)
                    .show(ui, |ui| {
                        let search_lower = self.search_text.to_lowercase();
                        for (idx, contact) in self.contacts.iter().enumerate() {
                            if !search_lower.is_empty()
                                && !contact.display_name.to_lowercase().contains(&search_lower)
                            {
                                continue;
                            }
                            let is_selected = self.selected_contact == Some(idx);
                            let frame = if is_selected {
                                egui::Frame::none()
                                    .fill(ui.visuals().selection.bg_fill)
                                    .inner_margin(egui::Margin::symmetric(6.0, 4.0))
                            } else {
                                egui::Frame::none()
                                    .fill(egui::Color32::TRANSPARENT)
                                    .inner_margin(egui::Margin::symmetric(6.0, 4.0))
                            };
                            frame.show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        let label = egui::Label::new(
                                            egui::RichText::new(&contact.display_name).strong(),
                                        )
                                        .sense(egui::Sense::click());
                                        if ui.add(label).clicked() {
                                            newly_selected = Some(idx);
                                        }
                                        let badge = if contact.is_starknet_verified {
                                            "Starknet Verified"
                                        } else {
                                            "Local Account"
                                        };
                                        ui.label(egui::RichText::new(badge).small().weak());
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .small_button("✕")
                                                .on_hover_text("Remove contact")
                                                .clicked()
                                            {
                                                remove_rid = Some(contact.routing_id);
                                            }
                                            if contact.unread_count > 0 {
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{}",
                                                        contact.unread_count
                                                    ))
                                                    .small()
                                                    .color(egui::Color32::WHITE)
                                                    .background_color(egui::Color32::from_rgb(
                                                        220, 50, 50,
                                                    )),
                                                );
                                            }
                                        },
                                    );
                                });
                            });
                        }
                    });

                if let Some(rid) = remove_rid {
                    let _ = self.cmd_tx.send(BackendCmd::RemoveContact(rid));
                } else if let Some(idx) = newly_selected {
                    self.selected_contact = Some(idx);
                    self.contacts[idx].unread_count = 0;
                    self.messages.clear();
                    let rid = self.contacts[idx].routing_id;
                    let _ = self.cmd_tx.send(BackendCmd::SelectContact(rid));
                }

                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("＋ Add Contact").clicked() {
                        self.show_add_contact_modal = true;
                        self.add_contact_input.clear();
                        self.add_contact_alias.clear();
                        self.add_contact_error = None;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("⚙ Settings").clicked() {
                            self.settings_relay_input = self.relay_url.clone();
                            self.backup_exported_text = None;
                            self.show_settings_modal = true;
                        }
                    });
                });
            });
    }

    fn render_chat_pane(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(banner) = &self.status_banner {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(banner)
                            .small()
                            .color(egui::Color32::from_rgb(235, 180, 40)),
                    );
                });
                ui.separator();
            }

            match self.selected_contact {
                None => {
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            egui::RichText::new(
                                "Select a contact or copy your Invite Link to start chatting",
                            )
                            .color(ui.visuals().weak_text_color())
                            .size(16.0),
                        );
                    });
                }
                Some(idx) => {
                    let contact = self.contacts[idx].clone();
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(egui::RichText::new(&contact.display_name).heading().strong());
                            let badge = if contact.is_starknet_verified {
                                "Starknet Verified"
                            } else {
                                "Local Account"
                            };
                            ui.label(egui::RichText::new(badge).small().weak());
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.checkbox(&mut self.burn_on_tap, "Burn on Tap")
                                .on_hover_text("When enabled, clicking a message deletes it locally");
                        });
                    });
                    ui.separator();

                    let available = ui.available_size();
                    let input_height = 42.0;
                    let scroll_height = (available.y - input_height - 16.0).max(80.0);

                    let mut burned_idx: Option<usize> = None;

                    egui::ScrollArea::vertical()
                        .id_source("msg_scroll")
                        .max_height(scroll_height)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            ui.set_min_width(available.x);
                            for (m_idx, msg) in self.messages.iter().enumerate() {
                                let bubble_color = if msg.is_outbound {
                                    egui::Color32::from_rgb(0, 102, 204)
                                } else {
                                    ui.visuals().extreme_bg_color
                                };
                                let text_color = if msg.is_outbound {
                                    egui::Color32::WHITE
                                } else {
                                    ui.visuals().text_color()
                                };
                                let layout = if msg.is_outbound {
                                    egui::Layout::right_to_left(egui::Align::Min)
                                } else {
                                    egui::Layout::left_to_right(egui::Align::Min)
                                };
                                ui.with_layout(layout, |ui| {
                                    let resp = egui::Frame::none()
                                        .fill(bubble_color)
                                        .rounding(egui::Rounding::same(8.0))
                                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                                        .show(ui, |ui| {
                                            ui.set_max_width(available.x * 0.65);
                                            ui.vertical(|ui| {
                                                let ts = format_utc_timestamp(msg.timestamp_unix);
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{}  ·  {}",
                                                        msg.sender_name, ts
                                                    ))
                                                    .small()
                                                    .color(text_color.linear_multiply(0.75)),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&msg.text).color(text_color),
                                                );
                                            });
                                        })
                                        .response
                                        .interact(egui::Sense::click());
                                    if self.burn_on_tap && resp.clicked() {
                                        burned_idx = Some(m_idx);
                                    }
                                });
                                ui.add_space(4.0);
                            }
                        });

                    if let Some(m_idx) = burned_idx {
                        let removed = self.messages.remove(m_idx);
                        if let Some(db_id) = removed.id {
                            let _ = self.cmd_tx.send(BackendCmd::DeleteMessage(db_id));
                        }
                    }

                    ui.separator();
                    ui.horizontal(|ui| {
                        let text_width = (ui.available_width() - 75.0).max(100.0);
                        ui.add_sized(
                            [text_width, input_height],
                            egui::TextEdit::multiline(&mut self.compose_text)
                                .hint_text("Type an encrypted message..."),
                        );
                        let can_send = !self.compose_text.trim().is_empty()
                            && self.connection_status == ConnectionStatus::Connected;
                        if ui
                            .add_enabled(
                                can_send,
                                egui::Button::new("Send").min_size(egui::vec2(64.0, input_height)),
                            )
                            .clicked()
                        {
                            let body = self.compose_text.trim().to_string();
                            self.compose_text.clear();
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            self.messages.push(MessageEntry {
                                id: None,
                                sender_name: "You".to_string(),
                                text: body.clone(),
                                is_outbound: true,
                                timestamp_unix: now,
                            });
                            let _ = self.cmd_tx.send(BackendCmd::SendMessage {
                                recipient: contact.routing_id,
                                text: body,
                            });
                        }
                    });
                }
            }
        });
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        if self.show_add_contact_modal {
            egui::Window::new("Add Contact")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(360.0);
                    ui.label("Alias:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.add_contact_alias)
                            .hint_text("e.g. Bob")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                    ui.label("Paste invite link (meduwire://add/...) or cert:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.add_contact_input)
                            .hint_text("meduwire://add/...")
                            .desired_width(f32::INFINITY),
                    );
                    if let Some(err) = &self.add_contact_error {
                        ui.label(egui::RichText::new(err).small().color(egui::Color32::RED));
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Add").clicked() {
                            let input = self.add_contact_input.trim().to_string();
                            if input.is_empty() {
                                self.add_contact_error = Some("Invite link cannot be empty".into());
                            } else {
                                let _ = self.cmd_tx.send(BackendCmd::AddContact {
                                    invite_or_cert: input,
                                    alias: self.add_contact_alias.clone(),
                                });
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.show_add_contact_modal = false;
                        }
                    });
                });
        }

        if self.show_settings_modal {
            egui::Window::new("Settings & Account")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(380.0);
                    ui.label("Relay URL:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_relay_input)
                            .desired_width(f32::INFINITY),
                    );
                    if !self.routing_id_hex.is_empty() {
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Routing ID: {}...",
                                &self.routing_id_hex[..16.min(self.routing_id_hex.len())]
                            ))
                            .small()
                            .weak(),
                        );
                    }
                    ui.add_space(6.0);
                    if ui.button("Save Relay & Reconnect").clicked() {
                        let new_url = self.settings_relay_input.trim().to_string();
                        if !new_url.is_empty() {
                            self.relay_url = new_url.clone();
                            let _ = self.cmd_tx.send(BackendCmd::Reconnect(new_url));
                        }
                        self.show_settings_modal = false;
                    }

                    ui.separator();
                    ui.label(egui::RichText::new("Encrypted Identity Backup").strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut self.backup_pass_input)
                            .password(true)
                            .hint_text("Enter backup passphrase...")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(4.0);
                    if ui.button("Export Encrypted Backup").clicked() {
                        let _ = self.cmd_tx.send(BackendCmd::ExportBackup {
                            passphrase: self.backup_pass_input.clone(),
                        });
                    }
                    if let Some(blob) = &self.backup_exported_text {
                        if ui.button("Copy Backup Blob to Clipboard").clicked() {
                            ui.output_mut(|o| o.copied_text = blob.clone());
                        }
                    }

                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui
                            .button(egui::RichText::new("Log Out").color(egui::Color32::RED))
                            .clicked()
                        {
                            let _ = self.cmd_tx.send(BackendCmd::Logout);
                        }
                        if ui.button("Close").clicked() {
                            self.show_settings_modal = false;
                        }
                    });
                });
        }
    }
}

impl eframe::App for MeduWireApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_ui_events();
        let _ = &self.rt;

        if !self.onboarded {
            self.render_onboarding(ctx);
        } else {
            self.render_sidebar(ctx);
            self.render_chat_pane(ctx);
            self.render_modals(ctx);
        }
    }
}

fn load_and_send_messages(
    client: &MessengerClient,
    rid: &[u8; 32],
    ui_tx: &mpsc::Sender<UiEvent>,
    ctx: &egui::Context,
) {
    if let Ok(rows) = client.storage.load_messages(rid, 200) {
        let peer_name = client
            .storage
            .get_contact_by_routing_id(rid)
            .ok()
            .flatten()
            .map(|c| c.display_name)
            .unwrap_or_else(|| "Peer".to_string());
        let entries = rows
            .into_iter()
            .map(|m| MessageEntry {
                id: Some(m.id),
                sender_name: if m.direction == "sent" {
                    "You".to_string()
                } else {
                    peer_name.clone()
                },
                text: m.plaintext,
                is_outbound: m.direction == "sent",
                timestamp_unix: m.timestamp,
            })
            .collect();
        let _ = ui_tx.send(UiEvent::MessagesLoaded(entries));
        ctx.request_repaint();
    }
}

fn load_contacts_from_storage(storage: &Storage) -> Vec<ContactEntry> {
    let rows = storage.list_contacts().unwrap_or_default();
    rows.into_iter()
        .map(|r| {
            let is_sn = storage
                .load_peer_cert(&r.routing_id)
                .ok()
                .flatten()
                .map(|c| c.auth_type == AUTH_TYPE_STARKNET)
                .unwrap_or(false);
            ContactEntry {
                display_name: r.display_name,
                routing_id: r.routing_id,
                starknet_address: r.starknet_address,
                is_starknet_verified: is_sn,
                unread_count: 0,
            }
        })
        .collect()
}

async fn forward_client_events(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<ClientEvent>,
    ui_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
) {
    while let Some(ev) = rx.recv().await {
        match ev {
            ClientEvent::Connected => {
                let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Connected));
            }
            ClientEvent::Disconnected(reason) => {
                let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Disconnected));
                let _ = ui_tx.send(UiEvent::Error(format!("Disconnected: {reason}")));
            }
            ClientEvent::MessageReceived {
                sender,
                plaintext,
                timestamp,
                ..
            } => {
                let _ = ui_tx.send(UiEvent::InboundMessage {
                    sender,
                    plaintext,
                    timestamp,
                });
            }
            _ => {}
        }
        ctx.request_repaint();
    }
}
