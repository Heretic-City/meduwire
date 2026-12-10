use std::sync::{mpsc, Arc};
use eframe::egui;
use meduwire_cli::{
    check_for_updates, ClientEvent, MessengerClient, UpdateCheckResult, DEFAULT_MANIFEST_URL,
};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarTab {
    Contacts,
    Rooms,
    Embedded,
}

#[derive(Debug, Clone)]
pub struct RoomEntry {
    pub room_id: [u8; 32],
    pub name: String,
    pub tier: String,
    pub my_role: String,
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
    ContactBlocked([u8; 32]),
    BlockedContactsLoaded(Vec<ContactEntry>),
    ContactUnblocked(ContactEntry),
    DeliveryBlocked([u8; 32]),
    AcceptUnknownLoaded(bool),
    MessagesLoaded(Vec<MessageEntry>),
    BackupExported(String),
    UpdateStatus(String),
    RoomsLoaded(Vec<RoomEntry>),
    RoomAdded(RoomEntry),
    RoomRemoved([u8; 32]),
    RoomMessagesLoaded(Vec<MessageEntry>),
    InboundRoomMessage {
        room_id: [u8; 32],
        sender: [u8; 32],
        sender_alias: Option<String>,
        sender_source: Option<String>,
        plaintext: String,
        timestamp: u64,
    },
    HostedRoomsLoaded(Vec<meduwire_crypto::RoomDirectoryEntry>),
    DisplayNameLoaded(String),
    MediaDecrypted {
        sha256: String,
        path: std::path::PathBuf,
    },
    MediaDownloadFailed {
        sha256: String,
        error: String,
    },
    MediaSent {
        target: [u8; 32],
        is_room: bool,
        wire_text: String,
        filename: String,
    },
    ThornKeyBalancesLoaded {
        address: String,
        balances: Vec<(String, String)>,
    },
    ThornKeySignedIn {
        address: String,
    },
    ThornKeyStatusLoaded {
        url: String,
        token: String,
        has_vault: bool,
        unlocked: bool,
        deployed: bool,
        address: Option<String>,
    },
    ThornKeyDeployed {
        address: String,
        tx_hash: String,
    },
    ThornKeyLocked,
    ThornKeyBackupExported(String),
    ProStatusLoaded {
        active: bool,
        plan: String,
    },
    OpenExternalUrl(String),
    SweepstakesStatusLoaded(meduwire_coating_sweepstakes::SweepstakesStatus),
    SweepstakesPurchased(String),
    SettingsRestored(meduwire_storage::BackupUiSettings),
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
        ui_settings: meduwire_storage::BackupUiSettings,
    },
    Logout,
    AddContact {
        invite_or_cert: String,
        alias: String,
    },
    RemoveContact([u8; 32]),
    SaveUnknownContact {
        routing_id: [u8; 32],
        alias: String,
    },
    BlockContact([u8; 32]),
    UnblockContact([u8; 32]),
    SetAcceptUnknown(bool),
    SetRememberMe(bool),
    SetDisplayName(String),
    SendEncryptedFile {
        target: [u8; 32],
        is_room: bool,
        file_path: String,
        gateway_url: Option<String>,
        put_url: String,
        get_url: String,
    },
    DownloadMedia(meduwire_crypto::MediaEnvelope),
    SelectContact([u8; 32]),
    SendMessage {
        recipient: [u8; 32],
        text: String,
    },
    DeleteMessage(i64),
    CreateOrJoinRoom {
        name: String,
        tier: meduwire_crypto::RoomTier,
        contract_hex: String,
        existing_room_id_hex: String,
        hosted: bool,
    },
    ListHostedRooms,
    SelectRoom([u8; 32]),
    SendRoomMessage {
        room_id: [u8; 32],
        text: String,
    },
    LeaveRoom([u8; 32]),
    CheckUpdates,
    Reconnect(String),
    ThornKeyFetchBalances {
        url: String,
        token: String,
    },
    ThornKeyEnsureDaemon {
        url: String,
        token: String,
    },
    ThornKeyCreateOrImport {
        url: String,
        token: String,
        passphrase: String,
        private_key: Option<String>,
        auto_sign_in: Option<(String, String)>,
    },
    ThornKeyUnlock {
        url: String,
        token: String,
        passphrase: String,
        auto_sign_in: Option<(String, String)>,
    },
    ThornKeyLock {
        url: String,
        token: String,
    },
    ThornKeyExportBackup {
        url: String,
        token: String,
        backup_passphrase: String,
    },
    ThornKeyDeployAccount {
        url: String,
        token: String,
    },
    CheckProStatus {
        billing_url: String,
        routing_id_hex: String,
    },
    UpgradeToPro {
        billing_url: String,
        routing_id_hex: String,
    },
    OpenBillingPortal {
        billing_url: String,
        routing_id_hex: String,
    },
    FetchSweepstakesStatus {
        sweepstakes_contract: String,
        game_contract: String,
        player_address: String,
    },
    BuySweepstakesLots {
        url: String,
        token: String,
        sweepstakes_contract: String,
        game_contract: String,
        player_address: String,
        count: u64,
    },
    ThornKeyConnect {
        url: String,
        token: String,
        relay_url: String,
        display_name: String,
    },
}

pub struct MeduWireApp {
    rt: tokio::runtime::Runtime,
    cmd_tx: mpsc::Sender<BackendCmd>,
    ui_rx: mpsc::Receiver<UiEvent>,

    // Onboarding / Login state
    onboarded: bool,
    has_saved_account: bool,
    remember_me: bool,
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
    invite_copied_at: Option<std::time::Instant>,
    contacts: Vec<ContactEntry>,
    blocked_contacts: Vec<ContactEntry>,
    selected_contact: Option<usize>,
    rooms: Vec<RoomEntry>,
    selected_room: Option<usize>,
    messages: Vec<MessageEntry>,
    compose_text: String,
    search_text: String,
    connection_status: ConnectionStatus,
    status_banner: Option<String>,
    burn_on_tap: bool,
    accept_unknown: bool,
    unknown_alias_input: String,
    font_scale: f32,

    // Modals
    show_add_contact_modal: bool,
    add_contact_input: String,
    add_contact_alias: String,
    add_contact_error: Option<String>,
    show_settings_modal: bool,
    settings_relay_input: String,
    backup_pass_input: String,
    backup_exported_text: Option<String>,
    update_status_text: Option<String>,
    show_room_modal: bool,
    room_name_input: String,
    room_id_input: String,
    room_tier_idx: usize,
    room_contract_input: String,
    room_hosted_input: bool,
    hosted_rooms: Vec<meduwire_crypto::RoomDirectoryEntry>,
    sidebar_tab: SidebarTab,
    last_embedded_refresh: Option<std::time::Instant>,
    show_file_modal: bool,
    file_path_input: String,
    file_put_url_input: String,
    file_get_url_input: String,
    media_gateway_input: String,
    use_manual_r2_urls: bool,
    file_error: Option<String>,
    settings_name_input: String,
    thornkey_url_input: String,
    thornkey_token_input: String,
    thornkey_address: Option<String>,
    thornkey_balances: Vec<(String, String)>,
    show_thornkey_panel: bool,
    show_onboarding_thornkey: bool,
    show_thornkey_advanced: bool,
    thornkey_daemon_starting: bool,
    thornkey_daemon_ready: bool,
    thornkey_has_vault: bool,
    thornkey_unlocked: bool,
    thornkey_deployed: bool,
    thornkey_deploying: bool,
    thornkey_pass_input: String,
    thornkey_import_pk_input: String,
    thornkey_import_mode: bool,
    thornkey_backup_pass_input: String,
    thornkey_backup_exported: Option<String>,
    thornkey_error: Option<String>,
    thornkey_child: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
    downloaded_media: std::collections::HashMap<String, std::path::PathBuf>,
    downloading_media: std::collections::HashSet<String>,
    media_errors: std::collections::HashMap<String, String>,
    image_textures: std::collections::HashMap<String, Option<egui::TextureHandle>>,
    pro_active: bool,
    pro_plan: String,
    billing_url_input: String,
    sweepstakes_contract_input: String,
    gos_contract_input: String,
    show_sweepstakes_contracts: bool,
    sweepstakes_status: Option<meduwire_coating_sweepstakes::SweepstakesStatus>,
    web3_coatings_enabled: bool,
}

fn default_downloads_dir() -> std::path::PathBuf {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    if let Some(h) = home {
        let dir = std::path::PathBuf::from(h).join("Downloads").join("MeduWire");
        if std::fs::create_dir_all(&dir).is_ok() {
            return dir;
        }
    }
    let fallback = std::path::PathBuf::from("downloads");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

fn open_path_in_os(path: &std::path::Path, reveal_folder: bool) {
    #[cfg(target_os = "windows")]
    {
        if reveal_folder {
            let _ = std::process::Command::new("explorer")
                .arg(format!("/select,{}", path.display()))
                .spawn();
        } else {
            let _ = std::process::Command::new("cmd")
                .args(["/C", "start", "", &path.to_string_lossy()])
                .spawn();
        }
    }
    #[cfg(target_os = "macos")]
    {
        if reveal_folder {
            let _ = std::process::Command::new("open").arg("-R").arg(path).spawn();
        } else {
            let _ = std::process::Command::new("open").arg(path).spawn();
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let target = if reveal_folder {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}

#[allow(clippy::too_many_arguments)]
fn render_media_attachment(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    env: meduwire_crypto::MediaEnvelope,
    text_color: egui::Color32,
    downloaded_media: &std::collections::HashMap<String, std::path::PathBuf>,
    downloading_media: &mut std::collections::HashSet<String>,
    media_errors: &mut std::collections::HashMap<String, String>,
    image_textures: &mut std::collections::HashMap<String, Option<egui::TextureHandle>>,
    cmd_tx: &mpsc::Sender<BackendCmd>,
    status_banner: &mut Option<String>,
) {
    ui.vertical(|ui| {
        let label_resp = ui.add(
            egui::Label::new(
                egui::RichText::new(format!("📎 {} ({} B)", env.filename, env.byte_len))
                    .color(text_color)
                    .underline(),
            )
            .wrap()
            .sense(egui::Sense::click()),
        );
        ui.add_space(3.0);
        ui.horizontal(|ui| {
            if let Some(local_path) = downloaded_media.get(&env.sha256) {
                if label_resp
                    .on_hover_text(format!("Click to open {}", local_path.display()))
                    .clicked()
                {
                    open_path_in_os(local_path, false);
                }
                if ui.small_button("Open File").clicked() {
                    open_path_in_os(local_path, false);
                }
                if ui.small_button("Open Folder").clicked() {
                    open_path_in_os(local_path, true);
                }
            } else if downloading_media.contains(&env.sha256) {
                ui.label(
                    egui::RichText::new("Downloading & decrypting...")
                        .small()
                        .color(text_color.linear_multiply(0.8)),
                );
            } else {
                if label_resp
                    .on_hover_text("Click to download & decrypt")
                    .clicked()
                    || ui.small_button("⬇ Download & Decrypt").clicked()
                {
                    media_errors.remove(&env.sha256);
                    downloading_media.insert(env.sha256.clone());
                    *status_banner = Some(format!("Downloading & decrypting '{}'...", env.filename));
                    let _ = cmd_tx.send(BackendCmd::DownloadMedia(env.clone()));
                }
            }
        });
        if let Some(err) = media_errors.get(&env.sha256) {
            ui.label(egui::RichText::new(err).small().color(egui::Color32::from_rgb(255, 110, 110)));
        }

        if let Some(local_path) = downloaded_media.get(&env.sha256) {
            if !image_textures.contains_key(&env.sha256) {
                let ext = local_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let is_img = matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp");
                let tex_opt = if is_img {
                    std::fs::read(local_path)
                        .ok()
                        .and_then(|bytes| image::load_from_memory(&bytes).ok())
                        .map(|img| {
                            let rgba = img.to_rgba8();
                            let size = [rgba.width() as usize, rgba.height() as usize];
                            let color_img =
                                egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                            ctx.load_texture(
                                format!("media-{}", env.sha256),
                                color_img,
                                egui::TextureOptions::LINEAR,
                            )
                        })
                } else {
                    None
                };
                image_textures.insert(env.sha256.clone(), tex_opt);
            }
            if let Some(Some(tex)) = image_textures.get(&env.sha256) {
                ui.add_space(4.0);
                let sz = tex.size_vec2();
                let max_w = 240.0_f32;
                let scale = if sz.x > max_w { max_w / sz.x } else { 1.0 };
                let img_resp = ui.add(
                    egui::Image::new((tex.id(), sz * scale)).sense(egui::Sense::click()),
                );
                if img_resp.on_hover_text("Click to open full image").clicked() {
                    open_path_in_os(local_path, false);
                }
            }
        }
    });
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
    let rooms = load_rooms_from_storage(&client.storage);
    let _ = ui_tx.send(UiEvent::ClientReady {
        invite_uri,
        routing_id_hex,
        contacts,
    });
    let _ = ui_tx.send(UiEvent::RoomsLoaded(rooms));
    let _ = ui_tx.send(UiEvent::BlockedContactsLoaded(
        load_blocked_contacts_from_storage(&client.storage),
    ));
    let _ = ui_tx.send(UiEvent::AcceptUnknownLoaded(client.storage.get_accept_unknown()));
    let _ = ui_tx.send(UiEvent::DisplayNameLoaded(client.name.clone()));
    let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Connecting));
    ctx.request_repaint();

    let is_starknet = client.cert.auth_type == meduwire_crypto::AUTH_TYPE_STARKNET;
    let ev_rx = client.event_rx.take();
    match client.connect().await {
        Ok(()) => {
            let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Connected));
        }
        Err(e) => {
            let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Disconnected));
            let msg = if is_starknet && e.to_string().contains("closed by relay") {
                "Starknet 0x02 auth rejected by relay — your Starknet account must be deployed & funded on Starknet Mainnet (on-chain ISRC-6 check). Use a Local Account (0x01) or fund/deploy your ThornKey account first.".to_string()
            } else {
                format!("Relay connect failed: {e}")
            };
            let _ = ui_tx.send(UiEvent::Error(msg));
        }
    }
    *client_arc.lock().await = Some(client);
    ctx.request_repaint();
    if let Some(rx) = ev_rx {
        forward_client_events(rx, ui_tx, ctx, is_starknet).await;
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

        let (has_saved_account, remember_me) = Storage::open(DEFAULT_DB_PATH)
            .ok()
            .map(|s| {
                let has = s.load_local_cert().ok().flatten().is_some();
                let rem = s.get_remember_me();
                (has, rem)
            })
            .unwrap_or((false, false));

        let onboarded = has_saved_account && remember_me;

        let thornkey_child: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let tk_child_bg = std::sync::Arc::clone(&thornkey_child);
        let bg_handle = rt.handle().clone();
        std::thread::spawn(move || {
            let client_arc: Arc<TokioMutex<Option<MessengerClient>>> =
                Arc::new(TokioMutex::new(None));

            if onboarded {
                if let Ok(storage) = Storage::open(DEFAULT_DB_PATH) {
                    let saved_name = storage
                        .get_display_name()
                        .unwrap_or_else(|| "Anon".to_string());
                    if let Ok(client) =
                        MessengerClient::init_local(storage, DEFAULT_RELAY_URL, &saved_name)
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
                                Ok(storage) => {
                                    let saved_name = storage
                                        .get_display_name()
                                        .unwrap_or_else(|| "Anon".to_string());
                                    match MessengerClient::init_local(
                                        storage,
                                        &relay_url,
                                        &saved_name,
                                    ) {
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
                    BackendCmd::InitLocal {
                        display_name,
                        relay_url,
                    } => {
                        bg_handle.spawn(async move {
                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => {
                                    let _ = storage.reset_all();
                                    let _ = storage.set_display_name(&display_name);
                                    match MessengerClient::init_local(
                                        storage,
                                        &relay_url,
                                        &display_name,
                                    ) {
                                        Ok(client) => {
                                            connect_and_pump(client, c_arc, u_tx, e_ctx.clone()).await;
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
                    BackendCmd::InitStarknet {
                        display_name,
                        relay_url,
                        address_hex,
                        sig_hex,
                    } => {
                        bg_handle.spawn(async move {
                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => {
                                    let _ = storage.reset_all();
                                    match MessengerClient::init_starknet(
                                        storage,
                                        &relay_url,
                                        &display_name,
                                        &address_hex,
                                        sig_hex.as_deref(),
                                    ) {
                                        Ok(client) => {
                                            connect_and_pump(client, c_arc, u_tx, e_ctx.clone()).await;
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
                    BackendCmd::RestoreBackup {
                        backup_blob,
                        passphrase,
                        relay_url,
                    } => {
                        bg_handle.spawn(async move {
                            // Verify passphrase and decrypt in-memory first so a bad passphrase never wipes existing data.
                            let probe = match Storage::open_in_memory() {
                                Ok(s) => s,
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            };
                            if let Err(e) = probe.import_identity_backup_with_settings(&backup_blob, &passphrase) {
                                let _ = u_tx.send(UiEvent::Error(format!("Restore failed: {e}")));
                                e_ctx.request_repaint();
                                return;
                            }

                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => {
                                    let _ = storage.reset_all();
                                    let restored_ui = match storage
                                        .import_identity_backup_with_settings(&backup_blob, &passphrase)
                                    {
                                        Ok(s) => s,
                                        Err(e) => {
                                            let _ = u_tx.send(UiEvent::Error(format!(
                                                "Restore failed: {e}"
                                            )));
                                            e_ctx.request_repaint();
                                            return;
                                        }
                                    };
                                    let effective_relay = restored_ui
                                        .relay_url
                                        .clone()
                                        .filter(|s| !s.trim().is_empty())
                                        .unwrap_or(relay_url);
                                    let saved_name = storage
                                        .get_display_name()
                                        .unwrap_or_else(|| "Anon".to_string());
                                    let _ = u_tx.send(UiEvent::SettingsRestored(restored_ui));
                                    match MessengerClient::init_local(storage, &effective_relay, &saved_name) {
                                        Ok(client) => {
                                            connect_and_pump(client, c_arc, u_tx, e_ctx.clone()).await;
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
                    BackendCmd::ExportBackup {
                        passphrase,
                        ui_settings,
                    } => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                match client.storage.export_full_backup(&passphrase, &ui_settings) {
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
                                let _ = client.storage.set_remember_me(false);
                                client.disconnect();
                            } else if let Ok(s) = Storage::open(DEFAULT_DB_PATH) {
                                let _ = s.set_remember_me(false);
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
                    BackendCmd::SaveUnknownContact { routing_id, alias } => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                match client.storage.save_contact_from_peer_cert(&routing_id, &alias) {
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
                                            "Save contact failed: {e}"
                                        )));
                                    }
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::BlockContact(rid) => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                if let Err(e) = client.storage.block_contact(&rid) {
                                    let _ = u_tx.send(UiEvent::Error(format!(
                                        "Block contact failed: {e}"
                                    )));
                                } else {
                                    let _ = u_tx.send(UiEvent::ContactBlocked(rid));
                                    let _ = u_tx.send(UiEvent::BlockedContactsLoaded(
                                        load_blocked_contacts_from_storage(&client.storage),
                                    ));
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::UnblockContact(rid) => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                if let Err(e) = client.storage.unblock_contact(&rid) {
                                    let _ = u_tx.send(UiEvent::Error(format!(
                                        "Unblock contact failed: {e}"
                                    )));
                                } else if let Ok(Some(row)) =
                                    client.storage.get_contact_by_routing_id(&rid)
                                {
                                    let _ = u_tx.send(UiEvent::ContactUnblocked(ContactEntry {
                                        display_name: row.display_name,
                                        routing_id: row.routing_id,
                                        starknet_address: row.starknet_address,
                                        is_starknet_verified: false,
                                        unread_count: 0,
                                    }));
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::SetAcceptUnknown(allow) => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                client.set_accept_unknown(allow);
                            }
                        });
                    }
                    BackendCmd::SetRememberMe(remember) => {
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                let _ = client.storage.set_remember_me(remember);
                            } else if let Ok(s) = Storage::open(DEFAULT_DB_PATH) {
                                let _ = s.set_remember_me(remember);
                            }
                        });
                    }
                    BackendCmd::SetDisplayName(new_name) => {
                        bg_handle.spawn(async move {
                            let clean = new_name.trim().to_string();
                            if !clean.is_empty() {
                                let mut guard = c_arc.lock().await;
                                if let Some(client) = guard.as_mut() {
                                    client.name = clean.clone();
                                    let _ = client.storage.set_display_name(&clean);
                                    let _ = u_tx.send(UiEvent::DisplayNameLoaded(clean));
                                    e_ctx.request_repaint();
                                }
                            }
                        });
                    }
                    BackendCmd::SendEncryptedFile {
                        target,
                        is_room,
                        file_path,
                        gateway_url,
                        put_url,
                        get_url,
                    } => {
                        bg_handle.spawn(async move {
                            let upload_res = if let Some(gw) = gateway_url {
                                meduwire_cli::upload_encrypted_media_via_gateway(
                                    std::path::Path::new(file_path.trim()),
                                    gw.trim(),
                                    None,
                                )
                                .await
                            } else {
                                meduwire_cli::upload_encrypted_media(
                                    std::path::Path::new(file_path.trim()),
                                    put_url.trim(),
                                    get_url.trim(),
                                )
                                .await
                            };
                            match upload_res {
                                Ok(env) => {
                                    if let Ok(wire) = env.to_wire_text() {
                                        let mut guard = c_arc.lock().await;
                                        if let Some(client) = guard.as_mut() {
                                            let res = if is_room {
                                                client
                                                    .send_room_msg_with_source(&target, &wire, "desktop")
                                                    .await
                                                    .map(|_| ())
                                            } else {
                                                client.send_msg(&target, &wire).await.map(|_| ())
                                            };
                                            match res {
                                                Ok(()) => {
                                                    let _ = u_tx.send(UiEvent::MediaSent {
                                                        target,
                                                        is_room,
                                                        wire_text: wire,
                                                        filename: env.filename,
                                                    });
                                                }
                                                Err(e) => {
                                                    let _ = u_tx.send(UiEvent::Error(format!(
                                                        "Send media envelope failed: {e}"
                                                    )));
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::DownloadMedia(env) => {
                        bg_handle.spawn(async move {
                            let sha = env.sha256.clone();
                            let dir = default_downloads_dir();
                            match meduwire_cli::download_and_decrypt_media(&env, &dir).await {
                                Ok(path) => {
                                    let _ = u_tx.send(UiEvent::MediaDecrypted { sha256: sha, path });
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::MediaDownloadFailed {
                                        sha256: sha,
                                        error: e.clone(),
                                    });
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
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
                    BackendCmd::CheckUpdates => {
                        bg_handle.spawn(async move {
                            let msg = match check_for_updates(
                                env!("CARGO_PKG_VERSION"),
                                DEFAULT_MANIFEST_URL,
                                None,
                            )
                            .await
                            {
                                Ok(UpdateCheckResult::UpToDate(v)) => {
                                    format!("Up to date (v{v})")
                                }
                                Ok(UpdateCheckResult::UpdateAvailable {
                                    latest,
                                    download_url,
                                    ..
                                }) => format!("Update v{latest} available: {download_url}"),
                                Err(e) => format!("Update check: {e}"),
                            };
                            let _ = u_tx.send(UiEvent::UpdateStatus(msg));
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::CreateOrJoinRoom {
                        name,
                        tier,
                        contract_hex,
                        existing_room_id_hex,
                        hosted,
                    } => {
                        let c_arc = Arc::clone(&client_arc);
                        let u_tx = ui_tx.clone();
                        let e_ctx = ctx.clone();
                        bg_handle.spawn(async move {
                            let existing_id = if existing_room_id_hex.trim().is_empty() {
                                None
                            } else if let Ok(bytes) = hex::decode(existing_room_id_hex.trim()) {
                                <[u8; 32]>::try_from(bytes).ok()
                            } else {
                                None
                            };
                            let gate = if contract_hex.trim().is_empty() {
                                if tier == meduwire_crypto::RoomTier::Admin {
                                    meduwire_crypto::GateRule::AdminOnly
                                } else {
                                    meduwire_crypto::GateRule::Open
                                }
                            } else {
                                let clean = contract_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
                                let padded = format!("{:0>64}", clean);
                                let mut contract = [0u8; 32];
                                if let Ok(bytes) = hex::decode(&padded) {
                                    if bytes.len() == 32 {
                                        contract.copy_from_slice(&bytes);
                                    }
                                }
                                match tier {
                                    meduwire_crypto::RoomTier::NftGated => meduwire_crypto::GateRule::Erc721Holder {
                                        contract,
                                        min_count: 1,
                                    },
                                    meduwire_crypto::RoomTier::Paid => meduwire_crypto::GateRule::Erc20MinBalance {
                                        contract,
                                        min_balance_low: 1,
                                        min_balance_high: 0,
                                    },
                                    _ => meduwire_crypto::GateRule::Open,
                                }
                            };
                            let mut guard = c_arc.lock().await;
                            if let Some(client) = guard.as_mut() {
                                match client.create_or_join_room(&name, tier, gate, existing_id, hosted, None).await {
                                    Ok(rid) => {
                                        let _ = u_tx.send(UiEvent::RoomAdded(RoomEntry {
                                            room_id: rid,
                                            name: if name.trim().is_empty() {
                                                format!("room-{}", &hex::encode(rid)[..8])
                                            } else {
                                                name.trim().to_string()
                                            },
                                            tier: tier.label().to_string(),
                                            my_role: if existing_id.is_none() { "Admin".into() } else { "Member".into() },
                                        }));
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(format!("Room failed: {e}")));
                                    }
                                }
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::ListHostedRooms => {
                        let c_arc = Arc::clone(&client_arc);
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                let _ = client.list_hosted_rooms().await;
                            }
                        });
                    }
                    BackendCmd::SelectRoom(room_id) => {
                        let c_arc = Arc::clone(&client_arc);
                        let u_tx = ui_tx.clone();
                        let e_ctx = ctx.clone();
                        bg_handle.spawn(async move {
                            let guard = c_arc.lock().await;
                            if let Some(client) = guard.as_ref() {
                                if let Ok(rows) = client.storage.list_room_messages(&room_id, 100) {
                                    let entries = rows
                                        .into_iter()
                                        .map(|r| {
                                            let (alias, source, body) =
                                                meduwire_crypto::RoomChatPayload::decode(&r.plaintext);
                                            let sender_name = if r.direction == "sent" {
                                                "You".to_string()
                                            } else {
                                                let fb = hex::encode(r.sender_routing_id);
                                                meduwire_crypto::RoomChatPayload::format_sender_label(
                                                    alias.as_deref(),
                                                    source.as_deref(),
                                                    &fb[..10],
                                                )
                                            };
                                            MessageEntry {
                                                id: Some(r.id),
                                                sender_name,
                                                text: body,
                                                is_outbound: r.direction == "sent",
                                                timestamp_unix: r.timestamp,
                                            }
                                        })
                                        .collect();
                                    let _ = u_tx.send(UiEvent::RoomMessagesLoaded(entries));
                                    e_ctx.request_repaint();
                                }
                            }
                        });
                    }
                    BackendCmd::SendRoomMessage { room_id, text } => {
                        let c_arc = Arc::clone(&client_arc);
                        let u_tx = ui_tx.clone();
                        let e_ctx = ctx.clone();
                        bg_handle.spawn(async move {
                            let mut guard = c_arc.lock().await;
                            if let Some(client) = guard.as_mut() {
                                if let Err(e) =
                                    client.send_room_msg_with_source(&room_id, &text, "desktop").await
                                {
                                    let _ = u_tx.send(UiEvent::Error(format!("Room send failed: {e}")));
                                    e_ctx.request_repaint();
                                }
                            }
                        });
                    }
                    BackendCmd::LeaveRoom(room_id) => {
                        let c_arc = Arc::clone(&client_arc);
                        let u_tx = ui_tx.clone();
                        let e_ctx = ctx.clone();
                        bg_handle.spawn(async move {
                            let mut guard = c_arc.lock().await;
                            if let Some(client) = guard.as_mut() {
                                if let Err(e) = client.leave_room(&room_id).await {
                                    let _ = u_tx.send(UiEvent::Error(format!("Leave room failed: {e}")));
                                } else {
                                    let _ = u_tx.send(UiEvent::RoomRemoved(room_id));
                                }
                                e_ctx.request_repaint();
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
                    BackendCmd::ThornKeyEnsureDaemon { url, token } => {
                        let tk_child_ref = std::sync::Arc::clone(&tk_child_bg);
                        bg_handle.spawn(async move {
                            // If a manual/existing loopback is already healthy, reuse it; otherwise spawn silently.
                            let mut active_url = url;
                            let mut active_token = token;
                            let existing_ok = if !active_token.trim().is_empty() {
                                if let Ok(tk) = meduwire_coating_thornkey::ThornKeyLoopbackClient::new(
                                    &active_url,
                                    &active_token,
                                ) {
                                    tk.health().await.unwrap_or(false)
                                } else {
                                    false
                                }
                            } else {
                                false
                            };

                            if !existing_ok {
                                let repo = std::env::var("THORNKEY_REPO")
                                    .map(std::path::PathBuf::from)
                                    .unwrap_or_else(|_| {
                                        std::path::PathBuf::from(
                                            r"C:\Users\w11gpt\source\repos\Thornkey",
                                        )
                                    });
                                match meduwire_coating_thornkey::resolve_or_write_runner_script()
                                    .and_then(|runner| {
                                        meduwire_coating_thornkey::spawn_silent_loopback_daemon(
                                            &runner, &repo,
                                        )
                                    }) {
                                    Ok((u, t, child)) => {
                                        if let Ok(mut g) = tk_child_ref.lock() {
                                            if let Some(mut prev) = g.take() {
                                                let _ = prev.kill();
                                            }
                                            *g = Some(child);
                                        }
                                        active_url = u;
                                        active_token = t;
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(e));
                                        e_ctx.request_repaint();
                                        return;
                                    }
                                }
                            }

                            let tk = match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(
                                &active_url,
                                &active_token,
                            ) {
                                Ok(c) => c,
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            };

                            for _ in 0..50 {
                                if tk.health().await.unwrap_or(false) {
                                    break;
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }

                            match tk.status().await {
                                Ok(st) => {
                                    let _ = u_tx.send(UiEvent::ThornKeyStatusLoaded {
                                        url: active_url,
                                        token: active_token,
                                        has_vault: st.has_vault,
                                        unlocked: st.unlocked,
                                        deployed: st.deployed,
                                        address: st.address.clone(),
                                    });
                                    if st.unlocked {
                                        if let Ok(b) = tk.get_balances().await {
                                            let balances = b
                                                .tokens
                                                .into_iter()
                                                .map(|t| (t.symbol, t.formatted.unwrap_or_else(|| "0".into())))
                                                .collect();
                                            let _ = u_tx.send(UiEvent::ThornKeyBalancesLoaded {
                                                address: b.address,
                                                balances,
                                            });
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::ThornKeyCreateOrImport {
                        url,
                        token,
                        passphrase,
                        private_key,
                        auto_sign_in,
                    } => {
                        bg_handle.spawn(async move {
                            let tk = match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                Ok(c) => c,
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            };
                            let res = match private_key {
                                Some(pk) if !pk.trim().is_empty() => {
                                    tk.import_private_key(pk.trim(), &passphrase).await
                                }
                                _ => tk.create_vault(&passphrase).await,
                            };
                            match res {
                                Ok(address) => {
                                    let deployed = tk.is_deployed().await.unwrap_or(false);
                                    let _ = u_tx.send(UiEvent::ThornKeyStatusLoaded {
                                        url: url.clone(),
                                        token: token.clone(),
                                        has_vault: true,
                                        unlocked: true,
                                        deployed,
                                        address: Some(address.clone()),
                                    });
                                    if let Ok(b) = tk.get_balances().await {
                                        let balances = b
                                            .tokens
                                            .into_iter()
                                            .map(|t| (t.symbol, t.formatted.unwrap_or_else(|| "0".into())))
                                            .collect();
                                        let _ = u_tx.send(UiEvent::ThornKeyBalancesLoaded {
                                            address: b.address,
                                            balances,
                                        });
                                    }
                                    if let Some((relay_url, display_name)) = auto_sign_in {
                                        if let Ok(storage) = Storage::open(DEFAULT_DB_PATH) {
                                            let name = if display_name.trim().is_empty() {
                                                "Starknet User".to_string()
                                            } else {
                                                display_name
                                            };
                                            if let Ok(mut client) = MessengerClient::init_starknet(
                                                storage,
                                                &relay_url,
                                                &name,
                                                &address,
                                                None,
                                            ) {
                                                if tk.sign_device_cert(&mut client.cert).await.is_ok()
                                                    && client.save_local_cert().is_ok()
                                                {
                                                    let _ = u_tx.send(UiEvent::ThornKeySignedIn {
                                                        address: address.clone(),
                                                    });
                                                    connect_and_pump(client, c_arc, u_tx, e_ctx.clone()).await;
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::ThornKeyUnlock {
                        url,
                        token,
                        passphrase,
                        auto_sign_in,
                    } => {
                        bg_handle.spawn(async move {
                            let tk = match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                Ok(c) => c,
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            };
                            match tk.unlock(&passphrase).await {
                                Ok(address) => {
                                    let deployed = tk.is_deployed().await.unwrap_or(false);
                                    let _ = u_tx.send(UiEvent::ThornKeyStatusLoaded {
                                        url: url.clone(),
                                        token: token.clone(),
                                        has_vault: true,
                                        unlocked: true,
                                        deployed,
                                        address: Some(address.clone()),
                                    });
                                    if let Ok(b) = tk.get_balances().await {
                                        let balances = b
                                            .tokens
                                            .into_iter()
                                            .map(|t| (t.symbol, t.formatted.unwrap_or_else(|| "0".into())))
                                            .collect();
                                        let _ = u_tx.send(UiEvent::ThornKeyBalancesLoaded {
                                            address: b.address,
                                            balances,
                                        });
                                    }
                                    if let Some((relay_url, display_name)) = auto_sign_in {
                                        if let Ok(storage) = Storage::open(DEFAULT_DB_PATH) {
                                            let name = if display_name.trim().is_empty() {
                                                "Starknet User".to_string()
                                            } else {
                                                display_name
                                            };
                                            if let Ok(mut client) = MessengerClient::init_starknet(
                                                storage,
                                                &relay_url,
                                                &name,
                                                &address,
                                                None,
                                            ) {
                                                if tk.sign_device_cert(&mut client.cert).await.is_ok()
                                                    && client.save_local_cert().is_ok()
                                                {
                                                    let _ = u_tx.send(UiEvent::ThornKeySignedIn {
                                                        address: address.clone(),
                                                    });
                                                    connect_and_pump(client, c_arc, u_tx, e_ctx.clone()).await;
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::ThornKeyLock { url, token } => {
                        bg_handle.spawn(async move {
                            if let Ok(tk) = meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                let _ = tk.lock().await;
                            }
                            let _ = u_tx.send(UiEvent::ThornKeyLocked);
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::ThornKeyExportBackup {
                        url,
                        token,
                        backup_passphrase,
                    } => {
                        bg_handle.spawn(async move {
                            match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                Ok(tk) => match tk.export_backup(&backup_passphrase).await {
                                    Ok(blob) => {
                                        let _ = u_tx.send(UiEvent::ThornKeyBackupExported(blob));
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(e));
                                    }
                                },
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::ThornKeyDeployAccount { url, token } => {
                        bg_handle.spawn(async move {
                            match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                Ok(tk) => match tk.deploy_account(true).await {
                                    Ok(res) => {
                                        let _ = u_tx.send(UiEvent::ThornKeyDeployed {
                                            address: res.contract_address,
                                            tx_hash: res.transaction_hash,
                                        });
                                        if let Ok(b) = tk.get_balances().await {
                                            let balances = b
                                                .tokens
                                                .into_iter()
                                                .map(|t| (t.symbol, t.formatted.unwrap_or_else(|| "0".into())))
                                                .collect();
                                            let _ = u_tx.send(UiEvent::ThornKeyBalancesLoaded {
                                                address: b.address,
                                                balances,
                                            });
                                        }
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(format!(
                                            "Deploy account failed: {e}"
                                        )));
                                    }
                                },
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::CheckProStatus {
                        billing_url,
                        routing_id_hex,
                    } => {
                        bg_handle.spawn(async move {
                            if let Ok(ent) = meduwire_cli::fetch_pro_entitlement(
                                &billing_url,
                                &routing_id_hex,
                            )
                            .await
                            {
                                let _ = u_tx.send(UiEvent::ProStatusLoaded {
                                    active: ent.active,
                                    plan: ent.plan,
                                });
                                e_ctx.request_repaint();
                            }
                        });
                    }
                    BackendCmd::UpgradeToPro {
                        billing_url,
                        routing_id_hex,
                    } => {
                        bg_handle.spawn(async move {
                            match meduwire_cli::create_pro_checkout_url(
                                &billing_url,
                                &routing_id_hex,
                            )
                            .await
                            {
                                Ok(url) => {
                                    let _ = u_tx.send(UiEvent::OpenExternalUrl(url));
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::OpenBillingPortal {
                        billing_url,
                        routing_id_hex,
                    } => {
                        bg_handle.spawn(async move {
                            match meduwire_cli::create_pro_portal_url(
                                &billing_url,
                                &routing_id_hex,
                            )
                            .await
                            {
                                Ok(url) => {
                                    let _ = u_tx.send(UiEvent::OpenExternalUrl(url));
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::FetchSweepstakesStatus {
                        sweepstakes_contract,
                        game_contract,
                        player_address,
                    } => {
                        bg_handle.spawn(async move {
                            let game_opt = if game_contract.trim().is_empty() {
                                None
                            } else {
                                Some(game_contract.as_str())
                            };
                            match meduwire_coating_sweepstakes::fetch_sweepstakes_status(
                                meduwire_coating_sweepstakes::DEFAULT_STARKNET_RPC,
                                &sweepstakes_contract,
                                game_opt,
                                &player_address,
                            )
                            .await
                            {
                                Ok(st) => {
                                    let _ = u_tx.send(UiEvent::SweepstakesStatusLoaded(st));
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::BuySweepstakesLots {
                        url,
                        token,
                        sweepstakes_contract,
                        game_contract,
                        player_address,
                        count,
                    } => {
                        bg_handle.spawn(async move {
                            let tk = match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                Ok(c) => c,
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            };
                            match meduwire_coating_sweepstakes::buy_lots_via_thornkey(
                                &tk,
                                &sweepstakes_contract,
                                count,
                            )
                            .await
                            {
                                Ok(res) => {
                                    let _ = u_tx.send(UiEvent::SweepstakesPurchased(res.transaction_hash));
                                    let game_opt = if game_contract.trim().is_empty() {
                                        None
                                    } else {
                                        Some(game_contract.as_str())
                                    };
                                    if let Ok(st) = meduwire_coating_sweepstakes::fetch_sweepstakes_status(
                                        meduwire_coating_sweepstakes::DEFAULT_STARKNET_RPC,
                                        &sweepstakes_contract,
                                        game_opt,
                                        &player_address,
                                    )
                                    .await
                                    {
                                        let _ = u_tx.send(UiEvent::SweepstakesStatusLoaded(st));
                                    }
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::ThornKeyFetchBalances { url, token } => {
                        bg_handle.spawn(async move {
                            match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                Ok(tk) => match tk.get_balances().await {
                                    Ok(b) => {
                                        let balances = b
                                            .tokens
                                            .into_iter()
                                            .map(|t| {
                                                let amt = t.formatted.unwrap_or_else(|| "0".into());
                                                (t.symbol, amt)
                                            })
                                            .collect();
                                        let _ = u_tx.send(UiEvent::ThornKeyBalancesLoaded {
                                            address: b.address,
                                            balances,
                                        });
                                    }
                                    Err(e) => {
                                        let _ = u_tx.send(UiEvent::Error(e));
                                    }
                                },
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                }
                            }
                            e_ctx.request_repaint();
                        });
                    }
                    BackendCmd::ThornKeyConnect {
                        url,
                        token,
                        relay_url,
                        display_name,
                    } => {
                        bg_handle.spawn(async move {
                            let tk = match meduwire_coating_thornkey::ThornKeyLoopbackClient::new(&url, &token) {
                                Ok(c) => c,
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            };
                            let address = match tk.get_address().await {
                                Ok(a) => a,
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            };
                            if !tk.is_deployed().await.unwrap_or(false) {
                                let has_gas = tk
                                    .get_balances()
                                    .await
                                    .map(|b| {
                                        b.tokens.iter().any(|t| {
                                            (t.symbol == "STRK" || t.symbol == "ETH")
                                                && t.formatted
                                                    .as_deref()
                                                    .and_then(|s| s.parse::<f64>().ok())
                                                    .unwrap_or(0.0)
                                                    > 0.0
                                        })
                                    })
                                    .unwrap_or(false);
                                if has_gas {
                                    match tk.deploy_account(true).await {
                                        Ok(res) => {
                                            let _ = u_tx.send(UiEvent::ThornKeyDeployed {
                                                address: res.contract_address,
                                                tx_hash: res.transaction_hash,
                                            });
                                        }
                                        Err(e) => {
                                            let _ = u_tx.send(UiEvent::Error(format!(
                                                "Auto-deploy failed: {e}"
                                            )));
                                            e_ctx.request_repaint();
                                            return;
                                        }
                                    }
                                } else {
                                    let _ = u_tx.send(UiEvent::Error(format!(
                                        "Account {address} is not deployed on Starknet Mainnet yet. Send ~0.5 STRK to this address, then click Deploy Account or Sign In 0x02."
                                    )));
                                    e_ctx.request_repaint();
                                    return;
                                }
                            }
                            match Storage::open(DEFAULT_DB_PATH) {
                                Ok(storage) => {
                                    let name = if display_name.trim().is_empty() {
                                        "Starknet User".to_string()
                                    } else {
                                        display_name
                                    };
                                    match MessengerClient::init_starknet(
                                        storage,
                                        &relay_url,
                                        &name,
                                        &address,
                                        None,
                                    ) {
                                        Ok(mut client) => {
                                            if let Err(e) = tk.sign_device_cert(&mut client.cert).await {
                                                let _ = u_tx.send(UiEvent::Error(e));
                                                e_ctx.request_repaint();
                                                return;
                                            }
                                            if let Err(e) = client.save_local_cert() {
                                                let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                                e_ctx.request_repaint();
                                                return;
                                            }
                                            let _ = u_tx.send(UiEvent::ThornKeySignedIn {
                                                address: address.clone(),
                                            });
                                            if let Ok(b) = tk.get_balances().await {
                                                let balances = b
                                                    .tokens
                                                    .into_iter()
                                                    .map(|t| {
                                                        (t.symbol, t.formatted.unwrap_or_else(|| "0".into()))
                                                    })
                                                    .collect();
                                                let _ = u_tx.send(UiEvent::ThornKeyBalancesLoaded {
                                                    address: b.address,
                                                    balances,
                                                });
                                            }
                                            connect_and_pump(client, c_arc, u_tx, e_ctx.clone()).await;
                                        }
                                        Err(e) => {
                                            let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = u_tx.send(UiEvent::Error(e.to_string()));
                                }
                            }
                            e_ctx.request_repaint();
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
            remember_me,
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
            invite_copied_at: None,
            contacts: Vec::new(),
            blocked_contacts: Vec::new(),
            selected_contact: None,
            rooms: Vec::new(),
            selected_room: None,
            messages: Vec::new(),
            compose_text: String::new(),
            search_text: String::new(),
            connection_status: ConnectionStatus::Disconnected,
            status_banner: None,
            burn_on_tap: false,
            accept_unknown: true,
            unknown_alias_input: String::new(),
            font_scale: 1.0,
            show_add_contact_modal: false,
            add_contact_input: String::new(),
            add_contact_alias: String::new(),
            add_contact_error: None,
            show_settings_modal: false,
            settings_relay_input: DEFAULT_RELAY_URL.to_string(),
            backup_pass_input: String::new(),
            backup_exported_text: None,
            update_status_text: None,
            show_room_modal: false,
            room_name_input: String::new(),
            room_id_input: String::new(),
            room_tier_idx: 0,
            room_contract_input: String::new(),
            room_hosted_input: false,
            hosted_rooms: Vec::new(),
            sidebar_tab: SidebarTab::Contacts,
            last_embedded_refresh: None,
            show_file_modal: false,
            file_path_input: String::new(),
            file_put_url_input: String::new(),
            file_get_url_input: String::new(),
            media_gateway_input: meduwire_cli::DEFAULT_MEDIA_GATEWAY_URL.to_string(),
            use_manual_r2_urls: false,
            file_error: None,
            settings_name_input: String::new(),
            thornkey_url_input: std::env::var("THORNKEY_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:4312".to_string()),
            thornkey_token_input: std::env::var("THORNKEY_TOKEN").unwrap_or_default(),
            thornkey_address: None,
            thornkey_balances: Vec::new(),
            show_thornkey_panel: false,
            show_onboarding_thornkey: false,
            show_thornkey_advanced: false,
            thornkey_daemon_starting: false,
            thornkey_daemon_ready: false,
            thornkey_has_vault: false,
            thornkey_unlocked: false,
            thornkey_deployed: false,
            thornkey_deploying: false,
            thornkey_pass_input: String::new(),
            thornkey_import_pk_input: String::new(),
            thornkey_import_mode: false,
            thornkey_backup_pass_input: String::new(),
            thornkey_backup_exported: None,
            thornkey_error: None,
            thornkey_child,
            downloaded_media: std::collections::HashMap::new(),
            downloading_media: std::collections::HashSet::new(),
            media_errors: std::collections::HashMap::new(),
            image_textures: std::collections::HashMap::new(),
            pro_active: false,
            pro_plan: "free".to_string(),
            web3_coatings_enabled: std::env::var("MEDUWIRE_COATINGS")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            billing_url_input: std::env::var("MEDUWIRE_BILLING_URL")
                .unwrap_or_else(|_| meduwire_cli::DEFAULT_BILLING_URL.to_string()),
            sweepstakes_contract_input: std::env::var("MEDUWIRE_SWEEPSTAKES_CONTRACT")
                .unwrap_or_default(),
            gos_contract_input: std::env::var("MEDUWIRE_GOS_CONTRACT").unwrap_or_default(),
            show_sweepstakes_contracts: false,
            sweepstakes_status: None,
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
                    self.onboarding_error = Some(msg.clone());
                    self.thornkey_error = Some(msg);
                    self.thornkey_daemon_starting = false;
                    self.thornkey_deploying = false;
                }
                UiEvent::ClientReady {
                    invite_uri,
                    routing_id_hex,
                    contacts,
                } => {
                    self.onboarded = true;
                    self.has_saved_account = true;
                    self.invite_uri = invite_uri;
                    self.routing_id_hex = routing_id_hex.clone();
                    self.contacts = contacts;
                    self.onboarding_error = None;
                    self.status_banner = None;
                    let _ = self.cmd_tx.send(BackendCmd::CheckProStatus {
                        billing_url: self.billing_url_input.clone(),
                        routing_id_hex,
                    });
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
                    if let Some(existing) =
                        self.contacts.iter_mut().find(|c| c.routing_id == entry.routing_id)
                    {
                        existing.display_name = entry.display_name;
                        existing.starknet_address = entry.starknet_address;
                        existing.is_starknet_verified = entry.is_starknet_verified;
                    } else {
                        self.contacts.push(entry);
                    }
                    self.show_add_contact_modal = false;
                }
                UiEvent::ContactRemoved(rid) | UiEvent::ContactBlocked(rid) => {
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
                UiEvent::AcceptUnknownLoaded(allow) => {
                    self.accept_unknown = allow;
                }
                UiEvent::DisplayNameLoaded(name) => {
                    self.settings_name_input = name;
                }
                UiEvent::MediaDecrypted { sha256, path } => {
                    self.status_banner = Some(format!("Decrypted & saved to {}", path.display()));
                    self.downloading_media.remove(&sha256);
                    self.media_errors.remove(&sha256);
                    self.downloaded_media.insert(sha256, path);
                }
                UiEvent::MediaDownloadFailed { sha256, error } => {
                    self.downloading_media.remove(&sha256);
                    self.media_errors.insert(sha256, error);
                }
                UiEvent::MediaSent {
                    target,
                    is_room,
                    wire_text,
                    filename,
                } => {
                    self.status_banner = Some(format!("Encrypted & sent '{filename}'"));
                    self.show_file_modal = false;
                    let matches_active = if is_room {
                        self.selected_room
                            .and_then(|idx| self.rooms.get(idx))
                            .map(|r| r.room_id == target)
                            .unwrap_or(false)
                    } else {
                        self.selected_contact
                            .and_then(|idx| self.contacts.get(idx))
                            .map(|c| c.routing_id == target)
                            .unwrap_or(false)
                    };
                    if matches_active {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        self.messages.push(MessageEntry {
                            id: None,
                            sender_name: "You".to_string(),
                            text: wire_text,
                            is_outbound: true,
                            timestamp_unix: now,
                        });
                    }
                }
                UiEvent::BlockedContactsLoaded(list) => {
                    self.blocked_contacts = list;
                }
                UiEvent::ContactUnblocked(entry) => {
                    self.blocked_contacts.retain(|c| c.routing_id != entry.routing_id);
                    if !self.contacts.iter().any(|c| c.routing_id == entry.routing_id) {
                        self.contacts.push(entry);
                    }
                }
                UiEvent::DeliveryBlocked(peer) => {
                    let peer_hex = hex::encode(peer);
                    let name = self
                        .contacts
                        .iter()
                        .find(|c| c.routing_id == peer)
                        .map(|c| c.display_name.as_str())
                        .unwrap_or(&peer_hex[..12]);
                    self.status_banner = Some(format!(
                        "Message not delivered: {name} has blocked you."
                    ));
                }
                UiEvent::MessagesLoaded(msgs) => {
                    self.messages = msgs;
                }
                UiEvent::BackupExported(blob) => {
                    self.backup_exported_text = Some(blob);
                }
                UiEvent::UpdateStatus(msg) => {
                    self.update_status_text = Some(msg);
                }
                UiEvent::RoomsLoaded(rooms) => {
                    self.rooms = rooms;
                }
                UiEvent::RoomAdded(room) => {
                    if let Some(pos) = self.rooms.iter().position(|r| r.room_id == room.room_id) {
                        self.rooms[pos] = room;
                        self.selected_room = Some(pos);
                    } else {
                        self.rooms.push(room);
                        self.selected_room = Some(self.rooms.len() - 1);
                    }
                    self.selected_contact = None;
                    let rid = self.rooms[self.selected_room.unwrap()].room_id;
                    let _ = self.cmd_tx.send(BackendCmd::SelectRoom(rid));
                    self.show_room_modal = false;
                }
                UiEvent::RoomRemoved(room_id) => {
                    if let Some(idx) = self.rooms.iter().position(|r| r.room_id == room_id) {
                        self.rooms.remove(idx);
                        if self.selected_room == Some(idx) {
                            self.selected_room = None;
                            self.messages.clear();
                        } else if let Some(sel) = self.selected_room {
                            if sel > idx {
                                self.selected_room = Some(sel - 1);
                            }
                        }
                    }
                }
                UiEvent::RoomMessagesLoaded(msgs) => {
                    self.messages = msgs;
                }
                UiEvent::InboundRoomMessage {
                    room_id,
                    sender,
                    sender_alias,
                    sender_source,
                    plaintext,
                    timestamp,
                } => {
                    if let Some(sel) = self.selected_room {
                        if self.rooms.get(sel).map(|r| r.room_id) == Some(room_id) {
                            let fb = hex::encode(sender);
                            let sender_name =
                                meduwire_crypto::RoomChatPayload::format_sender_label(
                                    sender_alias.as_deref(),
                                    sender_source.as_deref(),
                                    &fb[..10],
                                );
                            self.messages.push(MessageEntry {
                                id: None,
                                sender_name,
                                text: plaintext,
                                is_outbound: false,
                                timestamp_unix: timestamp,
                            });
                        }
                    }
                }
                UiEvent::HostedRoomsLoaded(list) => {
                    self.hosted_rooms = list;
                }
                UiEvent::ThornKeyBalancesLoaded { address, balances } => {
                    self.thornkey_address = Some(address);
                    self.thornkey_balances = balances;
                }
                UiEvent::ThornKeySignedIn { address } => {
                    self.thornkey_address = Some(address.clone());
                    self.thornkey_unlocked = true;
                    self.thornkey_has_vault = true;
                    self.web3_coatings_enabled = true;
                    self.thornkey_error = None;
                    self.status_banner = Some(format!("Signed in via ThornKey (0x02): {address}"));
                    self.show_settings_modal = false;
                }
                UiEvent::ThornKeyStatusLoaded {
                    url,
                    token,
                    has_vault,
                    unlocked,
                    deployed,
                    address,
                } => {
                    self.thornkey_url_input = url;
                    self.thornkey_token_input = token;
                    self.thornkey_daemon_starting = false;
                    self.thornkey_daemon_ready = true;
                    self.thornkey_has_vault = has_vault;
                    self.thornkey_unlocked = unlocked;
                    self.thornkey_deployed = deployed;
                    self.thornkey_deploying = false;
                    self.thornkey_address = address;
                    self.thornkey_error = None;
                    self.thornkey_pass_input.clear();
                    self.thornkey_import_pk_input.clear();
                }
                UiEvent::ThornKeyDeployed { address, tx_hash } => {
                    self.thornkey_deployed = true;
                    self.thornkey_deploying = false;
                    self.thornkey_error = None;
                    let note = if tx_hash.is_empty() {
                        format!("ThornKey account {address} is already deployed.")
                    } else {
                        format!("Deployed ThornKey account! Tx: {tx_hash}")
                    };
                    self.status_banner = Some(note);
                }
                UiEvent::ProStatusLoaded { active, plan } => {
                    self.pro_active = active;
                    self.pro_plan = plan;
                }
                UiEvent::OpenExternalUrl(url) => {
                    open_path_in_os(std::path::Path::new(&url), false);
                    self.status_banner = Some("Opened Stripe Checkout in your browser.".into());
                }
                UiEvent::SweepstakesStatusLoaded(st) => {
                    self.sweepstakes_status = Some(st);
                }
                UiEvent::SweepstakesPurchased(tx) => {
                    self.status_banner = Some(format!("Bought Game of Shai lot! Tx: {tx}"));
                }
                UiEvent::ThornKeyLocked => {
                    self.thornkey_unlocked = false;
                    self.thornkey_address = None;
                    self.thornkey_balances.clear();
                    self.thornkey_backup_exported = None;
                }
                UiEvent::ThornKeyBackupExported(blob) => {
                    self.thornkey_backup_exported = Some(blob);
                }
                UiEvent::SettingsRestored(s) => {
                    if let Some(name) = s.display_name {
                        self.settings_name_input = name;
                    }
                    if let Some(url) = s.relay_url {
                        self.relay_url = url;
                    }
                    if let Some(allow) = s.accept_unknown {
                        self.accept_unknown = allow;
                    }
                    if let Some(scale) = s.font_scale {
                        self.font_scale = scale.clamp(0.8, 1.8);
                    }
                }
                UiEvent::LoggedOut => {
                    self.onboarded = false;
                    self.remember_me = false;
                    self.selected_contact = None;
                    self.selected_room = None;
                    self.contacts.clear();
                    self.blocked_contacts.clear();
                    self.rooms.clear();
                    self.messages.clear();
                    self.invite_uri.clear();
                    self.routing_id_hex.clear();
                    self.show_settings_modal = false;
                    self.backup_exported_text = None;
                    self.backup_pass_input.clear();
                    self.restore_blob_input.clear();
                    self.restore_pass_input.clear();
                    self.thornkey_token_input.clear();
                    self.file_path_input.clear();
                    self.settings_name_input.clear();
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

                        if ui
                            .checkbox(
                                &mut self.remember_me,
                                "Remember Me (stay logged in on launch)",
                            )
                            .changed()
                        {
                            let _ = self
                                .cmd_tx
                                .send(BackendCmd::SetRememberMe(self.remember_me));
                        }
                        ui.add_space(6.0);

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
                            if self.web3_coatings_enabled {
                                if ui.small_button("🔑 ThornKey Wallet (0x02)").clicked() {
                                    self.show_onboarding_thornkey = !self.show_onboarding_thornkey;
                                    if self.show_onboarding_thornkey
                                        && !self.thornkey_daemon_ready
                                        && !self.thornkey_daemon_starting
                                    {
                                        self.thornkey_daemon_starting = true;
                                        let _ = self.cmd_tx.send(BackendCmd::ThornKeyEnsureDaemon {
                                            url: self.thornkey_url_input.clone(),
                                            token: self.thornkey_token_input.clone(),
                                        });
                                    }
                                }
                                if ui.small_button("Manual Starknet").clicked() {
                                    self.show_starknet_advanced = !self.show_starknet_advanced;
                                }
                            } else if ui
                                .small_button("Web3 / Heretic City →")
                                .on_hover_text("Enable ThornKey Starknet & Game of Shai coatings")
                                .clicked()
                            {
                                self.web3_coatings_enabled = true;
                                self.show_onboarding_thornkey = true;
                                if !self.thornkey_daemon_ready && !self.thornkey_daemon_starting {
                                    self.thornkey_daemon_starting = true;
                                    let _ = self.cmd_tx.send(BackendCmd::ThornKeyEnsureDaemon {
                                        url: self.thornkey_url_input.clone(),
                                        token: self.thornkey_token_input.clone(),
                                    });
                                }
                            }
                        });

                        if self.web3_coatings_enabled && self.show_onboarding_thornkey {
                            ui.separator();
                            self.render_thornkey_vault_controls(ui, true);
                        }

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
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("MeduWire").heading().strong());
                            if self.pro_active {
                                ui.label(
                                    egui::RichText::new("⭐ PRO")
                                        .small()
                                        .strong()
                                        .color(egui::Color32::from_rgb(245, 195, 65)),
                                );
                            }
                        });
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
                    let copied_active = self
                        .invite_copied_at
                        .map(|t| t.elapsed() < std::time::Duration::from_secs(3))
                        .unwrap_or(false);
                    if copied_active {
                        ctx.request_repaint_after(std::time::Duration::from_secs(1));
                    } else {
                        self.invite_copied_at = None;
                    }
                    let btn_label = if copied_active {
                        "✓ Invite Link Copied"
                    } else {
                        "Copy Invite Link"
                    };
                    if ui
                        .add_sized([ui.available_width(), 26.0], egui::Button::new(btn_label))
                        .clicked()
                    {
                        ui.output_mut(|o| o.copied_text = self.invite_uri.clone());
                        self.invite_copied_at = Some(std::time::Instant::now());
                    }
                }
                ui.separator();

                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Contacts, "Contacts");
                    ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Rooms, "Rooms");
                    if ui
                        .selectable_label(self.sidebar_tab == SidebarTab::Embedded, "Embedded")
                        .clicked()
                    {
                        self.sidebar_tab = SidebarTab::Embedded;
                        self.last_embedded_refresh = Some(std::time::Instant::now());
                        let _ = self.cmd_tx.send(BackendCmd::ListHostedRooms);
                    }
                });
                ui.separator();

                match self.sidebar_tab {
                    SidebarTab::Contacts => {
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
                            .max_height((ui.available_height() - 48.0).max(80.0))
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
                                                        .small_button(
                                                            egui::RichText::new("x")
                                                                .strong()
                                                                .color(egui::Color32::from_rgb(220, 80, 80)),
                                                        )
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
                            self.selected_room = None;
                            self.contacts[idx].unread_count = 0;
                            self.messages.clear();
                            let rid = self.contacts[idx].routing_id;
                            let _ = self.cmd_tx.send(BackendCmd::SelectContact(rid));
                        }
                    }
                    SidebarTab::Rooms => {
                        let mut newly_selected_room: Option<usize> = None;
                        let mut leave_room_id: Option<[u8; 32]> = None;
                        egui::ScrollArea::vertical()
                            .id_source("rooms_scroll")
                            .max_height((ui.available_height() - 48.0).max(80.0))
                            .show(ui, |ui| {
                                for (idx, room) in self.rooms.iter().enumerate() {
                                    let is_sel = self.selected_room == Some(idx);
                                    let bg = if is_sel {
                                        ui.visuals().selection.bg_fill
                                    } else {
                                        egui::Color32::TRANSPARENT
                                    };
                                    egui::Frame::none()
                                        .fill(bg)
                                        .inner_margin(egui::Margin::symmetric(6.0, 3.0))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                let lbl = egui::Label::new(
                                                    egui::RichText::new(format!("# {} [{}]", room.name, room.tier)),
                                                )
                                                .sense(egui::Sense::click());
                                                if ui.add(lbl).clicked() {
                                                    newly_selected_room = Some(idx);
                                                }
                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                    if ui.small_button("x").on_hover_text("Leave room").clicked() {
                                                        leave_room_id = Some(room.room_id);
                                                    }
                                                });
                                            });
                                        });
                                }
                            });
                        if let Some(rid) = leave_room_id {
                            let _ = self.cmd_tx.send(BackendCmd::LeaveRoom(rid));
                        } else if let Some(idx) = newly_selected_room {
                            self.selected_room = Some(idx);
                            self.selected_contact = None;
                            self.messages.clear();
                            let rid = self.rooms[idx].room_id;
                            let _ = self.cmd_tx.send(BackendCmd::SelectRoom(rid));
                        }
                    }
                    SidebarTab::Embedded => {
                        let should_refresh = self
                            .last_embedded_refresh
                            .map(|t| t.elapsed() >= std::time::Duration::from_secs(5))
                            .unwrap_or(true);
                        if should_refresh {
                            self.last_embedded_refresh = Some(std::time::Instant::now());
                            let _ = self.cmd_tx.send(BackendCmd::ListHostedRooms);
                        }
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Live Embedded Sites").small().strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("↻").on_hover_text("Refresh live sites").clicked() {
                                    self.last_embedded_refresh = Some(std::time::Instant::now());
                                    let _ = self.cmd_tx.send(BackendCmd::ListHostedRooms);
                                }
                            });
                        });
                        let embedded: Vec<_> = self
                            .hosted_rooms
                            .iter()
                            .filter(|e| e.embed_origin.is_some() && e.member_count > 0)
                            .cloned()
                            .collect();
                        egui::ScrollArea::vertical()
                            .id_source("embedded_sites_scroll")
                            .max_height((ui.available_height() - 48.0).max(80.0))
                            .show(ui, |ui| {
                                if embedded.is_empty() {
                                    ui.label(
                                        egui::RichText::new("No active site embeds right now.")
                                            .small()
                                            .weak(),
                                    );
                                } else {
                                    for entry in embedded {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.label(
                                                    egui::RichText::new(
                                                        entry.embed_origin.as_deref().unwrap_or("web"),
                                                    )
                                                    .strong(),
                                                );
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "#{} ({} online)",
                                                        entry.name, entry.member_count
                                                    ))
                                                    .small()
                                                    .weak(),
                                                );
                                            });
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui.small_button("Join").clicked() {
                                                        let _ = self.cmd_tx.send(
                                                            BackendCmd::CreateOrJoinRoom {
                                                                name: entry.name.clone(),
                                                                tier: entry.tier,
                                                                contract_hex: String::new(),
                                                                existing_room_id_hex: hex::encode(
                                                                    entry.room_id,
                                                                ),
                                                                hosted: entry.hosted,
                                                            },
                                                        );
                                                    }
                                                },
                                            );
                                        });
                                        ui.separator();
                                    }
                                }
                            });
                    }
                }

                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("＋ Contact").clicked() {
                        self.show_add_contact_modal = true;
                        self.add_contact_input.clear();
                        self.add_contact_alias.clear();
                        self.add_contact_error = None;
                    }
                    if ui.button("＋ Room").clicked() {
                        self.show_room_modal = true;
                        self.room_name_input.clear();
                        self.room_id_input.clear();
                        self.room_contract_input.clear();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("⚙").on_hover_text("Settings").clicked() {
                            self.settings_relay_input = self.relay_url.clone();
                            self.backup_exported_text = None;
                            self.show_settings_modal = true;
                        }
                        if self.web3_coatings_enabled {
                            let tk_btn_label = if self.thornkey_unlocked {
                                "🔑 Wallet"
                            } else {
                                "🔑"
                            };
                            if ui
                                .selectable_label(self.show_thornkey_panel, tk_btn_label)
                                .on_hover_text("Toggle ThornKey Wallet Panel")
                                .clicked()
                            {
                                self.show_thornkey_panel = !self.show_thornkey_panel;
                                if self.show_thornkey_panel
                                    && !self.thornkey_daemon_ready
                                    && !self.thornkey_daemon_starting
                                {
                                    self.thornkey_daemon_starting = true;
                                    let _ = self.cmd_tx.send(BackendCmd::ThornKeyEnsureDaemon {
                                        url: self.thornkey_url_input.clone(),
                                        token: self.thornkey_token_input.clone(),
                                    });
                                }
                            }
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

            if let Some(r_idx) = self.selected_room {
                if let Some(room) = self.rooms.get(r_idx).cloned() {
                    let room_id_hex = hex::encode(room.room_id);
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(egui::RichText::new(format!("# {}", room.name)).heading().strong());
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} · {} · Sender Keys E2EE · {}",
                                    room.tier,
                                    room.my_role,
                                    &room_id_hex[..12]
                                ))
                                .small()
                                .color(ui.visuals().weak_text_color()),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Copy Room ID").clicked() {
                                ui.output_mut(|o| o.copied_text = room_id_hex.clone());
                            }
                        });
                    });
                    ui.separator();

                    let avail_h = (ui.available_height() - 48.0).max(120.0);
                    egui::ScrollArea::vertical()
                        .id_source("room_messages_scroll")
                        .max_height(avail_h)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for msg in &self.messages {
                                let align = if msg.is_outbound {
                                    egui::Align::Max
                                } else {
                                    egui::Align::Min
                                };
                                ui.with_layout(egui::Layout::top_down(align), |ui| {
                                    let bg = if msg.is_outbound {
                                        egui::Color32::from_rgb(42, 82, 132)
                                    } else {
                                        egui::Color32::from_rgb(45, 48, 54)
                                    };
                                    egui::Frame::none()
                                        .fill(bg)
                                        .rounding(8.0)
                                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(&msg.sender_name)
                                                    .small()
                                                    .strong()
                                                    .color(egui::Color32::from_rgb(175, 200, 235)),
                                            );
                                            if let Some(env) = meduwire_crypto::MediaEnvelope::from_wire_text(&msg.text) {
                                                render_media_attachment(
                                                    ui,
                                                    ctx,
                                                    env,
                                                    egui::Color32::WHITE,
                                                    &self.downloaded_media,
                                                    &mut self.downloading_media,
                                                    &mut self.media_errors,
                                                    &mut self.image_textures,
                                                    &self.cmd_tx,
                                                    &mut self.status_banner,
                                                );
                                            } else {
                                                ui.label(
                                                    egui::RichText::new(&msg.text)
                                                        .color(egui::Color32::WHITE),
                                                );
                                            }
                                            ui.label(
                                                egui::RichText::new(format_utc_timestamp(msg.timestamp_unix))
                                                    .small()
                                                    .color(egui::Color32::from_rgb(185, 195, 210)),
                                            );
                                        });
                                });
                                ui.add_space(4.0);
                            }
                        });

                    ui.separator();
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.compose_text)
                                .hint_text("Message room (Sender Keys E2EE)...")
                                .desired_width((ui.available_width() - 108.0).max(100.0)),
                        );
                        if ui
                            .button("📎")
                            .on_hover_text("Send Encrypted File (Cloudflare R2)")
                            .clicked()
                        {
                            self.show_file_modal = true;
                        }
                        let send_clicked = ui.button("Send").clicked();
                        let enter_pressed =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (send_clicked || enter_pressed) && !self.compose_text.trim().is_empty() {
                            let text = self.compose_text.trim().to_string();
                            self.compose_text.clear();
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            self.messages.push(MessageEntry {
                                id: None,
                                sender_name: "You".to_string(),
                                text: text.clone(),
                                is_outbound: true,
                                timestamp_unix: now,
                            });
                            let _ = self.cmd_tx.send(BackendCmd::SendRoomMessage {
                                room_id: room.room_id,
                                text,
                            });
                            resp.request_focus();
                        }
                    });
                    return;
                }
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
                            if ui
                                .small_button(
                                    egui::RichText::new("Block")
                                        .color(egui::Color32::from_rgb(220, 80, 80)),
                                )
                                .on_hover_text("Block sender and purge session")
                                .clicked()
                            {
                                let _ = self.cmd_tx.send(BackendCmd::BlockContact(contact.routing_id));
                            }
                            ui.checkbox(&mut self.burn_on_tap, "Burn on Tap")
                                .on_hover_text("When enabled, clicking a message deletes it locally");
                        });
                    });
                    if contact.starknet_address.is_empty() || contact.display_name.starts_with("Peer ") {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Not in contacts:")
                                    .small()
                                    .color(egui::Color32::from_rgb(235, 180, 40)),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.unknown_alias_input)
                                    .hint_text("Enter name to save...")
                                    .desired_width(150.0),
                            );
                            if ui.small_button("Save Contact").clicked() {
                                let alias = self.unknown_alias_input.clone();
                                self.unknown_alias_input.clear();
                                let _ = self.cmd_tx.send(BackendCmd::SaveUnknownContact {
                                    routing_id: contact.routing_id,
                                    alias,
                                });
                            }
                        });
                    }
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
                                    let is_media = meduwire_crypto::MediaEnvelope::from_wire_text(&msg.text).is_some();
                                    let frame_resp = egui::Frame::none()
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
                        if let Some(env) = meduwire_crypto::MediaEnvelope::from_wire_text(&msg.text) {
                            render_media_attachment(
                                ui,
                                ctx,
                                env,
                                text_color,
                                &self.downloaded_media,
                                &mut self.downloading_media,
                                &mut self.media_errors,
                                &mut self.image_textures,
                                &self.cmd_tx,
                                &mut self.status_banner,
                            );
                        } else {
                            ui.label(
                                egui::RichText::new(&msg.text).color(text_color),
                            );
                        }
                                            });
                                        })
                                        .response;
                                    if self.burn_on_tap && !is_media && frame_resp.interact(egui::Sense::click()).clicked() {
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
                        let text_width = (ui.available_width() - 115.0).max(100.0);
                        ui.add_sized(
                            [text_width, input_height],
                            egui::TextEdit::multiline(&mut self.compose_text)
                                .hint_text("Type an encrypted message..."),
                        );
                        if ui
                            .add_sized([34.0, input_height], egui::Button::new("📎"))
                            .on_hover_text("Send Encrypted File (Cloudflare R2)")
                            .clicked()
                        {
                            self.show_file_modal = true;
                        }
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
                    ui.label("Display Name (shown in Rooms & Embedded Channels):");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.settings_name_input)
                                .desired_width(290.0),
                        );
                        if ui.button("Save").clicked() {
                            let _ = self.cmd_tx.send(BackendCmd::SetDisplayName(
                                self.settings_name_input.clone(),
                            ));
                        }
                    });
                    ui.add_space(6.0);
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
                    let relay_badge = if self.relay_url == DEFAULT_RELAY_URL {
                        "Verified Official Relay (relay.meduwire.com)"
                    } else {
                        "Custom / Self-Hosted Relay"
                    };
                    ui.label(egui::RichText::new(relay_badge).small().weak());
                    ui.horizontal(|ui| {
                        if ui.button("Save Relay & Reconnect").clicked() {
                            let new_url = self.settings_relay_input.trim().to_string();
                            if !new_url.is_empty() {
                                self.relay_url = new_url.clone();
                                let _ = self.cmd_tx.send(BackendCmd::Reconnect(new_url));
                            }
                            self.show_settings_modal = false;
                        }
                        if ui.button("Check for Updates").clicked() {
                            self.update_status_text = Some("Checking...".to_string());
                            let _ = self.cmd_tx.send(BackendCmd::CheckUpdates);
                        }
                    });
                    if let Some(status) = &self.update_status_text {
                        ui.label(egui::RichText::new(status).small());
                    }

                    ui.separator();
                    if ui
                        .checkbox(
                            &mut self.accept_unknown,
                            "Accept messages from anyone (unknown senders)",
                        )
                        .changed()
                    {
                        let _ = self
                            .cmd_tx
                            .send(BackendCmd::SetAcceptUnknown(self.accept_unknown));
                    }

                    ui.separator();
                    ui.label(egui::RichText::new("Blocked Contacts").strong());
                    if self.blocked_contacts.is_empty() {
                        ui.label(egui::RichText::new("No blocked contacts.").small().weak());
                    } else {
                        let blocked_list = self.blocked_contacts.clone();
                        egui::ScrollArea::vertical()
                            .id_source("blocked_contacts_scroll")
                            .max_height(100.0)
                            .show(ui, |ui| {
                                for b in blocked_list {
                                    ui.horizontal(|ui| {
                                        let rid_hex = hex::encode(b.routing_id);
                                        ui.label(format!("{} ({})", b.display_name, &rid_hex[..10]));
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Unblock").clicked() {
                                                    let _ = self.cmd_tx.send(
                                                        BackendCmd::UnblockContact(b.routing_id),
                                                    );
                                                }
                                            },
                                        );
                                    });
                                }
                            });
                    }

                    ui.separator();
                    ui.label(egui::RichText::new("Text Size (Ctrl + / - / 0 / Scroll)").strong());
                    ui.horizontal(|ui| {
                        let mut large_mode = self.font_scale >= 1.25;
                        if ui.checkbox(&mut large_mode, "Large Text").changed() {
                            self.font_scale = if large_mode { 1.3 } else { 1.0 };
                        }
                        if ui.small_button("-").clicked() {
                            self.font_scale = (self.font_scale - 0.1).clamp(0.8, 1.8);
                        }
                        ui.label(format!("{:.0}%", self.font_scale * 100.0));
                        if ui.small_button("+").clicked() {
                            self.font_scale = (self.font_scale + 0.1).clamp(0.8, 1.8);
                        }
                        if ui.small_button("Reset").clicked() {
                            self.font_scale = 1.0;
                        }
                    });
                    ui.add(egui::Slider::new(&mut self.font_scale, 0.8..=1.8).step_by(0.05));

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
                            ui_settings: meduwire_storage::BackupUiSettings {
                                display_name: if self.settings_name_input.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.settings_name_input.trim().to_string())
                                },
                                relay_url: Some(self.relay_url.clone()),
                                accept_unknown: Some(self.accept_unknown),
                                font_scale: Some(self.font_scale),
                            },
                        });
                    }
                    if let Some(blob) = &self.backup_exported_text {
                        if ui.button("Copy Backup Blob to Clipboard").clicked() {
                            ui.output_mut(|o| o.copied_text = blob.clone());
                        }
                    }

                    ui.separator();
                    ui.label(egui::RichText::new("MeduWire Pro ($7.99/mo SaaS)").strong());
                    if self.pro_active {
                        ui.label(
                            egui::RichText::new(format!("Active Plan: ⭐ {}", self.pro_plan))
                                .small()
                                .color(egui::Color32::from_rgb(50, 205, 50)),
                        );
                    } else {
                        ui.label(
                            egui::RichText::new("Current Plan: Free")
                                .small()
                                .weak(),
                        );
                    }
                    ui.horizontal(|ui| {
                        if self.pro_active {
                            if ui.button("Manage Subscription").clicked() {
                                let _ = self.cmd_tx.send(BackendCmd::OpenBillingPortal {
                                    billing_url: self.billing_url_input.clone(),
                                    routing_id_hex: self.routing_id_hex.clone(),
                                });
                            }
                        } else if ui.button("Upgrade to MeduWire Pro ($7.99/mo)").clicked() {
                            self.status_banner = Some("Opening Stripe Checkout...".into());
                            let _ = self.cmd_tx.send(BackendCmd::UpgradeToPro {
                                billing_url: self.billing_url_input.clone(),
                                routing_id_hex: self.routing_id_hex.clone(),
                            });
                        }
                        if ui.small_button("Refresh Status").clicked() {
                            let _ = self.cmd_tx.send(BackendCmd::CheckProStatus {
                                billing_url: self.billing_url_input.clone(),
                                routing_id_hex: self.routing_id_hex.clone(),
                            });
                        }
                    });

                    ui.separator();
                    ui.checkbox(
                        &mut self.web3_coatings_enabled,
                        "Heretic City / Web3 Coatings (ThornKey & Game of Shai)",
                    );
                    if !self.web3_coatings_enabled {
                        self.show_thornkey_panel = false;
                    }

                    if self.web3_coatings_enabled {
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new("ThornKey Coating (0x02 Starknet)").strong());
                        ui.horizontal(|ui| {
                            if ui.button("Open ThornKey Wallet Panel →").clicked() {
                                self.show_thornkey_panel = true;
                                self.show_settings_modal = false;
                                if !self.thornkey_daemon_ready && !self.thornkey_daemon_starting {
                                    self.thornkey_daemon_starting = true;
                                    let _ = self.cmd_tx.send(BackendCmd::ThornKeyEnsureDaemon {
                                        url: self.thornkey_url_input.clone(),
                                        token: self.thornkey_token_input.clone(),
                                    });
                                }
                            }
                            if ui.small_button("Advanced Manual Loopback").clicked() {
                                self.show_thornkey_advanced = !self.show_thornkey_advanced;
                            }
                        });
                        if self.show_thornkey_advanced {
                            ui.add_space(4.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.thornkey_url_input)
                                    .hint_text("http://127.0.0.1:4312")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.thornkey_token_input)
                                    .password(true)
                                    .hint_text("Bearer token")
                                    .desired_width(f32::INFINITY),
                            );
                            if ui.small_button("Connect Manual Loopback").clicked() {
                                self.thornkey_daemon_starting = true;
                                let _ = self.cmd_tx.send(BackendCmd::ThornKeyEnsureDaemon {
                                    url: self.thornkey_url_input.clone(),
                                    token: self.thornkey_token_input.clone(),
                                });
                            }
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

        if self.show_room_modal {
            let mut open = true;
            egui::Window::new("Create or Join Gated Room")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(360.0);
                    ui.label("Room Name:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.room_name_input)
                            .hint_text("e.g. Founders Lounge")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(4.0);
                    ui.label("Existing Room ID Hex (leave blank to create new):");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.room_id_input)
                            .hint_text("64-char hex room ID...")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                    ui.label("Permission Tier:");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.room_tier_idx, 0, "Free");
                        ui.selectable_value(&mut self.room_tier_idx, 1, "Paid (ERC-20)");
                        ui.selectable_value(&mut self.room_tier_idx, 2, "NFT Gated");
                        ui.selectable_value(&mut self.room_tier_idx, 3, "Admin Only");
                    });
                    if self.room_tier_idx == 1 || self.room_tier_idx == 2 {
                        ui.add_space(4.0);
                        ui.label("Starknet Mainnet Contract (0x...):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.room_contract_input)
                                .hint_text("0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7")
                                .desired_width(f32::INFINITY),
                        );
                    }
                    ui.add_space(4.0);
                    ui.checkbox(
                        &mut self.room_hosted_input,
                        "Pin as Hosted Channel (stays open when empty & listed publicly)",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Create / Join").clicked() {
                            let tier = match self.room_tier_idx {
                                1 => meduwire_crypto::RoomTier::Paid,
                                2 => meduwire_crypto::RoomTier::NftGated,
                                3 => meduwire_crypto::RoomTier::Admin,
                                _ => meduwire_crypto::RoomTier::Free,
                            };
                            let _ = self.cmd_tx.send(BackendCmd::CreateOrJoinRoom {
                                name: self.room_name_input.clone(),
                                tier,
                                contract_hex: self.room_contract_input.clone(),
                                existing_room_id_hex: self.room_id_input.clone(),
                                hosted: self.room_hosted_input,
                            });
                        }
                        if ui.button("Browse Hosted").clicked() {
                            let _ = self.cmd_tx.send(BackendCmd::ListHostedRooms);
                        }
                        if ui.button("Cancel").clicked() {
                            self.show_room_modal = false;
                        }
                    });
                    if !self.hosted_rooms.is_empty() {
                        ui.separator();
                        ui.label(egui::RichText::new("Hosted Channels on Relay").small().strong());
                        let hosted_copy = self.hosted_rooms.clone();
                        egui::ScrollArea::vertical()
                            .id_source("hosted_rooms_scroll")
                            .max_height(120.0)
                            .show(ui, |ui| {
                                for entry in hosted_copy {
                                    ui.horizontal(|ui| {
                                        ui.label(format!(
                                            "#{} [{}] ({} online)",
                                            entry.name,
                                            entry.tier.label(),
                                            entry.member_count
                                        ));
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.small_button("Join").clicked() {
                                                let _ = self.cmd_tx.send(BackendCmd::CreateOrJoinRoom {
                                                    name: entry.name.clone(),
                                                    tier: entry.tier,
                                                    contract_hex: String::new(),
                                                    existing_room_id_hex: hex::encode(entry.room_id),
                                                    hosted: true,
                                                });
                                            }
                                        });
                                    });
                                }
                            });
                    }
                });
            if !open {
                self.show_room_modal = false;
            }
        }

        if self.show_file_modal {
            let mut open = true;
            egui::Window::new("Send Encrypted File (Cloudflare R2)")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(380.0);
                    ui.label("Local File Path (or drag & drop a file into MeduWire):");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_path_input)
                            .hint_text("C:\\path\\to\\image.png")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(4.0);
                    ui.checkbox(&mut self.use_manual_r2_urls, "Use manual presigned PUT/GET URLs");
                    if self.use_manual_r2_urls {
                        ui.add_space(4.0);
                        ui.label("R2 Presigned PUT URL:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.file_put_url_input)
                                .hint_text("https://...r2.cloudflarestorage.com/...")
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(4.0);
                        ui.label("Public / Presigned GET URL:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.file_get_url_input)
                                .hint_text("https://r2.meduwire.com/...")
                                .desired_width(f32::INFINITY),
                        );
                    } else {
                        ui.add_space(4.0);
                        ui.label("R2 Media Gateway URL:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.media_gateway_input)
                                .hint_text("https://meduwire-media.meduwire.workers.dev")
                                .desired_width(f32::INFINITY),
                        );
                    }
                    if let Some(err) = &self.file_error {
                        ui.label(egui::RichText::new(err).small().color(egui::Color32::RED));
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Encrypt & Send").clicked() {
                            let fp = self
                                .file_path_input
                                .trim()
                                .trim_matches(|c| c == '"' || c == '\'')
                                .trim();
                            let gw = self.media_gateway_input.trim();
                            let put = self.file_put_url_input.trim();
                            let get = self.file_get_url_input.trim();
                            if fp.is_empty() {
                                self.file_error = Some("Enter a local file path. (Paste regular links directly in the chat box.)".into());
                            } else if !std::path::Path::new(fp).is_file() {
                                self.file_error = Some("Local file not found. (To share a web link, paste it in the normal message box.)".into());
                            } else if self.use_manual_r2_urls
                                && (put.is_empty()
                                    || get.is_empty()
                                    || (!put.starts_with("http://") && !put.starts_with("https://")))
                            {
                                self.file_error = Some("Manual mode requires valid http(s):// PUT and GET URLs.".into());
                            } else if !self.use_manual_r2_urls
                                && (!gw.starts_with("http://") && !gw.starts_with("https://"))
                            {
                                self.file_error = Some("Gateway URL must start with http:// or https://".into());
                            } else {
                                self.file_error = None;
                                self.status_banner = Some("Encrypting & uploading file...".into());
                                let gw_opt = if self.use_manual_r2_urls {
                                    None
                                } else {
                                    Some(gw.to_string())
                                };
                                if let Some(r_idx) = self.selected_room {
                                    if let Some(room) = self.rooms.get(r_idx) {
                                        let _ = self.cmd_tx.send(BackendCmd::SendEncryptedFile {
                                            target: room.room_id,
                                            is_room: true,
                                            file_path: fp.to_string(),
                                            gateway_url: gw_opt,
                                            put_url: put.to_string(),
                                            get_url: get.to_string(),
                                        });
                                    }
                                } else if let Some(c_idx) = self.selected_contact {
                                    if let Some(c) = self.contacts.get(c_idx) {
                                        let _ = self.cmd_tx.send(BackendCmd::SendEncryptedFile {
                                            target: c.routing_id,
                                            is_room: false,
                                            file_path: fp.to_string(),
                                            gateway_url: gw_opt,
                                            put_url: put.to_string(),
                                            get_url: get.to_string(),
                                        });
                                    }
                                }
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.show_file_modal = false;
                        }
                    });
                });
            if !open {
                self.show_file_modal = false;
            }
        }
    }

    fn render_thornkey_vault_controls(&mut self, ui: &mut egui::Ui, from_onboarding: bool) {
        if self.thornkey_daemon_starting {
            ui.label(egui::RichText::new("Starting silent ThornKey service...").small().weak());
            return;
        }
        if !self.thornkey_daemon_ready {
            if ui.button("Start ThornKey").clicked() {
                self.thornkey_daemon_starting = true;
                let _ = self.cmd_tx.send(BackendCmd::ThornKeyEnsureDaemon {
                    url: self.thornkey_url_input.clone(),
                    token: self.thornkey_token_input.clone(),
                });
            }
            return;
        }

        if let Some(err) = &self.thornkey_error {
            ui.label(egui::RichText::new(err).small().color(egui::Color32::RED));
        }

        if !self.thornkey_unlocked {
            if self.thornkey_has_vault {
                ui.label("Unlock ThornKey Vault");
                ui.add(
                    egui::TextEdit::singleline(&mut self.thornkey_pass_input)
                        .password(true)
                        .hint_text("Vault passphrase")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                let btn_text = if from_onboarding {
                    "Unlock & Sign In (0x02 Starknet)"
                } else {
                    "Unlock Wallet"
                };
                if ui.button(btn_text).clicked() {
                    let auto_sign_in = if from_onboarding {
                        let name = if self.display_name_input.trim().is_empty() {
                            "StarknetUser".to_string()
                        } else {
                            self.display_name_input.trim().to_string()
                        };
                        Some((self.relay_url.clone(), name))
                    } else {
                        None
                    };
                    self.thornkey_error = None;
                    let _ = self.cmd_tx.send(BackendCmd::ThornKeyUnlock {
                        url: self.thornkey_url_input.clone(),
                        token: self.thornkey_token_input.clone(),
                        passphrase: self.thornkey_pass_input.clone(),
                        auto_sign_in,
                    });
                }
            } else {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.thornkey_import_mode, false, "Create New");
                    ui.selectable_value(&mut self.thornkey_import_mode, true, "Import Key");
                });
                ui.add_space(4.0);
                if self.thornkey_import_mode {
                    ui.label("Starknet Private Key (0x...)");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.thornkey_import_pk_input)
                            .password(true)
                            .hint_text("0x...")
                            .desired_width(f32::INFINITY),
                    );
                }
                ui.label("Set Vault Passphrase (min 8 chars)");
                ui.add(
                    egui::TextEdit::singleline(&mut self.thornkey_pass_input)
                        .password(true)
                        .hint_text("Passphrase...")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                let btn_text = if from_onboarding {
                    "Create Wallet & Sign In (0x02)"
                } else if self.thornkey_import_mode {
                    "Import & Unlock"
                } else {
                    "Create ThornKey Wallet"
                };
                if ui.button(btn_text).clicked() {
                    let auto_sign_in = if from_onboarding {
                        let name = if self.display_name_input.trim().is_empty() {
                            "StarknetUser".to_string()
                        } else {
                            self.display_name_input.trim().to_string()
                        };
                        Some((self.relay_url.clone(), name))
                    } else {
                        None
                    };
                    self.thornkey_error = None;
                    let _ = self.cmd_tx.send(BackendCmd::ThornKeyCreateOrImport {
                        url: self.thornkey_url_input.clone(),
                        token: self.thornkey_token_input.clone(),
                        passphrase: self.thornkey_pass_input.clone(),
                        private_key: if self.thornkey_import_mode {
                            Some(self.thornkey_import_pk_input.clone())
                        } else {
                            None
                        },
                        auto_sign_in,
                    });
                }
            }
            return;
        }

        if let Some(addr) = &self.thornkey_address {
            let short = if addr.len() > 16 {
                format!("{}...{}", &addr[..8], &addr[addr.len() - 6..])
            } else {
                addr.clone()
            };
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(short).strong());
                if ui.small_button("Copy").clicked() {
                    ui.output_mut(|o| o.copied_text = addr.clone());
                }
            });
            if self.thornkey_deployed {
                ui.label(
                    egui::RichText::new("● Deployed (Starknet Mainnet)")
                        .small()
                        .color(egui::Color32::from_rgb(50, 205, 50)),
                );
            } else {
                ui.label(
                    egui::RichText::new("● Not Deployed (fund STRK, then Deploy)")
                        .small()
                        .color(egui::Color32::from_rgb(235, 180, 40)),
                );
                if self.thornkey_deploying {
                    ui.label(egui::RichText::new("Deploying account on-chain...").small().weak());
                } else if ui.small_button("Deploy Account (On-Chain)").clicked() {
                    self.thornkey_deploying = true;
                    self.thornkey_error = None;
                    let _ = self.cmd_tx.send(BackendCmd::ThornKeyDeployAccount {
                        url: self.thornkey_url_input.clone(),
                        token: self.thornkey_token_input.clone(),
                    });
                }
            }
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Balances (Mainnet)").strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Refresh").clicked() {
                    let _ = self.cmd_tx.send(BackendCmd::ThornKeyFetchBalances {
                        url: self.thornkey_url_input.clone(),
                        token: self.thornkey_token_input.clone(),
                    });
                }
            });
        });
        if self.thornkey_balances.is_empty() {
            ui.label(egui::RichText::new("Loading balances...").small().weak());
        } else {
            for (sym, amt) in &self.thornkey_balances {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(sym).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(amt);
                    });
                });
            }
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Sign In 0x02").clicked() {
                let name = if from_onboarding {
                    self.display_name_input.clone()
                } else {
                    self.settings_name_input.clone()
                };
                let _ = self.cmd_tx.send(BackendCmd::ThornKeyConnect {
                    url: self.thornkey_url_input.clone(),
                    token: self.thornkey_token_input.clone(),
                    relay_url: self.relay_url.clone(),
                    display_name: name,
                });
            }
            if ui.button("Lock").clicked() {
                let _ = self.cmd_tx.send(BackendCmd::ThornKeyLock {
                    url: self.thornkey_url_input.clone(),
                    token: self.thornkey_token_input.clone(),
                });
            }
        });

        if !from_onboarding {
            ui.separator();
            ui.label(egui::RichText::new("🎲 Sweepstakes · Game of Shai").small().strong());
            ui.label(egui::RichText::new("0.50 sXRP per ticket").small().weak());
            if let Some(st) = &self.sweepstakes_status {
                ui.label(
                    egui::RichText::new(format!(
                        "Tickets Left: {} · Your Lots: {} · Free: {}",
                        st.tickets_remaining, st.owned_lots, st.free_lots
                    ))
                    .small(),
                );
            }
            ui.horizontal(|ui| {
                if ui.small_button("Buy 1 Lot (0.50 sXRP)").clicked() {
                    if self.sweepstakes_contract_input.trim().is_empty() {
                        self.show_sweepstakes_contracts = true;
                        self.thornkey_error = Some("Enter Sweepstakes contract 0x... first.".into());
                    } else if let Some(addr) = self.thornkey_address.clone() {
                        self.thornkey_error = None;
                        let _ = self.cmd_tx.send(BackendCmd::BuySweepstakesLots {
                            url: self.thornkey_url_input.clone(),
                            token: self.thornkey_token_input.clone(),
                            sweepstakes_contract: self.sweepstakes_contract_input.clone(),
                            game_contract: self.gos_contract_input.clone(),
                            player_address: addr,
                            count: 1,
                        });
                    }
                }
                if ui.small_button("Play GoS ↗").clicked() {
                    let gos_url = std::env::var("MEDUWIRE_GOS_URL").unwrap_or_else(|_| {
                        r"C:\Users\w11gpt\source\repos\GameOfShai\dist\index.html".to_string()
                    });
                    open_path_in_os(std::path::Path::new(&gos_url), false);
                }
            });
            ui.horizontal(|ui| {
                if ui.small_button("Refresh Lots").clicked() {
                    if let Some(addr) = self.thornkey_address.clone() {
                        if !self.sweepstakes_contract_input.trim().is_empty() {
                            let _ = self.cmd_tx.send(BackendCmd::FetchSweepstakesStatus {
                                sweepstakes_contract: self.sweepstakes_contract_input.clone(),
                                game_contract: self.gos_contract_input.clone(),
                                player_address: addr,
                            });
                        }
                    }
                }
                if ui.small_button("Contracts").clicked() {
                    self.show_sweepstakes_contracts = !self.show_sweepstakes_contracts;
                }
            });
            if self.show_sweepstakes_contracts {
                ui.add(
                    egui::TextEdit::singleline(&mut self.sweepstakes_contract_input)
                        .hint_text("Sweepstakes contract 0x...")
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.gos_contract_input)
                        .hint_text("GameOfShai contract 0x...")
                        .desired_width(f32::INFINITY),
                );
            }

            ui.separator();
            ui.label(egui::RichText::new("ThornKey Portable Backup").small().strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.thornkey_backup_pass_input)
                    .password(true)
                    .hint_text("Backup passphrase (min 8 chars)")
                    .desired_width(f32::INFINITY),
            );
            if ui.small_button("Export ThornKey Backup").clicked() {
                let _ = self.cmd_tx.send(BackendCmd::ThornKeyExportBackup {
                    url: self.thornkey_url_input.clone(),
                    token: self.thornkey_token_input.clone(),
                    backup_passphrase: self.thornkey_backup_pass_input.clone(),
                });
            }
            if let Some(blob) = &self.thornkey_backup_exported {
                if ui.small_button("Copy ThornKey Backup").clicked() {
                    ui.output_mut(|o| o.copied_text = blob.clone());
                }
            }
        }
    }

    fn render_thornkey_panel(&mut self, ctx: &egui::Context) {
        if !self.show_thornkey_panel {
            return;
        }
        egui::SidePanel::right("thornkey_panel")
            .resizable(true)
            .default_width(270.0)
            .min_width(230.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("🔑 ThornKey").heading().strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✕").clicked() {
                            self.show_thornkey_panel = false;
                        }
                    });
                });
                ui.label(
                    egui::RichText::new("Starknet Mainnet · Heretic City")
                        .small()
                        .weak(),
                );
                ui.separator();
                self.render_thornkey_vault_controls(ui, false);
            });
    }
}

impl Drop for MeduWireApp {
    fn drop(&mut self) {
        if let Ok(mut g) = self.thornkey_child.lock() {
            if let Some(mut c) = g.take() {
                let _ = c.kill();
            }
        }
    }
}

impl eframe::App for MeduWireApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_ui_events();
        let _ = &self.rt;

        // Quality-of-life text zoom gestures: Ctrl + / Ctrl - / Ctrl 0 / Ctrl + MouseWheel
        ctx.input(|i| {
            if i.modifiers.ctrl {
                if i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals) {
                    self.font_scale = (self.font_scale + 0.1).clamp(0.8, 1.8);
                }
                if i.key_pressed(egui::Key::Minus) {
                    self.font_scale = (self.font_scale - 0.1).clamp(0.8, 1.8);
                }
                if i.key_pressed(egui::Key::Num0) {
                    self.font_scale = 1.0;
                }
                if i.raw_scroll_delta.y.abs() > 0.1 {
                    let step = if i.raw_scroll_delta.y > 0.0 { 0.05 } else { -0.05 };
                    self.font_scale = (self.font_scale + step).clamp(0.8, 1.8);
                }
            }
        });
        ctx.set_zoom_factor(self.font_scale);

        if !self.onboarded {
            self.render_onboarding(ctx);
        } else {
            let dropped = ctx.input(|i| i.raw.dropped_files.clone());
            if let Some(file) = dropped.into_iter().find(|f| f.path.is_some()) {
                if let Some(path) = file.path {
                    if path.is_file()
                        && (self.selected_contact.is_some()
                            || self.selected_room.is_some()
                            || self.show_file_modal)
                    {
                        self.file_path_input = path.to_string_lossy().to_string();
                        self.file_error = None;
                        self.show_file_modal = true;
                    }
                }
            }
            self.render_sidebar(ctx);
            if self.web3_coatings_enabled {
                self.render_thornkey_panel(ctx);
            }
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
        .filter(|r| !r.blocked)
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

fn load_blocked_contacts_from_storage(storage: &Storage) -> Vec<ContactEntry> {
    storage
        .list_blocked_contacts()
        .unwrap_or_default()
        .into_iter()
        .map(|r| ContactEntry {
            display_name: r.display_name,
            routing_id: r.routing_id,
            starknet_address: r.starknet_address,
            is_starknet_verified: false,
            unread_count: 0,
        })
        .collect()
}

fn load_rooms_from_storage(storage: &Storage) -> Vec<RoomEntry> {
    storage
        .list_rooms()
        .unwrap_or_default()
        .into_iter()
        .map(|r| RoomEntry {
            room_id: r.room_id,
            name: r.name,
            tier: r.tier,
            my_role: r.my_role,
        })
        .collect()
}

async fn forward_client_events(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<ClientEvent>,
    ui_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
    is_starknet: bool,
) {
    while let Some(ev) = rx.recv().await {
        match ev {
            ClientEvent::Connected => {
                let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Connected));
            }
            ClientEvent::Disconnected(reason) => {
                let _ = ui_tx.send(UiEvent::Status(ConnectionStatus::Disconnected));
                let msg = if is_starknet && reason.contains("closed by relay") {
                    "Starknet 0x02 auth rejected by relay — your Starknet account must be deployed & funded on Starknet Mainnet (on-chain ISRC-6 check). Use a Local Account (0x01) or fund/deploy your ThornKey account first.".to_string()
                } else {
                    format!("Disconnected: {reason}")
                };
                let _ = ui_tx.send(UiEvent::Error(msg));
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
            ClientEvent::RoomMessageReceived {
                room_id,
                sender,
                sender_alias,
                sender_source,
                plaintext,
                timestamp,
                ..
            } => {
                let _ = ui_tx.send(UiEvent::InboundRoomMessage {
                    room_id,
                    sender,
                    sender_alias,
                    sender_source,
                    plaintext,
                    timestamp,
                });
            }
            ClientEvent::HostedRoomsListed(list) => {
                let _ = ui_tx.send(UiEvent::HostedRoomsLoaded(list));
            }
            ClientEvent::DeliveryBlocked { peer } => {
                let _ = ui_tx.send(UiEvent::DeliveryBlocked(peer));
            }
            _ => {}
        }
        ctx.request_repaint();
    }
}
