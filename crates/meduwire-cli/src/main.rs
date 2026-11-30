use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use meduwire_cli::{ClientEvent, MessengerClient};
use meduwire_storage::Storage;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut args = std::env::args().skip(1);
    let mut db_path = "meduwire.db".to_string();
    let mut relay_url = "wss://relay.meduwire.com".to_string();
    let mut name = "Anon".to_string();
    let mut starknet_addr: Option<String> = None;
    let mut starknet_sig: Option<String> = None;
    let mut export_challenge = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--db" => {
                if let Some(val) = args.next() {
                    db_path = val;
                }
            }
            "--relay" => {
                if let Some(val) = args.next() {
                    relay_url = val;
                }
            }
            "--name" => {
                if let Some(val) = args.next() {
                    name = val;
                }
            }
            "--starknet" => {
                if let Some(val) = args.next() {
                    starknet_addr = Some(val);
                }
            }
            "--sig" => {
                if let Some(val) = args.next() {
                    starknet_sig = Some(val);
                }
            }
            "export-snip12-challenge" | "--export-snip12-challenge" => {
                export_challenge = true;
            }
            "-h" | "--help" => {
                println!("Usage: meduwire [--db <path>] [--relay <ws_url>] [--name <alias>] [--starknet <0xaddr> [--sig <hex>]] [export-snip12-challenge]");
                return Ok(());
            }
            _ => {}
        }
    }

    println!("============================================================");
    println!("  MeduWire — by Heretic City (CLI)");
    println!("  Alias:    {}", name);
    println!("  Database: {}", db_path);
    println!("  Relay:    {}", relay_url);
    println!("============================================================");

    let storage = Storage::open(&db_path)?;
    let mut client = if let Some(addr) = starknet_addr.as_deref() {
        MessengerClient::init_starknet(storage, &relay_url, &name, addr, starknet_sig.as_deref())?
    } else {
        MessengerClient::init_local(storage, &relay_url, &name)?
    };

    if export_challenge {
        println!("SNIP-12 Challenge Hash: {}", client.export_snip12_challenge());
        return Ok(());
    }

    let routing_id_hex = hex::encode(client.routing_id());
    let sn_addr_hex = hex::encode(client.starknet_address);

    println!("Identity Initialized:");
    println!("  Routing ID:       {}", routing_id_hex);
    println!("  Starknet Address: {}", sn_addr_hex);
    println!("  Device Cert Nonce: {}", client.cert.nonce);
    println!("------------------------------------------------------------");

    println!("Connecting to relay at {}...", relay_url);
    match client.connect().await {
        Ok(()) => println!("[+] Connected & Authenticated to relay!"),
        Err(e) => println!("[-] Failed to connect to relay: {}. Running in offline mode.", e),
    }

    println!("\nCommands:");
    println!("  /whoami                          Display identity and cert expiry");
    println!("  /cert export                     Output hex & base64 DeviceCert");
    println!("  /cert import <blob> [alias]      Verify and cache a peer's DeviceCert");
    println!("  /msg <routing_id_or_alias> <msg> Encrypt and send message");
    println!("  /revoke                          Bump nonce and broadcast REVOKE_BELOW");
    println!("  /quit                            Exit client\n");

    let mut event_rx = client.event_rx.take().unwrap();
    let (input_tx, mut input_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    // Stdout / Stdin thread
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut handle = stdin.lock();
        loop {
            print!("> ");
            let _ = io::stdout().flush();
            let mut line = String::new();
            if handle.read_line(&mut line).is_err() || line.is_empty() {
                break;
            }
            if input_tx.send(line.trim().to_string()).is_err() {
                break;
            }
        }
    });

    let mut alias_map: HashMap<String, [u8; 32]> = HashMap::new();
    let mut burn_on_read = false;
    let mut show_utc = true;
    let mut logged_in = true;

    fn format_utc_timestamp(unix_secs: u64) -> String {
        let secs_of_day = unix_secs % 86_400;
        let hour = secs_of_day / 3_600;
        let minute = (secs_of_day % 3_600) / 60;
        let second = secs_of_day % 60;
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
        format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", year, m, d, hour, minute, second)
    }

    loop {
        tokio::select! {
            Some(event) = event_rx.recv() => {
                match event {
                    ClientEvent::Connected => {
                        println!("\n[+] Relay stream active.");
                        print!("> ");
                        let _ = io::stdout().flush();
                    }
                    ClientEvent::Disconnected(reason) => {
                        println!("\n[-] Relay disconnected: {}", reason);
                        print!("> ");
                        let _ = io::stdout().flush();
                    }
                    ClientEvent::MessageReceived { sender, plaintext, counter, timestamp } => {
                        let sender_hex = hex::encode(sender);
                        let display_name = alias_map.iter()
                            .find(|(_, &rid)| rid == sender)
                            .map(|(a, _)| a.as_str())
                            .unwrap_or(&sender_hex[..12]);
                        let ts_tag = if show_utc {
                            format!(" [{}]", format_utc_timestamp(timestamp))
                        } else {
                            String::new()
                        };
                        let burn_tag = if burn_on_read {
                            if let Ok(rows) = client.storage.load_messages(&sender, 10) {
                                if let Some(row) = rows.iter().rev().find(|r| r.counter == counter && r.direction == "received") {
                                    let _ = client.storage.delete_message(row.id);
                                }
                            }
                            " [BURNED]"
                        } else {
                            ""
                        };
                        println!("\n[<-- MSG from {} (ctr {}){}{}]: {}", display_name, counter, ts_tag, burn_tag, plaintext);
                        print!("> ");
                        let _ = io::stdout().flush();
                    }
                    ClientEvent::DeliveryAckReceived { peer, counter } => {
                        let peer_hex = hex::encode(peer);
                        println!("\n[✓ ACK]: Message {} delivered to {}", counter, &peer_hex[..12]);
                        print!("> ");
                        let _ = io::stdout().flush();
                    }
                    ClientEvent::RevocationReceived { sender, min_nonce } => {
                        let sender_hex = hex::encode(sender);
                        println!("\n[! REVOKE]: Peer {} revoked nonces below {}", &sender_hex[..12], min_nonce);
                        print!("> ");
                        let _ = io::stdout().flush();
                    }
                    ClientEvent::PeerCertImported(contact) => {
                        println!("\n[+] Contact saved: {}", contact.display_name);
                        print!("> ");
                        let _ = io::stdout().flush();
                    }
                }
            }
            Some(line) = input_rx.recv() => {
                if line.is_empty() {
                    continue;
                }

                if line == "/quit" || line == "/exit" {
                    println!("Shutting down...");
                    client.disconnect();
                    break;
                } else if line == "/whoami" {
                    println!("Whoami:");
                    println!("  Starknet Address: 0x{}", hex::encode(client.starknet_address));
                    println!("  Routing ID:       {}", hex::encode(client.routing_id()));
                    println!("  Device Sign PK:   {}", hex::encode(client.keys.sign_pk));
                    println!("  Cert Nonce:       {}", client.cert.nonce);
                    println!("  Cert Issued At:   {} unix", client.cert.issued_at);
                    println!("  Cert Expires At:  {} unix", client.cert.expires_at);
                } else if line == "/cert export" {
                    println!("--- Invite URI ---");
                    println!("{}", client.export_invite_uri());
                    println!("--- Base64 ---");
                    println!("{}", client.export_cert_base64());
                } else if line.starts_with("/cert import ") {
                    let parts: Vec<&str> = line[13..].split_whitespace().collect();
                    if parts.is_empty() {
                        println!("Usage: /cert import <hex_or_base64_blob> [alias]");
                        continue;
                    }
                    let blob = parts[0];
                    match client.import_peer_cert(blob) {
                        Ok(peer_cert) => {
                            let rid = peer_cert.routing_id();
                            let rid_hex = hex::encode(rid);
                            println!("[+] Peer cert imported successfully!");
                            println!("    Routing ID: {}", rid_hex);
                            println!("    Nonce:      {}", peer_cert.nonce);
                            if parts.len() > 1 {
                                let alias = parts[1].to_string();
                                alias_map.insert(alias.clone(), rid);
                                println!("    Aliased as: {}", alias);
                            }
                        }
                        Err(e) => {
                            println!("[-] Failed to import cert: {}", e);
                        }
                    }
                } else if line.starts_with("/msg ") {
                    let rest = &line[5..];
                    let mut parts = rest.splitn(2, ' ');
                    let target_str = parts.next().unwrap_or("");
                    let text = parts.next().unwrap_or("");

                    if target_str.is_empty() || text.is_empty() {
                        println!("Usage: /msg <routing_id_or_alias> <message>");
                        continue;
                    }

                    let target_rid: Option<[u8; 32]> = if let Some(&rid) = alias_map.get(target_str) {
                        Some(rid)
                    } else if let Ok(bytes) = hex::decode(target_str) {
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            Some(arr)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    match target_rid {
                        Some(rid) => {
                            match client.send_msg(&rid, text).await {
                                Ok(ctr) => println!("[-->] Sent frame (counter {})", ctr),
                                Err(e) => println!("[-] Send failed: {}", e),
                            }
                        }
                        None => {
                            println!("[-] Unknown routing_id or alias '{}'", target_str);
                        }
                    }
                } else if line == "/revoke" {
                    match client.revoke().await {
                        Ok(new_nonce) => println!("[+] Revoked! New cert nonce: {}", new_nonce),
                        Err(e) => println!("[-] Revocation failed: {}", e),
                    }
                } else if line.starts_with("/contact remove ") {
                    let target_str = line[16..].trim();
                    let target_rid: Option<[u8; 32]> = if let Some(&rid) = alias_map.get(target_str) {
                        Some(rid)
                    } else if let Ok(bytes) = hex::decode(target_str) {
                        bytes.try_into().ok()
                    } else {
                        None
                    };
                    match target_rid {
                        Some(rid) => match client.storage.delete_contact(&rid) {
                            Ok(()) => {
                                alias_map.retain(|_, v| *v != rid);
                                println!("[+] Contact removed.");
                            }
                            Err(e) => println!("[-] Failed to remove contact: {}", e),
                        },
                        None => println!("[-] Unknown routing_id or alias '{}'", target_str),
                    }
                } else if line.starts_with("/backup ") {
                    let pass = line[8..].trim();
                    match client.storage.export_identity_backup(pass) {
                        Ok(blob) => println!("--- Encrypted Identity Backup ---\n{}", blob),
                        Err(e) => println!("[-] Backup failed: {}", e),
                    }
                } else if line.starts_with("/restore ") {
                    let parts: Vec<&str> = line[9..].splitn(2, ' ').collect();
                    if parts.len() != 2 {
                        println!("Usage: /restore <meduwire-backup-v1:...> <passphrase>");
                    } else {
                        match client.storage.import_identity_backup(parts[0], parts[1].trim()) {
                            Ok(()) => println!("[+] Identity restored to DB! Restart meduwire CLI to load."),
                            Err(e) => println!("[-] Restore failed: {}", e),
                        }
                    }
                } else if line == "/logout" {
                    client.disconnect();
                    logged_in = false;
                    println!("[+] Logged out (relay disconnected). Use /login to reconnect.");
                } else if line == "/login" {
                    if logged_in {
                        println!("[*] Already logged in.");
                    } else {
                        match client.connect().await {
                            Ok(()) => {
                                logged_in = true;
                                println!("[+] Logged back in & authenticated to relay!");
                            }
                            Err(e) => println!("[-] Login failed: {}", e),
                        }
                    }
                } else if line == "/burn" || line == "/toggle burn" {
                    burn_on_read = !burn_on_read;
                    println!("[*] Burn-on-read: {}", if burn_on_read { "ON" } else { "OFF" });
                } else if line == "/utc" || line == "/toggle utc" {
                    show_utc = !show_utc;
                    println!("[*] UTC timestamps: {}", if show_utc { "ON" } else { "OFF" });
                } else if line.starts_with("/toggle ") {
                    println!("Usage: /toggle <burn|utc>");
                } else {
                    println!("[-] Unrecognised command. Type /whoami, /cert export, /cert import, /contact remove, /msg, /revoke, /toggle <burn|utc>, /backup, /restore, /logout, /login, or /quit");
                }
            }
        }
    }

    Ok(())
}
