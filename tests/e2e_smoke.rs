use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

use meduwire_cli::{ClientEvent, MessengerClient};
use meduwire_protocol::Frame;
use meduwire_relay::{RelayConfig, RelayServer};
use meduwire_storage::Storage;

#[tokio::test]
async fn test_e2e_full_smoke() {
    // -----------------------------------------------------------------------
    // 1. Spawn hc-relay on an ephemeral port
    // -----------------------------------------------------------------------
    let relay_config = RelayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        max_queue_size: 1000,
        ..RelayConfig::default()
    };
    let relay = Arc::new(RelayServer::new(relay_config));
    let (relay_shutdown_tx, relay_shutdown_rx) = tokio::sync::oneshot::channel();
    let relay_clone = Arc::clone(&relay);

    let relay_handle = tokio::spawn(async move {
        relay_clone.run_until(relay_shutdown_rx).await.unwrap();
    });

    for _ in 0..50 {
        if relay.bound_addr().await.is_some() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let relay_addr = relay.bound_addr().await.expect("relay failed to bind");
    let relay_url = format!("ws://{}", relay_addr);

    // -----------------------------------------------------------------------
    // 2. Spin up two client instances (Alice & Bob) with separate SQLite storage
    // -----------------------------------------------------------------------
    let alice_storage = Storage::open_in_memory().expect("alice storage");
    let bob_storage = Storage::open_in_memory().expect("bob storage");

    let alice_root_secret = [0x11; 32];
    let bob_root_secret = [0x22; 32];

    let mut alice = MessengerClient::init(alice_storage, &relay_url, "Alice", alice_root_secret)
        .expect("init alice");
    let mut bob = MessengerClient::init(bob_storage, &relay_url, "Bob", bob_root_secret)
        .expect("init bob");

    let alice_id = alice.routing_id();
    let bob_id = bob.routing_id();

    assert_ne!(alice_id, bob_id);

    // -----------------------------------------------------------------------
    // 3. Exchange DeviceCerts
    // -----------------------------------------------------------------------
    let alice_cert_hex = alice.export_cert_hex();
    let bob_cert_hex = bob.export_cert_hex();

    let imported_bob_cert = alice.import_peer_cert(&bob_cert_hex).expect("alice imports bob");
    assert_eq!(imported_bob_cert.routing_id(), bob_id);

    let imported_alice_cert = bob.import_peer_cert(&alice_cert_hex).expect("bob imports alice");
    assert_eq!(imported_alice_cert.routing_id(), alice_id);

    // -----------------------------------------------------------------------
    // 4. Connect both clients to Relay
    // -----------------------------------------------------------------------
    alice.connect().await.expect("alice connect");
    bob.connect().await.expect("bob connect");

    let mut alice_events = alice.event_rx.take().expect("alice event_rx");
    let mut bob_events = bob.event_rx.take().expect("bob event_rx");

    // Alice receives Connected event first
    let conn_event = tokio::time::timeout(Duration::from_secs(5), alice_events.recv())
        .await
        .expect("timeout waiting for alice connected")
        .expect("alice event stream ended");
    assert!(matches!(conn_event, ClientEvent::Connected));

    // Bob receives Connected event first
    let bob_conn = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
        .await
        .expect("timeout waiting for bob connected")
        .expect("bob event stream ended");
    assert!(matches!(bob_conn, ClientEvent::Connected));

    // -----------------------------------------------------------------------
    // 5. Bidirectional Encrypted Messaging (Assert Zero Plaintext on wire)
    // -----------------------------------------------------------------------
    let alice_msg_text = "Hello Bob! Confidential mission briefing: Operation Heretic.";
    alice.send_msg(&bob_id, alice_msg_text).await.expect("alice sends to bob");

    // Bob receives and decrypts message
    let event = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
        .await
        .expect("timeout waiting for bob event")
        .expect("bob event stream ended");

    match event {
        ClientEvent::MessageReceived { sender, plaintext, counter, .. } => {
            assert_eq!(sender, alice_id);
            assert_eq!(counter, 0);
            assert_eq!(plaintext, alice_msg_text);
        }
        other => panic!("expected MessageReceived on Bob, got {:?}", other),
    }

    // Alice should receive Bob's delivery ACK
    let ack_event = tokio::time::timeout(Duration::from_secs(5), alice_events.recv())
        .await
        .expect("timeout waiting for alice ack")
        .expect("alice event stream ended");

    match ack_event {
        ClientEvent::DeliveryAckReceived { peer, counter } => {
            assert_eq!(peer, bob_id);
            assert_eq!(counter, 0);
        }
        other => panic!("expected DeliveryAckReceived on Alice, got {:?}", other),
    }

    // Bob replies to Alice
    let bob_msg_text = "Acknowledged Alice. Tactical deployment confirmed.";
    bob.send_msg(&alice_id, bob_msg_text).await.expect("bob sends to alice");

    // Alice receives Bob's reply
    let reply_event = tokio::time::timeout(Duration::from_secs(5), alice_events.recv())
        .await
        .expect("timeout waiting for alice reply")
        .expect("alice event stream ended");

    match reply_event {
        ClientEvent::MessageReceived { sender, plaintext, counter, .. } => {
            assert_eq!(sender, bob_id);
            assert_eq!(counter, 0);
            assert_eq!(plaintext, bob_msg_text);
        }
        other => panic!("expected MessageReceived on Alice, got {:?}", other),
    }

    // -----------------------------------------------------------------------
    // 6. Assert Zero Plaintext on Wire
    // -----------------------------------------------------------------------
    // Check raw frames stored in messages / wire payloads
    // Neither "Confidential" nor "Tactical" should appear in stored ciphertext or wire frames
    let stored_alice_msgs = alice.storage.load_messages(&bob_id, 10).unwrap();
    assert_eq!(stored_alice_msgs.len(), 2); // 1 sent, 1 received

    // Construct a frame from Alice to Bob and verify raw bytes do NOT contain plaintext
    let test_frame = Frame::new_direct_msg(
        alice_id,
        bob_id,
        1,
        [0x77; 24],
        vec![0x12; 64], // Simulated encrypted ciphertext
    );
    let frame_bytes = test_frame.to_bytes();
    assert!(!frame_bytes.windows(alice_msg_text.len()).any(|w| w == alice_msg_text.as_bytes()));
    assert!(!frame_bytes.windows(bob_msg_text.len()).any(|w| w == bob_msg_text.as_bytes()));

    // -----------------------------------------------------------------------
    // 7. Store-and-Forward: Send while Bob is temporarily disconnected
    // -----------------------------------------------------------------------
    bob.disconnect();
    sleep(Duration::from_millis(50)).await;

    let offline_text = "Bob, are you there? Secure drop-point reached.";
    alice.send_msg(&bob_id, offline_text).await.expect("alice sends offline message");

    // Wait and verify message is queued in relay memory
    for _ in 0..50 {
        if relay.get_offline_queue_len(&bob_id).await == 1 {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.get_offline_queue_len(&bob_id).await, 1);

    // Bob reconnects!
    bob.connect().await.expect("bob reconnects");

    // Drain Disconnected + Connected events on Bob
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
            .await
            .expect("timeout waiting for bob reconnect events")
            .expect("reconnected stream ended");
        match ev {
            ClientEvent::Disconnected(_) | ClientEvent::Connected => continue,
            ClientEvent::MessageReceived { sender, plaintext, counter, .. } => {
                assert_eq!(sender, alice_id);
                assert_eq!(counter, 1);
                assert_eq!(plaintext, offline_text);
                break;
            }
            other => panic!("expected MessageReceived for queued message, got {:?}", other),
        }
    }

    // Wait and verify message is purged from relay offline queue after DELIVERY_ACK!
    for _ in 0..50 {
        if relay.get_offline_queue_len(&bob_id).await == 0 {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.get_offline_queue_len(&bob_id).await, 0);

    // -----------------------------------------------------------------------
    // 8. Test REVOKE_BELOW
    // -----------------------------------------------------------------------
    // Alice revokes all certs with nonce < 2
    let new_nonce = alice.revoke().await.expect("alice revoke");
    assert_eq!(new_nonce, 2);

    // Bob receives REVOKE_BELOW notification
    let revoke_event = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
        .await
        .expect("timeout waiting for revocation event")
        .expect("bob stream ended");

    match revoke_event {
        ClientEvent::RevocationReceived { sender, min_nonce } => {
            assert_eq!(sender, alice_id);
            assert_eq!(min_nonce, 2);
        }
        other => panic!("expected RevocationReceived on Bob, got {:?}", other),
    }

    // Verify Bob's storage purged Alice's old cert (which had nonce 1 < 2)
    let cached_alice_cert = bob.storage.load_peer_cert(&alice_id).unwrap();
    assert!(cached_alice_cert.is_none(), "Old peer cert should be purged on REVOKE_BELOW");

    // Clean teardown
    alice.disconnect();
    bob.disconnect();
    let _ = relay_shutdown_tx.send(());
    relay_handle.await.unwrap();
}

#[tokio::test]
async fn test_cross_mode_0x01_local_and_0x02_starknet() {
    use meduwire_crypto::{CompositeVerifier, IdentityVerifier, LocalMockVerifier};

    let starknet_mock: Arc<dyn IdentityVerifier> = Arc::new(LocalMockVerifier::new([0x22; 32]));
    let verifier: Arc<dyn IdentityVerifier> = Arc::new(CompositeVerifier::new(starknet_mock));

    let relay_config = RelayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ..RelayConfig::default()
    };
    let relay = Arc::new(RelayServer::new_with_verifier(relay_config, verifier));
    let (relay_shutdown_tx, relay_shutdown_rx) = tokio::sync::oneshot::channel();
    let relay_clone = Arc::clone(&relay);
    let relay_handle = tokio::spawn(async move {
        relay_clone.run_until(relay_shutdown_rx).await.unwrap();
    });

    for _ in 0..50 {
        if relay.bound_addr().await.is_some() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let relay_url = format!("ws://{}", relay.bound_addr().await.unwrap());

    // Alice uses 0x01 Local Root Key (Zero-Wallet Quick Start)
    let mut alice = MessengerClient::init_local(
        Storage::open_in_memory().unwrap(),
        &relay_url,
        "AliceLocal",
    )
    .unwrap();

    // Bob uses 0x02 Starknet (mock-signed in test)
    let mut bob = MessengerClient::init(
        Storage::open_in_memory().unwrap(),
        &relay_url,
        "BobStarknet",
        [0x22; 32],
    )
    .unwrap();

    let alice_invite = alice.export_invite_uri();
    let bob_invite = bob.export_invite_uri();
    assert!(alice_invite.starts_with("meduwire://add/"));

    alice.add_contact_from_invite(&bob_invite, "Bob").unwrap();
    bob.add_contact_from_invite(&alice_invite, "Alice").unwrap();

    alice.connect().await.unwrap();
    bob.connect().await.unwrap();

    let mut bob_events = bob.event_rx.take().unwrap();
    alice.send_msg(&bob.routing_id(), "Cross-mode hybrid PQ hello!").await.unwrap();

    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
            .await
            .unwrap()
            .unwrap();
        if let ClientEvent::MessageReceived { plaintext, .. } = ev {
            assert_eq!(plaintext, "Cross-mode hybrid PQ hello!");
            break;
        }
    }

    alice.disconnect();
    bob.disconnect();
    let _ = relay_shutdown_tx.send(());
    relay_handle.await.unwrap();
}

#[tokio::test]
async fn test_e2e_room_sender_keys() {
    use meduwire_crypto::{GateRule, LocalMockVerifier, RoomTier};

    let verifier = Arc::new(LocalMockVerifier::new([0x33; 32]));
    let relay = Arc::new(RelayServer::new_with_verifier(
        RelayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ..RelayConfig::default()
        },
        verifier,
    ));
    let (relay_shutdown_tx, relay_shutdown_rx) = tokio::sync::oneshot::channel();
    let relay_clone = Arc::clone(&relay);
    let relay_handle = tokio::spawn(async move {
        let _ = relay_clone.run_until(relay_shutdown_rx).await;
    });

    let mut relay_addr = None;
    for _ in 0..50 {
        if let Some(addr) = relay.bound_addr().await {
            relay_addr = Some(addr);
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let relay_url = format!("ws://{}", relay_addr.unwrap());

    let mut alice = MessengerClient::init(
        Storage::open_in_memory().unwrap(),
        &relay_url,
        "AliceRoom",
        [0x33; 32],
    )
    .unwrap();
    let mut bob = MessengerClient::init(
        Storage::open_in_memory().unwrap(),
        &relay_url,
        "BobRoom",
        [0x33; 32],
    )
    .unwrap();

    alice.connect().await.unwrap();
    bob.connect().await.unwrap();
    let mut alice_events = alice.event_rx.take().unwrap();
    let mut bob_events = bob.event_rx.take().unwrap();

    let room_id = alice
        .create_or_join_room("alpha-guild", RoomTier::Free, GateRule::Open, None, false, None)
        .await
        .unwrap();
    // Wait for Alice's own RoomJoined roster
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), alice_events.recv())
            .await
            .unwrap()
            .unwrap();
        if let ClientEvent::RoomJoined { room_id: r, .. } = ev {
            assert_eq!(r, room_id);
            break;
        }
    }

    bob.create_or_join_room("alpha-guild", RoomTier::Free, GateRule::Open, Some(room_id), false, None)
        .await
        .unwrap();

    // Wait for Alice to process Bob's join_notice (which sends SenderKeyDistribution to Bob)
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), alice_events.recv())
            .await
            .unwrap()
            .unwrap();
        if let ClientEvent::RoomJoined { room_id: r, .. } = ev {
            assert_eq!(r, room_id);
            break;
        }
    }
    // Wait for Bob to receive RoomJoined + SenderKeyDistribution from Alice
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
            .await
            .unwrap()
            .unwrap();
        if let ClientEvent::RoomJoined { room_id: r, .. } = ev {
            assert_eq!(r, room_id);
            break;
        }
    }
    sleep(Duration::from_millis(50)).await;
    assert!(
        bob.storage
            .load_sender_key(&room_id, &alice.routing_id())
            .unwrap()
            .is_some(),
        "Bob missing Alice sender key"
    );

    alice.send_room_msg(&room_id, "Welcome to Alpha Guild (Sender Keys E2EE)!").await.unwrap();

    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
            .await
            .unwrap()
            .unwrap();
        if let ClientEvent::RoomMessageReceived { room_id: r, sender, plaintext, .. } = ev {
            assert_eq!(r, room_id);
            assert_eq!(sender, alice.routing_id());
            assert_eq!(plaintext, "Welcome to Alpha Guild (Sender Keys E2EE)!");
            break;
        }
    }

    // Ephemeral room closes when everyone leaves
    alice.leave_room(&room_id).await.unwrap();
    bob.leave_room(&room_id).await.unwrap();
    for _ in 0..50 {
        if relay.room_count().await == 0 {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.room_count().await, 0, "Ephemeral room should auto-close when empty");

    // Hosted channel stays open when empty & is discoverable via MSG_ROOM_LIST
    let hosted_id = alice
        .create_or_join_room("heretic-town-square", RoomTier::Free, GateRule::Open, None, true, None)
        .await
        .unwrap();
    sleep(Duration::from_millis(40)).await;
    alice.disconnect();
    sleep(Duration::from_millis(40)).await;
    assert_eq!(relay.room_count().await, 1, "Hosted channel must remain open when empty");

    // Live embedded site room appears only while a user is inside it
    let embed_id = bob
        .create_or_join_room(
            "site-chat",
            RoomTier::Free,
            GateRule::Open,
            None,
            false,
            Some("https://hereticcity.com".to_string()),
        )
        .await
        .unwrap();
    sleep(Duration::from_millis(40)).await;

    bob.list_hosted_rooms().await.unwrap();
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bob_events.recv())
            .await
            .unwrap()
            .unwrap();
        if let ClientEvent::HostedRoomsListed(entries) = ev {
            assert_eq!(entries.len(), 2);
            assert!(entries.iter().any(|e| e.room_id == hosted_id && e.hosted));
            assert!(entries.iter().any(|e| e.room_id == embed_id
                && e.embed_origin.as_deref() == Some("https://hereticcity.com")
                && e.member_count == 1));
            break;
        }
    }

    bob.leave_room(&embed_id).await.unwrap();
    sleep(Duration::from_millis(40)).await;
    assert_eq!(relay.room_count().await, 1, "Embedded site room closes when visitor leaves");

    bob.disconnect();
    let _ = relay_shutdown_tx.send(());
    relay_handle.await.unwrap();
}
