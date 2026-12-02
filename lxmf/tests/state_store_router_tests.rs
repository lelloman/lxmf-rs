//! The router on the SQLite state store (`state.db`, upstream `c7a902f`)
//! and on the legacy file-based caches it falls back to: duplicate
//! detection, tickets and stamp costs behave the same either way, legacy
//! files are imported once, and the store is closed on exit.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use lxmf_core::constants::*;
use lxmf_core::message;
use lxmf_core::stamp::{StampCost, StampValue};
use lxmf_rs::outbound::{
    LinkCreation, OutboundNetwork, SendFailed, SentLinkPacket, DEFAULT_PER_HOP_TIMEOUT,
};
use lxmf_rs::router::{now_timestamp, LxmDelivery, LxmRouter, OutboundMessage, RouterConfig};
use lxmf_rs::storage::{self, StoragePaths};
use lxmf_rs::tickets::TicketStore;
use rns_crypto::identity::Identity;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lxmf_store_router_{}_{}_{}",
        name,
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn dest(identity: &Identity) -> [u8; 16] {
    rns_core::destination::destination_hash(APP_NAME, &["delivery"], Some(identity.hash()))
}

/// A router for `identity` in `dir`. With `legacy`, a directory sits where
/// `state.db` would be, so the store cannot be opened and the router falls
/// back to the legacy caches, as upstream does.
fn router_in(dir: &Path, identity: &Identity, legacy: bool) -> LxmRouter {
    if legacy {
        std::fs::create_dir_all(dir.join("lxmf").join("state.db")).unwrap();
    }
    let mut router = LxmRouter::new(
        Identity::from_private_key(&identity.get_private_key().unwrap()),
        RouterConfig {
            storagepath: dir.to_path_buf(),
            ..RouterConfig::default()
        },
    );
    assert_eq!(router.store.is_none(), legacy);
    router.delivery_dest_hash = Some(dest(identity));
    router
}

fn packed(from: &Identity, to: [u8; 16], title: &[u8]) -> message::PackResult {
    message::pack(
        &to,
        &dest(from),
        1_700_000_000.0,
        title,
        b"body",
        vec![],
        None,
        |d| from.sign(d).map_err(|_| message::Error::SignError),
    )
    .unwrap()
}

fn paper_uri(from: &Identity, to: &Identity, title: &[u8]) -> String {
    let message = packed(from, dest(to), title);
    let recipient = Identity::from_public_key(&to.get_public_key().unwrap()).unwrap();
    let paper = message::paper_pack(&message.packed, |data| {
        recipient
            .encrypt(data, &mut rns_crypto::OsRng)
            .map_err(|_| message::Error::EncryptError)
    })
    .unwrap();
    message::as_uri(&paper)
}

fn capture(router: &mut LxmRouter) -> Arc<Mutex<Vec<Vec<u8>>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    router.set_delivery_callback(Box::new(move |d: &LxmDelivery| {
        sink.lock().unwrap().push(d.title.clone());
    }));
    seen
}

/// A propagation transient for someone else: LXMF data plus a stamp.
fn transient(dest: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = vec![dest; DESTINATION_LENGTH];
    data.extend(std::iter::repeat_n(
        0x11u8,
        LXMF_OVERHEAD - DESTINATION_LENGTH,
    ));
    data.extend_from_slice(payload);
    data
}

fn both(test: impl Fn(bool)) {
    test(false);
    test(true);
}

#[test]
fn router_keeps_its_state_in_state_db() {
    let dir = temp_dir("state_db");
    let router = router_in(&dir, &Identity::new(&mut rns_crypto::OsRng), false);
    assert!(StoragePaths::new(&dir).state_db.is_file());
    assert_eq!(
        router.store.as_ref().unwrap().db_path(),
        StoragePaths::new(&dir).state_db
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn direct_duplicates_are_delivered_once_and_remembered_across_restarts() {
    both(|legacy| {
        let dir = temp_dir("direct_duplicates");
        let alice = Identity::new(&mut rns_crypto::OsRng);
        let bob = Identity::new(&mut rns_crypto::OsRng);
        let message = packed(&alice, dest(&bob), b"once");

        let mut router = router_in(&dir, &bob, legacy);
        let seen = capture(&mut router);
        router.lxmf_delivery(&message.packed, true, "Curve25519", DeliveryMethod::Direct);
        router.lxmf_delivery(&message.packed, true, "Curve25519", DeliveryMethod::Direct);
        assert_eq!(seen.lock().unwrap().len(), 1, "legacy: {legacy}");
        assert!(router.has_message(&message.message_hash));
        router.exit_handler();
        drop(router);

        let mut restarted = router_in(&dir, &bob, legacy);
        let seen = capture(&mut restarted);
        restarted.lxmf_delivery(&message.packed, true, "Curve25519", DeliveryMethod::Direct);
        assert!(seen.lock().unwrap().is_empty(), "legacy: {legacy}");
        let _ = std::fs::remove_dir_all(dir);
    });
}

#[test]
fn paper_duplicates_are_dropped_unless_allowed() {
    both(|legacy| {
        let dir = temp_dir("paper_duplicates");
        let alice = Identity::new(&mut rns_crypto::OsRng);
        let bob = Identity::new(&mut rns_crypto::OsRng);
        let mut router = router_in(&dir, &bob, legacy);
        let seen = capture(&mut router);
        let uri = paper_uri(&alice, &bob, b"paper");

        let transient_id = router.ingest_lxm_uri(&uri, false).unwrap();
        assert!(router.ingest_lxm_uri(&uri, false).is_none(), "duplicate");
        assert!(router.ingest_lxm_uri(&uri, true).is_some(), "allowed");
        assert_eq!(seen.lock().unwrap().len(), 2, "legacy: {legacy}");
        // The propagation transient ID is recorded as delivered too.
        assert!(router.has_message(&transient_id));
        let _ = std::fs::remove_dir_all(dir);
    });
}

#[test]
fn propagated_duplicates_are_filtered_across_restarts() {
    both(|legacy| {
        let dir = temp_dir("propagated_duplicates");
        let identity = Identity::new(&mut rns_crypto::OsRng);
        let mut router = router_in(&dir, &identity, legacy);
        router.propagation_node = true;
        let lxm = transient(0x77, b"for someone else");

        let stored =
            router.lxmf_propagation(&lxm, StampValue::from_whole(8), Some(&[0x5A; 32]), None);
        assert!(stored.is_some(), "legacy: {legacy}");
        assert!(router
            .lxmf_propagation(&lxm, StampValue::from_whole(8), Some(&[0x5A; 32]), None)
            .is_none());
        router.exit_handler();
        drop(router);

        // Removed from the message store, it is still known as processed.
        let mut restarted = router_in(&dir, &identity, legacy);
        restarted.propagation_node = true;
        restarted.propagation_store.entries.remove(&stored.unwrap());
        assert!(
            restarted
                .lxmf_propagation(&lxm, StampValue::from_whole(8), Some(&[0x5A; 32]), None)
                .is_none(),
            "legacy: {legacy}"
        );
        let _ = std::fs::remove_dir_all(dir);
    });
}

#[test]
fn generated_tickets_are_reused_renewed_and_paced() {
    both(|legacy| {
        let dir = temp_dir("generated_tickets");
        let identity = Identity::new(&mut rns_crypto::OsRng);
        let mut router = router_in(&dir, &identity, legacy);
        let peer = [0x55; 16];

        let (expires, ticket) = router.generate_ticket(peer).unwrap();
        assert!(expires > now_timestamp() + TICKET_EXPIRY as f64 - 60.0);
        assert_eq!(
            router.generate_ticket(peer),
            Some((expires, ticket.clone()))
        );
        assert_eq!(
            router.get_inbound_tickets(&peer),
            Some(vec![ticket.clone()])
        );

        // Delivering a message that carried a ticket holds back the next one
        // for `TICKET_INTERVAL`.
        let mut message = OutboundMessage::new(
            peer,
            dest(&identity),
            vec![0; 100],
            [0x66; 32],
            DeliveryMethod::Direct,
        );
        message.include_ticket = true;
        message.state = MessageState::Delivered;
        router.outbound.push(message);
        router.process_outbound_with(&NoNetwork);
        assert!(router.outbound.is_empty());
        assert_eq!(router.generate_ticket(peer), None, "legacy: {legacy}");
        router.exit_handler();
        drop(router);

        // Persisted.
        let router = router_in(&dir, &identity, legacy);
        assert_eq!(router.get_inbound_tickets(&peer), Some(vec![ticket]));
        let _ = std::fs::remove_dir_all(dir);
    });
}

#[test]
fn tickets_near_expiry_are_renewed() {
    let dir = temp_dir("renewed_tickets");
    let identity = Identity::new(&mut rns_crypto::OsRng);
    let mut router = router_in(&dir, &identity, false);
    let peer = [0x56; 16];
    let store = router.store.as_ref().unwrap();
    let old_expiry = now_timestamp() + TICKET_RENEW as f64 - 60.0;
    store.store_inbound_ticket(&peer, &[0xE1; 16], old_expiry);

    let (expires, ticket) = router.generate_ticket(peer).unwrap();
    assert_ne!(ticket, vec![0xE1; 16]);
    assert!(expires > old_expiry);
    // Both stay valid for stamps until they expire.
    let mut tickets = router.get_inbound_tickets(&peer).unwrap();
    tickets.sort();
    let mut expected = vec![vec![0xE1; 16], ticket];
    expected.sort();
    assert_eq!(tickets, expected);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn expired_tickets_are_cleaned_after_their_grace() {
    let dir = temp_dir("ticket_cleaning");
    let identity = Identity::new(&mut rns_crypto::OsRng);
    let mut router = router_in(&dir, &identity, false);
    let now = now_timestamp();
    let store = router.store.as_ref().unwrap();
    store.remember_ticket(&[1; 16], now - 1.0, &[0xA1; 16]);
    store.remember_ticket(&[2; 16], now + 100.0, &[0xA2; 16]);
    store.store_inbound_ticket(&[3; 16], &[0xB1; 16], now - TICKET_GRACE as f64 - 1.0);
    store.store_inbound_ticket(&[3; 16], &[0xB2; 16], now - TICKET_GRACE as f64 + 100.0);

    router.clean_available_tickets();
    let db = rusqlite::Connection::open(StoragePaths::new(&dir).state_db).unwrap();
    let tickets = |table: &str| -> Vec<Vec<u8>> {
        db.prepare(&format!("SELECT ticket FROM {table} ORDER BY ticket"))
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(tickets("tickets_outbound"), vec![vec![0xA2; 16]]);
    assert_eq!(tickets("tickets_inbound"), vec![vec![0xB2; 16]]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stamp_costs_follow_announces_with_the_store() {
    let dir = temp_dir("stamp_costs");
    let mut router = router_in(&dir, &Identity::new(&mut rns_crypto::OsRng), false);
    let peer = [0x57; 16];
    router.update_stamp_cost(peer, Some(StampCost::from_f64(9.25)));
    assert_eq!(
        router.get_stamp_cost(&peer),
        Some(StampCost::from_f64(9.25))
    );
    router.update_stamp_cost(peer, None);
    assert_eq!(router.get_stamp_cost(&peer), None);
    // Written to the store at once, not to the legacy file.
    router.save_stamp_costs_if_dirty();
    router.exit_handler();
    assert!(!StoragePaths::new(&dir).outbound_stamp_costs.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn legacy_caches_are_imported_once_and_culled() {
    let dir = temp_dir("legacy_import");
    let identity = Identity::new(&mut rns_crypto::OsRng);
    let paths = StoragePaths::new(&dir);
    paths.ensure_dirs().unwrap();
    let now = now_timestamp();
    let expired = now - TRANSIENT_ID_EXPIRY as f64 - 10.0;

    storage::save_transient_ids(
        &paths.local_deliveries,
        &[([0x01; 32], now), ([0x02; 32], expired)].into(),
    )
    .unwrap();
    storage::save_transient_ids(&paths.locally_processed, &[([0x03; 32], now)].into()).unwrap();
    storage::save_stamp_costs(
        &paths.outbound_stamp_costs,
        &[
            ([0x10; 16], (now, StampCost::from_f64(11.5))),
            (
                [0x11; 16],
                (
                    now - STAMP_COST_EXPIRY as f64 - 10.0,
                    StampCost::from_f64(3.0),
                ),
            ),
        ]
        .into(),
    )
    .unwrap();
    let mut tickets = TicketStore::new();
    tickets.remember_ticket([0x20; 16], now + 1000.0, vec![0xA0; 16]);
    tickets
        .inbound
        .entry([0x21; 16])
        .or_default()
        .insert(vec![0xB0; 16], now + TICKET_EXPIRY as f64);
    storage::save_tickets(&paths.available_tickets, &tickets.to_value()).unwrap();

    let mut router = router_in(&dir, &identity, false);
    for path in [
        &paths.local_deliveries,
        &paths.locally_processed,
        &paths.outbound_stamp_costs,
        &paths.available_tickets,
    ] {
        assert!(!path.exists(), "{}", path.display());
        let mut imported = path.as_os_str().to_owned();
        imported.push(".imported");
        assert!(Path::new(&imported).exists());
    }
    assert!(router.has_message(&[0x01; 32]));
    assert!(!router.has_message(&[0x02; 32]), "culled on import");
    router.propagation_node = true;
    let store = router.store.as_ref().unwrap();
    assert!(!store.conditionally_claim_processed(&[0x03; 32], now));
    assert_eq!(
        router.get_stamp_cost(&[0x10; 16]),
        Some(StampCost::from_f64(11.5))
    );
    assert_eq!(router.get_stamp_cost(&[0x11; 16]), None, "culled on import");
    assert_eq!(
        router.get_outbound_ticket(&[0x20; 16]),
        Some(vec![0xA0; 16])
    );
    assert_eq!(
        router.generate_ticket([0x21; 16]).map(|(_, ticket)| ticket),
        Some(vec![0xB0; 16]),
        "imported tickets are reused"
    );
    router.exit_handler();
    drop(router);

    // Not imported again: the renamed files stay as they are.
    let router = router_in(&dir, &identity, false);
    assert!(router.has_message(&[0x01; 32]));
    assert!(!paths.local_deliveries.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn without_the_store_the_legacy_files_are_used_and_kept() {
    let dir = temp_dir("legacy_fallback");
    let identity = Identity::new(&mut rns_crypto::OsRng);
    let paths = StoragePaths::new(&dir);
    paths.ensure_dirs().unwrap();
    let now = now_timestamp();
    storage::save_transient_ids(&paths.local_deliveries, &[([0x01; 32], now)].into()).unwrap();

    let mut router = router_in(&dir, &identity, true);
    assert!(router.has_message(&[0x01; 32]));
    assert!(paths.local_deliveries.exists(), "not imported");
    router.update_stamp_cost([0x10; 16], Some(StampCost::from_f64(4.0)));
    router.exit_handler();
    assert_eq!(
        storage::load_stamp_costs(&paths.outbound_stamp_costs).len(),
        1
    );
    assert!(storage::load_transient_ids(&paths.local_deliveries).contains_key(&[0x01; 32]));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn exit_closes_the_store() {
    let dir = temp_dir("exit_closes");
    let identity = Identity::new(&mut rns_crypto::OsRng);
    let mut router = router_in(&dir, &identity, false);
    router
        .store
        .as_ref()
        .unwrap()
        .mark_locally_delivered(&[0x01; 32], now_timestamp());
    router.exit_handler();
    // Closed: nothing is found or written any more.
    assert!(!router.has_message(&[0x01; 32]));
    assert!(!router
        .store
        .as_ref()
        .unwrap()
        .mark_locally_delivered(&[0x02; 32], now_timestamp()));
    // The write-ahead log was checkpointed into the file.
    assert!(!dir.join("lxmf").join("state.db-wal").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// A network that has nothing to send to.
struct NoNetwork;

impl OutboundNetwork for NoNetwork {
    fn has_path(&self, _dest_hash: &[u8; 16]) -> bool {
        false
    }
    fn request_path(&self, _dest_hash: &[u8; 16]) {}
    fn drop_path(&self, _dest_hash: &[u8; 16]) {}
    fn medium_path_timeout(&self) -> f64 {
        0.0
    }
    fn lowest_interface_bitrate(&self) -> Option<u64> {
        None
    }
    fn first_hop_timeout(&self, _dest_hash: &[u8; 16]) -> f64 {
        DEFAULT_PER_HOP_TIMEOUT
    }
    fn recall_public_key(&self, _dest_hash: &[u8; 16]) -> Option<[u8; 64]> {
        None
    }
    fn send_opportunistic(
        &self,
        _dest_hash: &[u8; 16],
        _public_key: &[u8; 64],
        _data: &[u8],
    ) -> Result<[u8; 32], SendFailed> {
        Err(SendFailed)
    }
    fn send_link_packet(
        &self,
        _link_id: [u8; 16],
        _data: Vec<u8>,
    ) -> Result<SentLinkPacket, SendFailed> {
        Err(SendFailed)
    }
    fn close_link(&self, _link_id: [u8; 16]) {}
    fn send_link_resource(
        &self,
        _link_id: [u8; 16],
        _data: Vec<u8>,
        _auto_compress: bool,
        _app_flag: bool,
    ) -> Result<(), SendFailed> {
        Err(SendFailed)
    }
    fn begin_link(
        &self,
        _dest_hash: [u8; 16],
        _sig_pub: [u8; 32],
        _results: mpsc::Sender<LinkCreation>,
    ) {
    }
    fn retain_destination(&self, _dest_hash: [u8; 16]) {}
}
