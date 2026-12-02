//! Heap footprint of a propagation node's message index.
//!
//! Writes a synthetic message store, loads it, and tracks every message in
//! the handled or unhandled list of a few peers, as a node that has synced
//! with them does. Reports the heap the store index and the peer lists hold
//! per stored message.
//!
//! ```text
//! cargo run --release -p lxmf-rs --example index_footprint -- [messages] [peers] [peers per message]
//! ```
//!
//! The defaults (100 000 messages, 20 peers, 4 peers per message) match the
//! ratios of the vps-eu node on 2026-12-01: 402 343 messages, 20 peers and
//! 1.66 M peer references.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use lxmf_rs::peer::LxmPeer;
use lxmf_rs::propagation::PropagationStore;

struct Counting;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);
static LIVE_BLOCKS: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        LIVE_BLOCKS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        LIVE_BLOCKS.fetch_sub(1, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE_BYTES.fetch_add(
            new_size as isize - layout.size() as isize,
            Ordering::Relaxed,
        );
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn live() -> (isize, isize) {
    (
        LIVE_BYTES.load(Ordering::Relaxed),
        LIVE_BLOCKS.load(Ordering::Relaxed),
    )
}

/// A deterministic pseudo-random sequence, so runs are comparable.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|arg| arg.parse().expect("arguments are counts"))
        .collect();
    let messages = args.first().copied().unwrap_or(100_000);
    let peer_count = args.get(1).copied().unwrap_or(20);
    let per_message = args.get(2).copied().unwrap_or(4).min(peer_count);

    let dir = std::env::temp_dir().join(format!("lxmf-index-footprint-{}", std::process::id()));
    let store_dir = dir.join("messagestore");
    std::fs::create_dir_all(&store_dir).unwrap();

    // Files named and laid out as a node stores them: a 16-byte destination
    // hash first, and a received time and stamp value in the name.
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut ids = Vec::with_capacity(messages);
    for i in 0..messages {
        let mut id = [0u8; 32];
        for chunk in id.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next().to_le_bytes());
        }
        let mut body = vec![0u8; 120 + (rng.next() % 900) as usize];
        body[..16].copy_from_slice(&id[..16]);
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let received = 1_795_000_000.0 + i as f64 * 0.731_25;
        let name = format!("{hex}_{received}_{}", 8 + rng.next() % 12);
        std::fs::write(store_dir.join(name), &body).unwrap();
        ids.push(id);
    }

    let peer_hashes: Vec<[u8; 16]> = (0..peer_count)
        .map(|i| {
            let mut hash = [0u8; 16];
            hash[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            hash
        })
        .collect();

    let (base_bytes, base_blocks) = live();
    let mut store = PropagationStore::new(store_dir.clone(), None);
    store.scan_messagestore();
    let (store_bytes, store_blocks) = live();

    // Which peers each message is tracked for: the first is still waiting
    // to be offered (unhandled), the rest have it (handled).
    let assignment: Vec<usize> = ids
        .iter()
        .map(|_| (rng.next() as usize) % peer_count)
        .collect();

    for (id, first) in ids.iter().zip(&assignment) {
        for k in 0..per_message {
            let hash = peer_hashes[(first + k) % peer_count];
            if k == 0 {
                store.add_unhandled_peer(id, hash);
            } else {
                store.add_handled_peer(id, hash);
            }
        }
    }
    let (entry_peers_bytes, entry_peers_blocks) = live();

    let mut peers: Vec<LxmPeer> = peer_hashes.iter().map(|h| LxmPeer::new(*h)).collect();
    for (id, first) in ids.iter().zip(&assignment) {
        for k in 0..per_message {
            let peer = &mut peers[(first + k) % peer_count];
            if k == 0 {
                peer.unhandled_ids.push(*id);
            } else {
                peer.handled_ids.push(*id);
            }
        }
    }
    let (all_bytes, all_blocks) = live();

    let report = |label: &str, bytes: isize, blocks: isize| {
        println!(
            "{label}: {:.1} MB, {:.0} B/message, {blocks} allocations",
            bytes as f64 / 1e6,
            bytes as f64 / messages as f64
        );
    };
    let peer_lists: usize = peers
        .iter()
        .map(|p| p.handled_ids.len() + p.unhandled_ids.len())
        .sum();

    println!("messages={messages} peers={peer_count} peers_per_message={per_message}");
    println!("stored entries: {}", store.message_count());
    println!("peer list IDs: {peer_lists}");
    report(
        "store index",
        store_bytes - base_bytes,
        store_blocks - base_blocks,
    );
    report(
        "entry peer lists",
        entry_peers_bytes - store_bytes,
        entry_peers_blocks - store_blocks,
    );
    report(
        "peer ID lists",
        all_bytes - entry_peers_bytes,
        all_blocks - entry_peers_blocks,
    );
    let total = (all_bytes - base_bytes) as f64;
    println!(
        "total: {:.1} MB, {:.0} B/message; at 402 343 messages {:.0} MB (requested bytes, before allocator overhead)",
        total / 1e6,
        total / messages as f64,
        total / messages as f64 * 402_343.0 / 1e6
    );

    drop(store);
    drop(peers);
    std::fs::remove_dir_all(&dir).unwrap();
}
