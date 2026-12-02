use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use lxmf_core::constants::*;
use lxmf_core::stamp::{format_cost, quantize_value, StampValue};
use rns_core::msgpack::Value;
use rns_crypto::sha256::sha256;

use crate::router::now_timestamp;
use crate::storage::atomic_write;

/// A stored propagation message entry.
///
/// A busy node holds hundreds of thousands of these, so an entry keeps only
/// the end of its file name, and the peers it is tracked for as positions in
/// the store's peer table.
pub struct PropagationEntry {
    pub destination_hash: [u8; DESTINATION_LENGTH],
    pub received: f64,
    pub size: usize,
    pub has_stamp: bool,
    /// Stamp value, quantized onto the cost grid as upstream stores it.
    pub stamp_value: StampValue,
    /// The message file's name after the hex transient ID: `_{received}`,
    /// and `_{value}` for a message stored with a stamp value.
    file_suffix: Box<str>,
    /// The peers this message is tracked for, as positions in the store's
    /// peer table; `HANDLED` marks a peer that has it, the others still
    /// need it (upstream's handled and unhandled peer lists).
    peers: Box<[u32]>,
}

/// Marks a peer reference in `PropagationEntry::peers` as handled.
const HANDLED: u32 = 1 << 31;

impl PropagationEntry {
    fn has_ref(&self, reference: u32) -> bool {
        self.peers.contains(&reference)
    }

    fn add_ref(&mut self, reference: u32) {
        let mut peers = std::mem::take(&mut self.peers).into_vec();
        peers.push(reference);
        self.peers = peers.into_boxed_slice();
    }

    fn remove_ref(&mut self, reference: u32) {
        if self.has_ref(reference) {
            self.peers = self
                .peers
                .iter()
                .copied()
                .filter(|r| *r != reference)
                .collect();
        }
    }
}

/// The stored entries by transient ID: a map with a compact layout. The IDs
/// and entries sit in two dense vectors, and the index holds positions.
#[derive(Default)]
pub struct PropagationEntries {
    ids: Vec<[u8; 32]>,
    entries: Vec<PropagationEntry>,
    index: crate::id_index::IdIndex,
}

impl PropagationEntries {
    fn position(&self, id: &[u8; 32]) -> Option<usize> {
        let ids = &self.ids;
        self.index
            .find(id, |p| &ids[p as usize])
            .map(|p| p as usize)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key(&self, id: &[u8; 32]) -> bool {
        self.position(id).is_some()
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<&PropagationEntry> {
        self.position(id).map(|p| &self.entries[p])
    }

    pub fn get_mut(&mut self, id: &[u8; 32]) -> Option<&mut PropagationEntry> {
        self.position(id).map(|p| &mut self.entries[p])
    }

    /// Insert or replace the entry for `id`; returns the replaced entry.
    pub fn insert(&mut self, id: [u8; 32], entry: PropagationEntry) -> Option<PropagationEntry> {
        if let Some(position) = self.position(&id) {
            return Some(std::mem::replace(&mut self.entries[position], entry));
        }
        let position = u32::try_from(self.ids.len()).expect("fewer than 2^32 stored messages");
        self.ids.push(id);
        self.entries.push(entry);
        let ids = &self.ids;
        self.index.insert(&id, position, |p| &ids[p as usize]);
        None
    }

    pub fn remove(&mut self, id: &[u8; 32]) -> Option<PropagationEntry> {
        let ids = &self.ids;
        let position = self.index.remove(id, |p| &ids[p as usize])? as usize;
        let last = self.ids.len() - 1;
        self.ids.swap_remove(position);
        let entry = self.entries.swap_remove(position);
        if position != last {
            self.index
                .moved(&self.ids[position], last as u32, position as u32);
        }
        Some(entry)
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 32], &PropagationEntry)> + '_ {
        self.ids.iter().zip(self.entries.iter())
    }

    pub fn keys(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.ids.iter()
    }

    pub fn values(&self) -> impl Iterator<Item = &PropagationEntry> + '_ {
        self.entries.iter()
    }

    fn shrink_to_fit(&mut self) {
        self.ids.shrink_to_fit();
        self.entries.shrink_to_fit();
    }
}

/// Peer distribution queue entry.
struct DistributionEntry {
    transient_id: [u8; 32],
    from_peer: Option<[u8; 16]>,
}

/// The destination hash a stored message starts with, and the file's size.
fn read_destination_and_size(path: &Path) -> Option<([u8; DESTINATION_LENGTH], usize)> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let size = file.metadata().ok()?.len() as usize;
    let mut destination_hash = [0u8; DESTINATION_LENGTH];
    file.read_exact(&mut destination_hash).ok()?;
    Some((destination_hash, size))
}

/// The propagation node message store.
pub struct PropagationStore {
    pub entries: PropagationEntries,
    pub messagepath: PathBuf,
    /// Message store size limit in bytes (`message_storage_limit`); `None`
    /// keeps everything until it expires.
    pub storage_limit: Option<usize>,
    distribution_queue: VecDeque<DistributionEntry>,
    /// Peers the entries refer to, by position (`PropagationEntry::peers`).
    peer_table: Vec<[u8; 16]>,
    peer_positions: HashMap<[u8; 16], u32>,

    // Statistics
    pub client_propagation_messages_received: u64,
    pub client_propagation_messages_served: u64,
    pub unpeered_propagation_incoming: u64,
    pub unpeered_propagation_rx_bytes: u64,
}

impl PropagationStore {
    pub fn new(messagepath: PathBuf, storage_limit: Option<usize>) -> Self {
        let _ = fs::create_dir_all(&messagepath);
        Self {
            entries: PropagationEntries::default(),
            messagepath,
            storage_limit,
            distribution_queue: VecDeque::new(),
            peer_table: Vec::new(),
            peer_positions: HashMap::new(),
            client_propagation_messages_received: 0,
            client_propagation_messages_served: 0,
            unpeered_propagation_incoming: 0,
            unpeered_propagation_rx_bytes: 0,
        }
    }

    /// Scan the message store directory and rebuild entries from filenames.
    pub fn scan_messagestore(&mut self) {
        self.entries.clear();
        let entries = match fs::read_dir(&self.messagepath) {
            Ok(e) => e,
            Err(_) => return,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }

            let filename = match path.file_name().and_then(|f| f.to_str()) {
                Some(f) => f.to_string(),
                None => continue,
            };

            // Parse filename: {hex_transient_id}_{timestamp}_{stamp_value}
            // or: {hex_transient_id}_{timestamp}
            let parts: Vec<&str> = filename.splitn(3, '_').collect();
            if parts.len() < 2 {
                continue;
            }

            let hex_id = parts[0];
            if hex_id.len() != 64 {
                continue;
            }

            let transient_id = match hex_to_bytes32(hex_id) {
                Some(id) => id,
                None => continue,
            };

            let received: f64 = match parts[1].parse() {
                Ok(t) => t,
                Err(_) => continue,
            };

            // Since LXMF 1.3 the value component is a quantized float
            // (`_17.25`); older stores wrote integers (`_17`).
            let stamp_value = if parts.len() >= 3 {
                parse_stored_value(parts[2])
            } else {
                StampValue::ZERO
            };
            let has_stamp = stamp_value > StampValue::ZERO;

            // The destination hash is the first 16 bytes of the file: read
            // only those, not every stored message in full.
            let Some((destination_hash, size)) = read_destination_and_size(&path) else {
                continue;
            };

            self.entries.insert(
                transient_id,
                PropagationEntry {
                    destination_hash,
                    received,
                    size,
                    has_stamp,
                    stamp_value,
                    file_suffix: filename[hex_id.len()..].into(),
                    peers: Box::default(),
                },
            );
        }
        self.entries.shrink_to_fit();
    }

    /// The file a stored entry's message is in.
    fn entry_path(&self, transient_id: &[u8; 32], entry: &PropagationEntry) -> PathBuf {
        self.messagepath.join(format!(
            "{}{}",
            bytes_to_hex(transient_id),
            entry.file_suffix
        ))
    }

    /// The file a stored message is in.
    pub fn message_path(&self, transient_id: &[u8; 32]) -> Option<PathBuf> {
        let entry = self.entries.get(transient_id)?;
        Some(self.entry_path(transient_id, entry))
    }

    /// Store a new propagation message.
    ///
    /// `lxm_data` is the raw LXMF data (without stamp).
    /// `stamp_data` is the optional stamp bytes to append for storage.
    /// Returns the transient_id if stored successfully.
    pub fn store_message(
        &mut self,
        lxm_data: &[u8],
        stamp_data: Option<&[u8]>,
        stamp_value: StampValue,
        from_peer: Option<[u8; 16]>,
    ) -> Option<[u8; 32]> {
        if lxm_data.len() < LXMF_OVERHEAD {
            return None;
        }

        let transient_id = sha256(lxm_data);
        let received = now_timestamp();

        // Check for duplicates
        if self.entries.contains_key(&transient_id) {
            return None;
        }

        // Build stored data (lxm_data + optional stamp)
        let stored_data = match stamp_data {
            Some(stamp) => {
                let mut data = Vec::with_capacity(lxm_data.len() + stamp.len());
                data.extend_from_slice(lxm_data);
                data.extend_from_slice(stamp);
                data
            }
            None => lxm_data.to_vec(),
        };
        let has_stamp = stamp_data.is_some();

        // Build filename
        let hex_id = bytes_to_hex(&transient_id);
        let quantized = quantize_value(stamp_value);
        let stamp_value = StampValue::from_fp(quantized.fp());
        let value_component = if stamp_value > StampValue::ZERO {
            format!("_{}", format_cost(quantized))
        } else {
            String::new()
        };
        let file_suffix = format!("_{}{}", received, value_component);
        let filepath = self.messagepath.join(format!("{}{}", hex_id, file_suffix));

        // Write to disk
        if atomic_write(&filepath, &stored_data).is_err() {
            return None;
        }

        // Extract destination hash
        let mut destination_hash = [0u8; DESTINATION_LENGTH];
        destination_hash.copy_from_slice(&lxm_data[..DESTINATION_LENGTH]);

        let size = stored_data.len();

        self.entries.insert(
            transient_id,
            PropagationEntry {
                destination_hash,
                received,
                size,
                has_stamp,
                stamp_value,
                file_suffix: file_suffix.into(),
                peers: Box::default(),
            },
        );

        // Enqueue for peer distribution
        self.distribution_queue.push_back(DistributionEntry {
            transient_id,
            from_peer,
        });

        Some(transient_id)
    }

    /// Get total message store size in bytes.
    pub fn storage_size(&self) -> usize {
        self.entries.values().map(|e| e.size).sum()
    }

    /// Get message count.
    pub fn message_count(&self) -> usize {
        self.entries.len()
    }

    /// Messages waiting to be distributed to peers.
    pub fn distribution_queue_len(&self) -> usize {
        self.distribution_queue.len()
    }

    /// Peer references held by the stored entries' handled and unhandled
    /// peer lists.
    pub fn entry_peer_refs(&self) -> usize {
        self.entries.values().map(|e| e.peers.len()).sum()
    }

    /// Clean the message store: expire old messages and cull by weight.
    pub fn clean_messagestore(&mut self, prioritised_list: &[[u8; 16]]) {
        let now = now_timestamp();

        // Phase 1: Expire old messages
        let expired: Vec<[u8; 32]> = self
            .entries
            .iter()
            .filter(|(_, e)| (now - e.received) > MESSAGE_EXPIRY as f64)
            .map(|(id, _)| *id)
            .collect();

        for id in &expired {
            self.remove_entry(id);
        }

        // Phase 2: Weight-based culling
        if let Some(limit) = self
            .storage_limit
            .filter(|limit| self.storage_size() > *limit)
        {
            let bytes_needed = self.storage_size() - limit;
            let mut weighted: Vec<([u8; 32], f64, usize)> = self
                .entries
                .iter()
                .map(|(id, e)| {
                    let weight = get_weight(e, now, prioritised_list);
                    (*id, weight, e.size)
                })
                .collect();

            // Sort by weight descending (highest weight = remove first)
            weighted.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

            let mut freed = 0usize;
            for (id, _, size) in &weighted {
                if freed >= bytes_needed {
                    break;
                }
                if self.remove_entry(id) {
                    freed += size;
                }
            }
        }
    }

    /// Process the offer request from a peer.
    ///
    /// Returns the response data to send back.
    pub fn handle_offer(&self, transient_ids: &[[u8; 32]]) -> Value {
        let mut wanted = Vec::new();
        let mut has_all = true;

        for id in transient_ids {
            if !self.entries.contains_key(id) {
                wanted.push(Value::Bin(id.to_vec()));
                has_all = false;
            }
        }

        if has_all {
            // Already have all messages
            Value::Bool(false)
        } else if wanted.len() == transient_ids.len() {
            // Want all messages
            Value::Bool(true)
        } else {
            // Want specific messages
            Value::Array(wanted)
        }
    }

    /// Process a message get request (client download).
    ///
    /// Returns the list of message data to send (stamps stripped).
    pub fn handle_get_wants(
        &mut self,
        dest_hash: &[u8; 16],
        wants: &[[u8; 32]],
        transfer_limit: Option<usize>,
    ) -> Vec<Vec<u8>> {
        let per_message_overhead = 16usize;
        let structure_overhead = 24usize;
        let mut cumulative_size = structure_overhead;
        let mut messages = Vec::new();

        for id in wants {
            if let Some(entry) = self.entries.get(id) {
                if entry.destination_hash != *dest_hash {
                    continue;
                }

                let file_data = match fs::read(self.entry_path(id, entry)) {
                    Ok(d) => d,
                    Err(_) => continue,
                };

                // Strip stamp only when this entry actually has one.
                let lxm_data = if entry.has_stamp && file_data.len() > STAMP_SIZE {
                    &file_data[..file_data.len() - STAMP_SIZE]
                } else {
                    &file_data
                };

                let next_size = cumulative_size + lxm_data.len() + per_message_overhead;

                if let Some(limit) = transfer_limit {
                    if next_size > limit {
                        continue;
                    }
                }

                cumulative_size = next_size;
                messages.push(lxm_data.to_vec());
            }
        }

        self.client_propagation_messages_served += messages.len() as u64;
        messages
    }

    /// List available messages for a destination (for client list request).
    pub fn list_messages_for_dest(&self, dest_hash: &[u8; 16]) -> Vec<([u8; 32], usize)> {
        let mut available = Vec::new();
        for (id, entry) in self.entries.iter() {
            if entry.destination_hash == *dest_hash {
                available.push((*id, entry.size));
            }
        }
        // Sort by size ascending
        available.sort_by_key(|(_, size)| *size);
        available
    }

    /// Delete messages that a client reports it has.
    pub fn handle_get_haves(&mut self, dest_hash: &[u8; 16], haves: &[[u8; 32]]) {
        for id in haves {
            if self
                .entries
                .get(id)
                .is_some_and(|entry| entry.destination_hash == *dest_hash)
            {
                self.remove_entry(id);
            }
        }
    }

    /// Flush the peer distribution queue.
    ///
    /// Returns entries that should be queued as unhandled for each peer.
    pub fn flush_distribution_queue(&mut self) -> Vec<([u8; 32], Option<[u8; 16]>)> {
        let mut entries = Vec::new();
        while let Some(entry) = self.distribution_queue.pop_front() {
            entries.push((entry.transient_id, entry.from_peer));
        }
        entries
    }

    /// Remove a stored message and its file; returns whether it was stored.
    fn remove_entry(&mut self, transient_id: &[u8; 32]) -> bool {
        let Some(entry) = self.entries.remove(transient_id) else {
            return false;
        };
        let _ = fs::remove_file(self.entry_path(transient_id, &entry));
        true
    }

    /// The peer table position of `peer_hash`, added if new.
    fn peer_reference(&mut self, peer_hash: [u8; 16]) -> u32 {
        if let Some(position) = self.peer_positions.get(&peer_hash) {
            return *position;
        }
        let position = u32::try_from(self.peer_table.len())
            .ok()
            .filter(|p| *p < HANDLED)
            .expect("fewer than 2^31 peers");
        self.peer_table.push(peer_hash);
        self.peer_positions.insert(peer_hash, position);
        position
    }

    /// Add a peer to the handled list for a message.
    pub fn add_handled_peer(&mut self, transient_id: &[u8; 32], peer_hash: [u8; 16]) {
        if !self.entries.contains_key(transient_id) {
            return;
        }
        let reference = self.peer_reference(peer_hash);
        let entry = self.entries.get_mut(transient_id).expect("checked above");
        if !entry.has_ref(reference | HANDLED) {
            entry.add_ref(reference | HANDLED);
        }
        entry.remove_ref(reference);
    }

    /// Add a peer to the unhandled list for a message.
    pub fn add_unhandled_peer(&mut self, transient_id: &[u8; 32], peer_hash: [u8; 16]) {
        if !self.entries.contains_key(transient_id) {
            return;
        }
        let reference = self.peer_reference(peer_hash);
        let entry = self.entries.get_mut(transient_id).expect("checked above");
        if !entry.has_ref(reference) {
            entry.add_ref(reference);
        }
    }

    /// The peers a stored message is handled for (upstream's entry index 4).
    pub fn handled_peers(&self, transient_id: &[u8; 32]) -> Vec<[u8; 16]> {
        self.entry_peers(transient_id, true)
    }

    /// The peers a stored message is unhandled for (upstream's entry index 5).
    pub fn unhandled_peers(&self, transient_id: &[u8; 32]) -> Vec<[u8; 16]> {
        self.entry_peers(transient_id, false)
    }

    fn entry_peers(&self, transient_id: &[u8; 32], handled: bool) -> Vec<[u8; 16]> {
        let Some(entry) = self.entries.get(transient_id) else {
            return Vec::new();
        };
        entry
            .peers
            .iter()
            .filter(|r| (**r & HANDLED != 0) == handled)
            .map(|r| self.peer_table[(r & !HANDLED) as usize])
            .collect()
    }
}

/// Calculate message weight for culling priority.
///
/// Higher weight = more likely to be removed.
/// priority_weight: 0.1 for prioritised destinations, 1.0 otherwise.
/// age_weight: older messages have higher weight (min 1.0, age in 4-day units).
fn get_weight(entry: &PropagationEntry, now: f64, prioritised_list: &[[u8; 16]]) -> f64 {
    let age_days = (now - entry.received) / 60.0 / 60.0 / 24.0 / 4.0;
    let age_weight = if age_days > 1.0 { age_days } else { 1.0 };

    let priority_weight = if prioritised_list.contains(&entry.destination_hash) {
        0.1
    } else {
        1.0
    };

    priority_weight * age_weight * entry.size as f64
}

// ============================================================
// Hex conversion helpers
// ============================================================

/// Parse the value component of a message store filename
/// (`quantize_cost(components[2])` upstream).
fn parse_stored_value(component: &str) -> StampValue {
    match component.parse::<f64>() {
        Ok(value) => StampValue::from_fp(lxmf_core::stamp::StampCost::from_f64(value).fp()),
        Err(_) => StampValue::ZERO,
    }
}

fn hex_to_bytes32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut result = [0u8; 32];
    for i in 0..32 {
        result[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(result)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(size: usize) -> PropagationEntry {
        PropagationEntry {
            destination_hash: [0; DESTINATION_LENGTH],
            received: 0.0,
            size,
            has_stamp: false,
            stamp_value: StampValue::ZERO,
            file_suffix: "_0".into(),
            peers: Box::default(),
        }
    }

    fn id(n: u64) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        id[24..].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
        id
    }

    /// Random inserts, replacements and removals agree with a `HashMap`,
    /// including after a removal moves the last entry into the hole.
    #[test]
    fn entries_match_a_hash_map_through_random_operations() {
        let mut entries = PropagationEntries::default();
        let mut model: HashMap<[u8; 32], usize> = HashMap::new();
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for step in 0..20_000usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let key = id(state % 500);
            if state.is_multiple_of(3) {
                assert_eq!(
                    entries.remove(&key).map(|e| e.size),
                    model.remove(&key),
                    "step {step}"
                );
            } else {
                assert_eq!(
                    entries.insert(key, entry(step)).map(|e| e.size),
                    model.insert(key, step),
                    "step {step}"
                );
            }
            assert_eq!(entries.len(), model.len());
        }
        for (key, size) in &model {
            assert_eq!(entries.get(key).map(|e| e.size), Some(*size));
        }
        for (key, entry) in entries.iter() {
            assert_eq!(model.get(key), Some(&entry.size));
        }
        assert!(!entries.contains_key(&id(1_000)));
    }

    #[test]
    fn handled_and_unhandled_peers_keep_upstream_list_semantics() {
        let dir = std::env::temp_dir().join(format!("lxmf-entry-peers-{}", std::process::id()));
        let mut store = PropagationStore::new(dir.clone(), None);
        let tid = id(7);
        store.entries.insert(tid, entry(10));
        let (a, b) = ([0xA; 16], [0xB; 16]);

        store.add_unhandled_peer(&tid, a);
        store.add_unhandled_peer(&tid, a);
        store.add_unhandled_peer(&tid, b);
        assert_eq!(store.unhandled_peers(&tid), vec![a, b]);

        store.add_handled_peer(&tid, a);
        store.add_handled_peer(&tid, a);
        assert_eq!(store.handled_peers(&tid), vec![a]);
        assert_eq!(store.unhandled_peers(&tid), vec![b]);
        assert_eq!(store.entry_peer_refs(), 2);

        // Unknown messages are ignored, as before.
        store.add_handled_peer(&id(8), a);
        assert!(store.handled_peers(&id(8)).is_empty());
        let _ = fs::remove_dir_all(dir);
    }
}
