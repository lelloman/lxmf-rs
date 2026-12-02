use std::collections::{HashMap, HashSet, VecDeque};

use lxmf_core::constants::*;
use lxmf_core::stamp::{min_accepted_cost, StampCost, StampValue};
use rns_core::msgpack::{self, Value};

use crate::router::now_timestamp;

/// An LXMF propagation peer.
///
/// Tracks synchronization state, message handling queues, peering key,
/// and statistics for a remote propagation node.
pub struct LxmPeer {
    pub destination_hash: [u8; 16],

    // State
    pub state: PeerState,
    pub alive: bool,
    pub last_heard: f64,

    // Sync config
    pub sync_strategy: SyncStrategy,
    pub peering_timebase: f64,
    pub next_sync_attempt: f64,
    pub last_sync_attempt: f64,
    pub sync_backoff: f64,

    // Peering key: [key_bytes, value]
    pub peering_key: Option<(Vec<u8>, StampValue)>,
    pub peering_cost: Option<StampCost>,
    pub metadata: Option<Vec<(Value, Value)>>,

    // Transfer rates
    pub link_establishment_rate: f64,
    pub sync_transfer_rate: f64,

    // Propagation node limits
    pub propagation_transfer_limit: Option<f64>,
    pub propagation_sync_limit: Option<u64>,
    pub propagation_stamp_cost: Option<StampCost>,
    pub propagation_stamp_cost_flexibility: Option<StampCost>,

    // Transfer tracking
    pub currently_transferring_messages: Option<Vec<[u8; 32]>>,
    pub current_sync_transfer_started: f64,
    pub link_id: Option<[u8; 16]>,
    pub last_offer: Vec<[u8; 32]>,

    // Message queues
    pub handled_ids: TransientIdList,
    pub unhandled_ids: TransientIdList,
    pub handled_messages_queue: VecDeque<[u8; 32]>,
    pub unhandled_messages_queue: VecDeque<[u8; 32]>,

    // Statistics
    pub offered: u64,
    pub outgoing: u64,
    pub incoming: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl LxmPeer {
    pub fn new(destination_hash: [u8; 16]) -> Self {
        Self {
            destination_hash,
            state: PeerState::Idle,
            alive: false,
            last_heard: 0.0,
            sync_strategy: DEFAULT_SYNC_STRATEGY,
            peering_timebase: 0.0,
            next_sync_attempt: 0.0,
            last_sync_attempt: 0.0,
            sync_backoff: 0.0,
            peering_key: None,
            peering_cost: None,
            metadata: None,
            link_establishment_rate: 0.0,
            sync_transfer_rate: 0.0,
            propagation_transfer_limit: None,
            propagation_sync_limit: None,
            propagation_stamp_cost: None,
            propagation_stamp_cost_flexibility: None,
            currently_transferring_messages: None,
            current_sync_transfer_started: 0.0,
            link_id: None,
            last_offer: Vec::new(),
            handled_ids: TransientIdList::new(),
            unhandled_ids: TransientIdList::new(),
            handled_messages_queue: VecDeque::new(),
            unhandled_messages_queue: VecDeque::new(),
            offered: 0,
            outgoing: 0,
            incoming: 0,
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }

    /// Check if the peering key is ready (sufficient value for peering cost).
    ///
    /// A key whose value no longer meets the peer's (possibly raised)
    /// peering cost is discarded so it gets regenerated, as upstream does.
    pub fn peering_key_ready(&mut self) -> bool {
        let cost = match self.peering_cost {
            Some(c) if c > StampCost::ZERO => c,
            _ => return false,
        };
        match &self.peering_key {
            Some((_, value)) if value.meets(cost) => true,
            Some(_) => {
                self.peering_key = None;
                false
            }
            None => false,
        }
    }

    /// Get the peering key value, if available.
    pub fn peering_key_value(&self) -> Option<StampValue> {
        self.peering_key.as_ref().map(|(_, v)| *v)
    }

    /// Check if sync prerequisites are met.
    pub fn sync_checks(&mut self) -> (bool, SyncPostponeReason) {
        let now = now_timestamp();
        let sync_time_reached = now > self.next_sync_attempt;
        let stamp_costs_known = self.propagation_stamp_cost.is_some()
            && self.propagation_stamp_cost_flexibility.is_some()
            && self.peering_cost.is_some();
        let peering_key_ready = self.peering_key_ready();

        if !sync_time_reached {
            return (false, SyncPostponeReason::BackoffActive);
        }
        if !stamp_costs_known {
            return (false, SyncPostponeReason::StampCostsUnknown);
        }
        if !peering_key_ready {
            return (false, SyncPostponeReason::PeeringKeyNotReady);
        }

        (true, SyncPostponeReason::None)
    }

    /// Apply sync backoff after a failed attempt.
    pub fn apply_backoff(&mut self) {
        let now = now_timestamp();
        self.sync_backoff += SYNC_BACKOFF_STEP as f64;
        self.next_sync_attempt = now + self.sync_backoff;
    }

    /// Reset backoff on successful sync.
    pub fn reset_backoff(&mut self) {
        self.sync_backoff = 0.0;
    }

    /// Called when link is established.
    pub fn handle_link_established(&mut self, link_id: [u8; 16], rtt: f64) {
        self.link_id = Some(link_id);
        if rtt > 0.0 {
            self.link_establishment_rate = rtt;
        }
        self.state = PeerState::LinkReady;
        self.next_sync_attempt = 0.0;
        self.alive = true;
        let now = now_timestamp();
        self.last_heard = now;
        self.reset_backoff();
    }

    /// Called when link is closed.
    pub fn handle_link_closed(&mut self) {
        self.link_id = None;
        self.state = PeerState::Idle;
    }

    /// Build the offer data to send to the peer.
    ///
    /// Returns the msgpack-packed offer and the list of offered transient IDs.
    /// The caller should filter `unhandled_ids` against propagation entries
    /// and stamp costs before calling this.
    pub fn build_offer(&mut self, available_messages: &[OfferEntry]) -> Option<Vec<u8>> {
        let peering_key = match &self.peering_key {
            Some((key, _)) => key.clone(),
            None => return None,
        };

        let min_accepted_cost = self.minimum_accepted_stamp_cost();
        let transfer_limit_bytes = self.propagation_transfer_limit.map(|l| l * 1000.0);
        let sync_limit_bytes = self.propagation_sync_limit.map(|l| (l * 1000) as f64);

        // Unhandled messages no longer in the store, or whose stamp value
        // is below what the peer accepts, are dropped (`LXMPeer.sync`).
        let available: HashMap<&[u8; 32], &OfferEntry> = available_messages
            .iter()
            .map(|entry| (&entry.transient_id, entry))
            .collect();
        let mut entries: Vec<&OfferEntry> = Vec::new();
        let mut stale: Vec<[u8; 32]> = Vec::new();
        for id in self.unhandled_ids.iter() {
            match available.get(id) {
                Some(entry) if entry.stamp_value.meets(min_accepted_cost) => entries.push(entry),
                _ => stale.push(*id),
            }
        }
        for id in &stale {
            self.unhandled_ids.remove(id);
        }
        entries.sort_by(|a, b| {
            a.weight
                .partial_cmp(&b.weight)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let per_message_overhead = 16usize;
        let mut cumulative_size = 24usize;
        let mut offer_ids = Vec::new();
        for entry in entries {
            let transfer_size = entry.size + per_message_overhead;
            // Messages the peer could never accept count as handled.
            if transfer_limit_bytes.is_some_and(|limit| transfer_size as f64 > limit) {
                self.mark_handled(entry.transient_id);
                continue;
            }
            let next_size = cumulative_size + transfer_size;
            if sync_limit_bytes.is_some_and(|limit| next_size as f64 >= limit) {
                continue;
            }
            cumulative_size = next_size;
            offer_ids.push(entry.transient_id);
        }

        if offer_ids.is_empty() {
            return None;
        }

        self.last_offer = offer_ids.clone();

        let offer_id_values: Vec<Value> =
            offer_ids.iter().map(|id| Value::Bin(id.to_vec())).collect();

        let offer = Value::Array(vec![Value::Bin(peering_key), Value::Array(offer_id_values)]);

        self.state = PeerState::RequestSent;
        Some(msgpack::pack(&offer))
    }

    fn minimum_accepted_stamp_cost(&self) -> StampCost {
        min_accepted_cost(
            self.propagation_stamp_cost.unwrap_or(StampCost::ZERO),
            self.propagation_stamp_cost_flexibility
                .unwrap_or(StampCost::ZERO),
        )
    }

    /// Process the response from an offer request.
    ///
    /// Returns a `SyncAction` indicating what the caller should do next.
    pub fn handle_offer_response(&mut self, response_data: &[u8]) -> SyncAction {
        self.state = PeerState::ResponseReceived;

        let response = match msgpack::unpack_exact(response_data) {
            Ok(v) => v,
            Err(_) => {
                // Try to parse as error code
                if response_data.len() == 1 {
                    return self.handle_error_response(response_data[0]);
                }
                self.state = PeerState::Idle;
                return SyncAction::TeardownLink;
            }
        };

        // Check for error codes (uint)
        if let Some(code) = response.as_uint() {
            return self.handle_error_response(code as u8);
        }

        // False = peer has all messages
        if let Some(false) = response.as_bool() {
            // Mark all offered messages as handled
            let offer = self.last_offer.clone();
            for id in &offer {
                self.mark_handled(*id);
            }
            // Nothing was wanted: the whole offer counts as offered.
            self.offered += offer.len() as u64;
            self.state = PeerState::Idle;
            return SyncAction::TeardownLink;
        }

        // True = peer wants all messages
        if let Some(true) = response.as_bool() {
            let wanted: Vec<[u8; 32]> = self.last_offer.clone();
            self.currently_transferring_messages = Some(wanted.clone());
            self.current_sync_transfer_started = now_timestamp();
            self.state = PeerState::ResourceTransferring;
            return SyncAction::TransferMessages(wanted);
        }

        // List = peer wants specific messages
        if let Some(arr) = response.as_array() {
            let mut wanted = Vec::new();
            for item in arr {
                if let Some(id_bytes) = item.as_bin() {
                    if id_bytes.len() == 32 {
                        let mut id = [0u8; 32];
                        id.copy_from_slice(id_bytes);
                        wanted.push(id);
                    }
                }
            }

            // Mark unwanted messages as handled
            let offer = self.last_offer.clone();
            let wanted_set: HashSet<&[u8; 32]> = wanted.iter().collect();
            for id in &offer {
                if !wanted_set.contains(id) {
                    self.mark_handled(*id);
                }
            }

            if wanted.is_empty() {
                self.offered += offer.len() as u64;
                self.state = PeerState::Idle;
                return SyncAction::TeardownLink;
            }

            self.currently_transferring_messages = Some(wanted.clone());
            self.current_sync_transfer_started = now_timestamp();
            self.state = PeerState::ResourceTransferring;
            return SyncAction::TransferMessages(wanted);
        }

        self.state = PeerState::Idle;
        SyncAction::TeardownLink
    }

    fn handle_error_response(&mut self, code: u8) -> SyncAction {
        self.state = PeerState::Idle;
        match PeerError::from_u8(code) {
            Some(PeerError::NoIdentity) => SyncAction::IdentifyAndRetry,
            Some(PeerError::NoAccess) => SyncAction::Unpeer,
            Some(PeerError::Throttled) => {
                self.next_sync_attempt = now_timestamp() + PN_STAMP_THROTTLE as f64;
                SyncAction::TeardownLink
            }
            _ => SyncAction::TeardownLink,
        }
    }

    /// Called when resource transfer completes successfully.
    pub fn handle_resource_completed(&mut self, transfer_size_bytes: usize) {
        let now = now_timestamp();
        let duration = now - self.current_sync_transfer_started;

        if let Some(ref transferred) = self.currently_transferring_messages {
            let count = transferred.len() as u64;
            for id in transferred.clone() {
                self.mark_handled(id);
            }
            // The whole offer counts as offered, the transfer as outgoing,
            // so the acceptance rate reflects what the peer declined.
            self.offered += self.last_offer.len() as u64;
            self.outgoing += count;
            self.tx_bytes += transfer_size_bytes as u64;
        }

        if duration > 0.0 {
            self.sync_transfer_rate = (transfer_size_bytes as f64 * 8.0) / duration;
        }

        self.currently_transferring_messages = None;
        self.alive = true;
        self.last_heard = now;
        self.state = PeerState::Idle;
    }

    /// Called when resource transfer fails.
    pub fn handle_resource_failed(&mut self) {
        self.currently_transferring_messages = None;
        self.state = PeerState::Idle;
    }

    /// Check if this peer should continue syncing (PERSISTENT strategy with remaining messages).
    pub fn should_continue_sync(&self) -> bool {
        self.sync_strategy == SyncStrategy::Persistent && !self.unhandled_ids.is_empty()
    }

    /// Whether the peer has queued items to process.
    pub fn has_queued_items(&self) -> bool {
        !self.handled_messages_queue.is_empty() || !self.unhandled_messages_queue.is_empty()
    }

    /// Process message queues: move items from queues to handled/unhandled lists.
    pub fn process_queues(&mut self) {
        // Process handled queue
        while let Some(tid) = self.handled_messages_queue.pop_back() {
            self.mark_handled(tid);
        }

        // Process unhandled queue
        while let Some(tid) = self.unhandled_messages_queue.pop_back() {
            if !self.handled_ids.contains(&tid) {
                self.unhandled_ids.push(tid);
            }
        }
    }

    /// Queue a message as unhandled for this peer.
    pub fn queue_unhandled_message(&mut self, transient_id: [u8; 32]) {
        self.unhandled_messages_queue.push_back(transient_id);
    }

    /// Queue a message as handled for this peer.
    pub fn queue_handled_message(&mut self, transient_id: [u8; 32]) {
        self.handled_messages_queue.push_back(transient_id);
    }

    /// Mark a message as handled (move from unhandled to handled).
    fn mark_handled(&mut self, transient_id: [u8; 32]) {
        self.handled_ids.push(transient_id);
        self.unhandled_ids.remove(&transient_id);
    }

    /// Remove a transient ID from both lists (e.g., when message is purged).
    pub fn purge_message(&mut self, transient_id: &[u8; 32]) {
        self.handled_ids.remove(transient_id);
        self.unhandled_ids.remove(transient_id);
    }

    /// Node name from the peer's announce metadata (`PN_META_NAME`).
    pub fn name(&self) -> Option<String> {
        lxmf_core::announce::pn_metadata_name(self.metadata.as_deref()?)
    }

    /// Acceptance rate: proportion of offered messages that were accepted
    /// (0 before anything was offered, as upstream).
    pub fn acceptance_rate(&self) -> f64 {
        if self.offered == 0 {
            return 0.0;
        }
        self.outgoing as f64 / self.offered as f64
    }

    // ================================================================
    // Serialization (matching Python msgpack format for interop)
    // ================================================================

    /// Serialize to bytes (msgpack dict matching Python's field names).
    pub fn to_bytes(&self) -> Vec<u8> {
        let peering_key_val = match &self.peering_key {
            Some((key, value)) => {
                Value::Array(vec![Value::Bin(key.clone()), Value::Float(value.as_f64())])
            }
            None => Value::Nil,
        };

        let metadata_val = match &self.metadata {
            Some(m) => Value::Map(m.clone()),
            None => Value::Nil,
        };

        let entries = vec![
            (
                Value::Str("peering_timebase".to_string()),
                Value::Float(self.peering_timebase),
            ),
            (Value::Str("alive".to_string()), Value::Bool(self.alive)),
            (Value::Str("metadata".to_string()), metadata_val),
            (
                Value::Str("last_heard".to_string()),
                Value::Float(self.last_heard),
            ),
            (
                Value::Str("sync_strategy".to_string()),
                Value::UInt(self.sync_strategy as u64),
            ),
            (Value::Str("peering_key".to_string()), peering_key_val),
            (
                Value::Str("destination_hash".to_string()),
                Value::Bin(self.destination_hash.to_vec()),
            ),
            (
                Value::Str("link_establishment_rate".to_string()),
                Value::Float(self.link_establishment_rate),
            ),
            (
                Value::Str("sync_transfer_rate".to_string()),
                Value::Float(self.sync_transfer_rate),
            ),
            (
                Value::Str("propagation_transfer_limit".to_string()),
                opt_float_val(self.propagation_transfer_limit),
            ),
            (
                Value::Str("propagation_sync_limit".to_string()),
                opt_uint_val(self.propagation_sync_limit),
            ),
            (
                Value::Str("propagation_stamp_cost".to_string()),
                opt_cost_val(self.propagation_stamp_cost),
            ),
            (
                Value::Str("propagation_stamp_cost_flexibility".to_string()),
                opt_cost_val(self.propagation_stamp_cost_flexibility),
            ),
            (
                Value::Str("peering_cost".to_string()),
                opt_cost_val(self.peering_cost),
            ),
            (
                Value::Str("last_sync_attempt".to_string()),
                Value::Float(self.last_sync_attempt),
            ),
            (Value::Str("offered".to_string()), Value::UInt(self.offered)),
            (
                Value::Str("outgoing".to_string()),
                Value::UInt(self.outgoing),
            ),
            (
                Value::Str("incoming".to_string()),
                Value::UInt(self.incoming),
            ),
            (
                Value::Str("rx_bytes".to_string()),
                Value::UInt(self.rx_bytes),
            ),
            (
                Value::Str("tx_bytes".to_string()),
                Value::UInt(self.tx_bytes),
            ),
        ];

        // The ID lists, hundreds of thousands of IDs on a busy node, are
        // packed straight from the lists rather than built as msgpack
        // values first; the bytes are what packing the whole dict gives.
        let ids = [
            ("handled_ids", &self.handled_ids),
            ("unhandled_ids", &self.unhandled_ids),
        ];
        let mut data =
            Vec::with_capacity(1024 + 34 * (self.handled_ids.len() + self.unhandled_ids.len()));
        crate::storage::push_map_header(&mut data, entries.len() + ids.len())
            .expect("a peer dict has few entries");
        for (key, value) in &entries {
            data.extend_from_slice(&msgpack::pack(key));
            data.extend_from_slice(&msgpack::pack(value));
        }
        for (key, list) in ids {
            data.extend_from_slice(&msgpack::pack(&Value::Str(key.to_string())));
            crate::storage::push_array_header(&mut data, list.len()).expect("fewer than 2^32 IDs");
            for id in list.iter() {
                crate::storage::push_id(&mut data, id);
            }
        }
        data
    }

    /// Deserialize from bytes (msgpack dict matching Python's format).
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        let val = msgpack::unpack_exact(data).ok()?;
        let map = val.as_map()?;

        let dest_hash_bytes = map_get_bin(map, "destination_hash")?;
        if dest_hash_bytes.len() != 16 {
            return None;
        }
        let mut destination_hash = [0u8; 16];
        destination_hash.copy_from_slice(dest_hash_bytes);

        let mut peer = Self::new(destination_hash);

        peer.peering_timebase = map_get_float(map, "peering_timebase").unwrap_or(0.0);
        peer.alive = map_get_bool(map, "alive").unwrap_or(false);
        peer.last_heard = map_get_float(map, "last_heard").unwrap_or(0.0);

        // Metadata
        if let Some(meta_val) = map_get(map, "metadata") {
            if let Some(m) = meta_val.as_map() {
                peer.metadata = Some(m.to_vec());
            }
        }

        // Sync strategy
        if let Some(s) = map_get_uint(map, "sync_strategy") {
            peer.sync_strategy = SyncStrategy::from_u8(s as u8).unwrap_or(DEFAULT_SYNC_STRATEGY);
        }

        // Peering key: [key_bytes, value]
        if let Some(pk_val) = map_get(map, "peering_key") {
            if let Some(arr) = pk_val.as_array() {
                if arr.len() >= 2 {
                    if let (Some(key_bytes), Some(value)) = (arr[0].as_bin(), arr[1].as_number()) {
                        peer.peering_key = Some((key_bytes.to_vec(), StampValue::from_f64(value)));
                    }
                }
            }
        }

        // Rates
        peer.link_establishment_rate = map_get_float(map, "link_establishment_rate").unwrap_or(0.0);
        peer.sync_transfer_rate = map_get_float(map, "sync_transfer_rate").unwrap_or(0.0);

        // Limits
        peer.propagation_transfer_limit = map_get_float(map, "propagation_transfer_limit");
        // `LXMPeer.from_bytes`: a peer stored without a sync limit syncs at
        // most its per-message transfer limit, not without a limit.
        peer.propagation_sync_limit = map_get_uint(map, "propagation_sync_limit")
            .or(peer.propagation_transfer_limit.map(|limit| limit as u64));
        peer.propagation_stamp_cost = map_get_cost(map, "propagation_stamp_cost");
        peer.propagation_stamp_cost_flexibility =
            map_get_cost(map, "propagation_stamp_cost_flexibility");
        peer.peering_cost = map_get_cost(map, "peering_cost");

        // Last sync
        peer.last_sync_attempt = map_get_float(map, "last_sync_attempt").unwrap_or(0.0);

        // Stats
        peer.offered = map_get_uint(map, "offered").unwrap_or(0);
        peer.outgoing = map_get_uint(map, "outgoing").unwrap_or(0);
        peer.incoming = map_get_uint(map, "incoming").unwrap_or(0);
        peer.rx_bytes = map_get_uint(map, "rx_bytes").unwrap_or(0);
        peer.tx_bytes = map_get_uint(map, "tx_bytes").unwrap_or(0);

        // Message IDs
        peer.handled_ids = load_id_list(map, "handled_ids").into();
        peer.unhandled_ids = load_id_list(map, "unhandled_ids").into();

        Some(peer)
    }
}

/// Transient IDs in insertion order, without duplicates, with constant-time
/// membership, insertion and removal.
///
/// Upstream keeps a peer's handled and unhandled messages in Python lists
/// next to a dict of the message store. A busy propagation node tracks
/// hundreds of thousands of IDs per peer, and scanning a list on every
/// membership check made each sync cost billions of comparisons. Each ID is
/// stored once, in insertion order, and indexed by position. Removal marks
/// the slot dead, and iteration skips it; the dead slots are compacted once
/// they outnumber the live IDs.
#[derive(Clone, Default)]
pub struct TransientIdList {
    slots: Vec<[u8; 32]>,
    /// One bit per slot, set when the slot's ID was removed.
    dead: Vec<u64>,
    index: crate::id_index::IdIndex,
}

impl TransientIdList {
    pub fn new() -> Self {
        Self::default()
    }

    fn is_dead(&self, position: usize) -> bool {
        self.dead[position / 64] & (1 << (position % 64)) != 0
    }

    /// Append `id` unless it is present; returns whether it was added.
    pub fn push(&mut self, id: [u8; 32]) -> bool {
        if self.contains(&id) {
            return false;
        }
        let position = self.slots.len();
        let position_u32 = u32::try_from(position).expect("fewer than 2^32 transient IDs");
        self.slots.push(id);
        if position.is_multiple_of(64) {
            self.dead.push(0);
        }
        let slots = &self.slots;
        self.index.insert(&id, position_u32, |p| &slots[p as usize]);
        true
    }

    /// Remove `id`; returns whether it was present.
    pub fn remove(&mut self, id: &[u8; 32]) -> bool {
        let slots = &self.slots;
        let Some(position) = self.index.remove(id, |p| &slots[p as usize]) else {
            return false;
        };
        let position = position as usize;
        self.dead[position / 64] |= 1 << (position % 64);
        if self.slots.len() > 64 && self.slots.len() > 2 * self.index.len() {
            self.compact();
        }
        true
    }

    pub fn contains(&self, id: &[u8; 32]) -> bool {
        let slots = &self.slots;
        self.index.find(id, |p| &slots[p as usize]).is_some()
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.len() == 0
    }

    pub fn clear(&mut self) {
        self.slots = Vec::new();
        self.dead = Vec::new();
        self.index.clear();
    }

    /// The IDs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.slots
            .iter()
            .enumerate()
            .filter(|(position, _)| !self.is_dead(*position))
            .map(|(_, id)| id)
    }

    pub fn to_vec(&self) -> Vec<[u8; 32]> {
        self.iter().copied().collect()
    }

    /// Keep only the IDs for which `keep` returns true.
    pub fn retain(&mut self, mut keep: impl FnMut(&[u8; 32]) -> bool) {
        for position in 0..self.slots.len() {
            if !self.is_dead(position) && !keep(&self.slots[position]) {
                self.dead[position / 64] |= 1 << (position % 64);
            }
        }
        self.compact();
    }

    /// Drop the dead slots and re-index the live IDs.
    fn compact(&mut self) {
        let mut live = 0;
        for position in 0..self.slots.len() {
            if !self.is_dead(position) {
                self.slots[live] = self.slots[position];
                live += 1;
            }
        }
        self.slots.truncate(live);
        if self.slots.capacity() > 2 * live {
            self.slots.shrink_to_fit();
        }
        self.dead = vec![0; live.div_ceil(64)];
        self.index.rebuild(&self.slots);
    }
}

impl From<Vec<[u8; 32]>> for TransientIdList {
    fn from(ids: Vec<[u8; 32]>) -> Self {
        let mut list = Self::new();
        list.slots.reserve_exact(ids.len());
        list.dead.reserve_exact(ids.len().div_ceil(64));
        for id in ids {
            list.push(id);
        }
        list
    }
}

impl std::fmt::Debug for TransientIdList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl PartialEq for TransientIdList {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl PartialEq<Vec<[u8; 32]>> for TransientIdList {
    fn eq(&self, other: &Vec<[u8; 32]>) -> bool {
        self.iter().eq(other.iter())
    }
}

impl std::ops::Index<usize> for TransientIdList {
    type Output = [u8; 32];

    fn index(&self, index: usize) -> &[u8; 32] {
        self.iter()
            .nth(index)
            .expect("transient id index out of range")
    }
}

/// Entry for building an offer.
pub struct OfferEntry {
    pub transient_id: [u8; 32],
    pub weight: f64,
    pub size: usize,
    pub stamp_value: StampValue,
}

/// Reason why sync was postponed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPostponeReason {
    None,
    BackoffActive,
    StampCostsUnknown,
    PeeringKeyNotReady,
}

/// Action the router should take after handling an offer response.
#[derive(Debug)]
pub enum SyncAction {
    /// Send the given messages to the peer.
    TransferMessages(Vec<[u8; 32]>),
    /// Re-identify on the link and retry sync.
    IdentifyAndRetry,
    /// Remove this peer (access denied).
    Unpeer,
    /// Close the link and return to idle.
    TeardownLink,
}

// ============================================================
// Msgpack helper functions for map access
// ============================================================

fn map_get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
}

fn map_get_float(map: &[(Value, Value)], key: &str) -> Option<f64> {
    map_get(map, key).and_then(|v| v.as_number())
}

fn map_get_uint(map: &[(Value, Value)], key: &str) -> Option<u64> {
    map_get(map, key).and_then(|v| v.as_uint())
}

fn map_get_bool(map: &[(Value, Value)], key: &str) -> Option<bool> {
    map_get(map, key).and_then(|v| v.as_bool())
}

fn map_get_bin<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a [u8]> {
    map_get(map, key).and_then(|v| v.as_bin())
}

fn load_id_list(map: &[(Value, Value)], key: &str) -> Vec<[u8; 32]> {
    let mut ids = Vec::new();
    if let Some(val) = map_get(map, key) {
        if let Some(arr) = val.as_array() {
            for item in arr {
                if let Some(bytes) = item.as_bin() {
                    if bytes.len() == 32 {
                        let mut id = [0u8; 32];
                        id.copy_from_slice(bytes);
                        ids.push(id);
                    }
                }
            }
        }
    }
    ids
}

fn opt_float_val(v: Option<f64>) -> Value {
    match v {
        Some(f) => Value::Float(f),
        None => Value::Nil,
    }
}

fn opt_uint_val(v: Option<u64>) -> Value {
    match v {
        Some(n) => Value::UInt(n),
        None => Value::Nil,
    }
}

fn opt_cost_val(v: Option<StampCost>) -> Value {
    match v {
        Some(cost) => Value::Float(cost.as_f64()),
        None => Value::Nil,
    }
}

/// Read a stored cost, as upstream's `float(dictionary[key])` does: integer
/// costs written by older versions read back as whole costs.
fn map_get_cost(map: &[(Value, Value)], key: &str) -> Option<StampCost> {
    map_get_float(map, key).map(StampCost::from_f64)
}

#[cfg(test)]
mod transient_id_list_tests {
    use super::*;

    fn id(n: u64) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        id
    }

    /// Random pushes, removals and retains keep the insertion order and
    /// membership of a plain vector, across compactions.
    #[test]
    fn matches_an_ordered_vector_through_random_operations() {
        let mut list = TransientIdList::new();
        let mut model: Vec<[u8; 32]> = Vec::new();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for step in 0..30_000usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let key = id(state % 700);
            match state % 7 {
                0..=3 => {
                    let added = !model.contains(&key);
                    if added {
                        model.push(key);
                    }
                    assert_eq!(list.push(key), added, "step {step}");
                }
                4 | 5 => {
                    let position = model.iter().position(|k| *k == key);
                    if let Some(position) = position {
                        model.remove(position);
                    }
                    assert_eq!(list.remove(&key), position.is_some(), "step {step}");
                }
                _ if step % 500 == 0 => {
                    let modulus = 2 + state % 5;
                    let keep = |k: &[u8; 32]| {
                        u64::from_le_bytes(k[..8].try_into().unwrap()) % modulus != 0
                    };
                    model.retain(keep);
                    list.retain(keep);
                }
                _ => assert_eq!(list.contains(&key), model.contains(&key), "step {step}"),
            }
            assert_eq!(list.len(), model.len(), "step {step}");
        }
        assert_eq!(list.to_vec(), model);
        assert_eq!(TransientIdList::from(model.clone()), model);
    }
}
