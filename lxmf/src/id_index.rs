//! A hash index from transient IDs to positions in a caller's vector.
//!
//! A propagation node keeps every stored message's ID in its message store
//! and in the lists of each peer it syncs with: hundreds of thousands of
//! 32-byte IDs, several times over. A `HashMap<[u8; 32], usize>` next to a
//! vector of the IDs stores each ID twice and spends 40 bytes a bucket. This
//! index stores 4-byte positions only and reads the IDs from the vector they
//! already live in, so an ID costs its 32 bytes plus about 5–10.

use std::hash::{BuildHasher, RandomState};

use hashbrown::HashTable;

#[derive(Clone, Default)]
pub(crate) struct IdIndex {
    table: HashTable<u32>,
    hasher: RandomState,
}

impl IdIndex {
    fn hash(&self, id: &[u8; 32]) -> u64 {
        self.hasher.hash_one(id)
    }

    pub(crate) fn len(&self) -> usize {
        self.table.len()
    }

    /// The position of `id`, where `key_at` reads the ID at a position.
    pub(crate) fn find<'a>(
        &self,
        id: &[u8; 32],
        key_at: impl Fn(u32) -> &'a [u8; 32],
    ) -> Option<u32> {
        self.table
            .find(self.hash(id), |&position| key_at(position) == id)
            .copied()
    }

    /// Index `id` at `position`. The caller makes sure it is not indexed yet.
    pub(crate) fn insert<'a>(
        &mut self,
        id: &[u8; 32],
        position: u32,
        key_at: impl Fn(u32) -> &'a [u8; 32],
    ) {
        let hash = self.hash(id);
        let hasher = &self.hasher;
        self.table
            .insert_unique(hash, position, |&p| hasher.hash_one(key_at(p)));
    }

    /// Remove `id`; returns the position it had.
    pub(crate) fn remove<'a>(
        &mut self,
        id: &[u8; 32],
        key_at: impl Fn(u32) -> &'a [u8; 32],
    ) -> Option<u32> {
        let hash = self.hash(id);
        match self
            .table
            .find_entry(hash, |&position| key_at(position) == id)
        {
            Ok(entry) => Some(entry.remove().0),
            Err(_) => None,
        }
    }

    /// Point `id`, indexed at `from`, at `to` instead.
    pub(crate) fn moved(&mut self, id: &[u8; 32], from: u32, to: u32) {
        let hash = self.hash(id);
        if let Some(position) = self.table.find_mut(hash, |&position| position == from) {
            *position = to;
        }
    }

    /// Rebuild the index from scratch for `ids`, at positions 0, 1, ...
    pub(crate) fn rebuild(&mut self, ids: &[[u8; 32]]) {
        self.rebuild_with(ids.len(), |position| &ids[position as usize]);
    }

    /// Rebuild the index for `count` positions, reading IDs with `key_at`.
    pub(crate) fn rebuild_with<'a>(&mut self, count: usize, key_at: impl Fn(u32) -> &'a [u8; 32]) {
        self.table = HashTable::with_capacity(count);
        let hasher = &self.hasher;
        for position in 0..count as u32 {
            let hash = hasher.hash_one(key_at(position));
            self.table
                .insert_unique(hash, position, |&p| hasher.hash_one(key_at(p)));
        }
    }

    pub(crate) fn clear(&mut self) {
        self.table = HashTable::new();
    }
}
