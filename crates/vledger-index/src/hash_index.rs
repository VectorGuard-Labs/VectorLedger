//! In-memory hash index for O(1) point lookups.

use crate::btree::RowLocation;
use std::collections::HashMap;

pub struct HashIndex {
    map: HashMap<Vec<u8>, Vec<RowLocation>>,
}

impl HashIndex {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    pub fn insert(&mut self, key: Vec<u8>, location: RowLocation) {
        self.map.entry(key).or_default().push(location);
    }

    pub fn get(&self, key: &[u8]) -> Option<&Vec<RowLocation>> {
        self.map.get(key)
    }

    pub fn remove_all(&mut self, key: &[u8]) -> Option<Vec<RowLocation>> {
        self.map.remove(key)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl Default for HashIndex {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(page_id: u64, slot_id: u16) -> RowLocation {
        RowLocation { page_id, slot_id }
    }

    #[test]
    fn insert_and_get_round_trips() {
        let mut idx = HashIndex::new();
        idx.insert(b"a".to_vec(), loc(1, 0));
        assert_eq!(idx.get(b"a"), Some(&vec![loc(1, 0)]));
        assert_eq!(idx.get(b"missing"), None);
    }

    #[test]
    fn duplicate_keys_accumulate_locations() {
        let mut idx = HashIndex::new();
        idx.insert(b"a".to_vec(), loc(1, 0));
        idx.insert(b"a".to_vec(), loc(2, 3));
        assert_eq!(idx.get(b"a"), Some(&vec![loc(1, 0), loc(2, 3)]));
        assert_eq!(idx.len(), 1, "one key with two locations");
    }

    #[test]
    fn remove_all_returns_and_forgets_every_location() {
        let mut idx = HashIndex::new();
        idx.insert(b"a".to_vec(), loc(1, 0));
        idx.insert(b"a".to_vec(), loc(2, 0));
        assert_eq!(idx.remove_all(b"a"), Some(vec![loc(1, 0), loc(2, 0)]));
        assert!(idx.is_empty());
        assert_eq!(idx.remove_all(b"a"), None, "second removal is a no-op");
    }

    #[test]
    fn empty_and_default_indexes_behave_the_same() {
        let idx = HashIndex::default();
        assert!(idx.is_empty());
        assert_eq!(idx.len(), 0);
        assert_eq!(idx.get(b"anything"), None);
    }
}
