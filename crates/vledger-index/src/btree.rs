//! In-memory B-tree primary key index.
//!
//! Maps `key: Vec<u8>` → `(page_id: u64, slot_id: u16)`.
//! Backed by `std::collections::BTreeMap` in Phase 1.

use std::collections::BTreeMap;

use crate::error::IndexError;

/// Location of a row within the page store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowLocation {
    pub page_id: u64,
    pub slot_id: u16,
}

/// A sorted, in-memory key → RowLocation index.
pub struct BTreeIndex {
    map: BTreeMap<Vec<u8>, RowLocation>,
    unique: bool,
}

impl BTreeIndex {
    /// Create a new unique index.
    pub fn new_unique() -> Self {
        Self {
            map: BTreeMap::new(),
            unique: true,
        }
    }

    /// Create a new non-unique index.
    pub fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            unique: false,
        }
    }

    /// Insert a key → location mapping.
    pub fn insert(&mut self, key: Vec<u8>, location: RowLocation) -> Result<(), IndexError> {
        if self.unique && self.map.contains_key(&key) {
            return Err(IndexError::DuplicateKey(hex::encode(&key)));
        }
        self.map.insert(key, location);
        Ok(())
    }

    /// Look up a key.
    pub fn get(&self, key: &[u8]) -> Option<RowLocation> {
        self.map.get(key).copied()
    }

    /// Remove a key (used for MVCC delete markers).
    pub fn remove(&mut self, key: &[u8]) -> Option<RowLocation> {
        self.map.remove(key)
    }

    /// Range scan: returns all (key, location) pairs in [start, end).
    pub fn range<'a>(
        &'a self,
        start: &[u8],
        end: &[u8],
    ) -> impl Iterator<Item = (&'a Vec<u8>, &'a RowLocation)> {
        self.map.range(start.to_vec()..end.to_vec())
    }

    /// Number of entries in the index.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl Default for BTreeIndex {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_lookup() {
        let mut idx = BTreeIndex::new_unique();
        idx.insert(
            b"key1".to_vec(),
            RowLocation {
                page_id: 1,
                slot_id: 0,
            },
        )
        .unwrap();
        assert_eq!(
            idx.get(b"key1"),
            Some(RowLocation {
                page_id: 1,
                slot_id: 0
            })
        );
    }

    #[test]
    fn duplicate_key_unique_index_fails() {
        let mut idx = BTreeIndex::new_unique();
        idx.insert(
            b"k".to_vec(),
            RowLocation {
                page_id: 1,
                slot_id: 0,
            },
        )
        .unwrap();
        assert!(idx
            .insert(
                b"k".to_vec(),
                RowLocation {
                    page_id: 2,
                    slot_id: 0
                }
            )
            .is_err());
    }

    fn loc(page_id: u64, slot_id: u16) -> RowLocation {
        RowLocation { page_id, slot_id }
    }

    #[test]
    fn duplicate_error_names_the_key_in_hex() {
        let mut idx = BTreeIndex::new_unique();
        idx.insert(vec![0xde, 0xad], loc(1, 0)).unwrap();
        let err = idx.insert(vec![0xde, 0xad], loc(2, 0)).unwrap_err();
        assert!(
            matches!(err, IndexError::DuplicateKey(ref key) if key == "dead"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn non_unique_index_overwrites_the_location() {
        let mut idx = BTreeIndex::new();
        idx.insert(b"k".to_vec(), loc(1, 0)).unwrap();
        idx.insert(b"k".to_vec(), loc(9, 4)).unwrap();
        assert_eq!(idx.get(b"k"), Some(loc(9, 4)));
        assert_eq!(idx.len(), 1, "overwrite must not duplicate the key");
    }

    #[test]
    fn remove_drops_the_key_and_returns_its_location() {
        let mut idx = BTreeIndex::new_unique();
        idx.insert(b"k".to_vec(), loc(1, 0)).unwrap();
        assert_eq!(idx.remove(b"k"), Some(loc(1, 0)));
        assert_eq!(idx.remove(b"k"), None);
        assert!(idx.is_empty());
    }

    #[test]
    fn range_is_half_open_and_ordered() {
        let mut idx = BTreeIndex::new_unique();
        for (key, page) in [
            (b"a".to_vec(), 1u64),
            (b"b".to_vec(), 2),
            (b"c".to_vec(), 3),
            (b"d".to_vec(), 4),
        ] {
            idx.insert(key, loc(page, 0)).unwrap();
        }

        let keys: Vec<&[u8]> = idx.range(b"b", b"d").map(|(k, _)| k.as_slice()).collect();
        assert_eq!(keys, vec![&b"b"[..], &b"c"[..]], "end bound is exclusive");

        assert_eq!(idx.range(b"x", b"z").count(), 0, "empty range");
        assert_eq!(idx.range(b"a", b"e").count(), 4, "full range");
    }

    #[test]
    fn default_index_is_non_unique_and_empty() {
        let idx = BTreeIndex::default();
        assert!(idx.is_empty());
        assert_eq!(idx.len(), 0);
        assert_eq!(idx.get(b"k"), None);
    }
}
