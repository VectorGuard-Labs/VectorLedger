//! WAL durability and crash-recovery tests added during the VectorGuard
//! TestAssure audit.
//!
//! Before this file the crate had **no tests at all** for `writer.rs`,
//! `reader.rs`, `recovery.rs` or `segment.rs`; the only WAL-level assertions
//! lived in `vledger-ledger` and tolerated both "recovered" and "lost"
//! outcomes.  These tests pin the documented contract:
//!
//! * committed transactions are replayed, uncommitted / rolled-back ones are
//!   discarded;
//! * a torn tail stops replay at the tear and is reported (`torn_write_detected`);
//! * the CRC-32 and Ed25519 commit signature are enforced on read;
//! * sequence numbers do not go backwards across a reopen.
//!
//! Tests marked `#[ignore]` assert correct behaviour that the current
//! implementation violates; they document confirmed defects.  Production code
//! was intentionally not modified by the audit.

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use crate::record::{CommitPayload, DataPayload, MutationKind};
    use crate::{RecordType, WalError, WalReader, WalWriter};

    fn wal_dir() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let wal = dir.path().join("wal");
        (dir, wal)
    }

    fn data_payload(row: &[u8]) -> DataPayload {
        DataPayload {
            table_id: 1,
            page_id: 0,
            slot_id: 0,
            mutation: MutationKind::Insert,
            row_data: row.to_vec(),
            row_hash: *blake3::hash(row).as_bytes(),
            prev_hash: None,
        }
    }

    fn unsigned_commit(payloads: &[DataPayload]) -> CommitPayload {
        let mut h = blake3::Hasher::new();
        for p in payloads {
            h.update(&p.row_hash);
        }
        CommitPayload {
            record_count: payloads.len() as u32,
            tx_hash: *h.finalize().as_bytes(),
            signature: Vec::new(),
            signer_pubkey: Vec::new(),
        }
    }

    fn signed_commit(payloads: &[DataPayload], key: &ed25519_dalek::SigningKey) -> CommitPayload {
        use ed25519_dalek::Signer;
        let mut commit = unsigned_commit(payloads);
        let mut msg = Vec::with_capacity(36);
        msg.extend_from_slice(&commit.tx_hash);
        msg.extend_from_slice(&commit.record_count.to_le_bytes());
        commit.signature = key.sign(&msg).to_bytes().to_vec();
        commit.signer_pubkey = key.verifying_key().to_bytes().to_vec();
        commit
    }

    /// Write a complete, committed transaction with one row.
    fn write_tx(writer: &mut WalWriter, tx_id: u64, row: &[u8]) -> CommitPayload {
        let payload = data_payload(row);
        writer
            .append(tx_id, RecordType::Begin, Vec::new())
            .unwrap();
        writer
            .append_record(tx_id, RecordType::Data, &payload)
            .unwrap();
        let commit = unsigned_commit(std::slice::from_ref(&payload));
        writer
            .append_record(tx_id, RecordType::Commit, &commit)
            .unwrap();
        commit
    }

    fn segment_path(wal_dir: &Path, index: u64) -> PathBuf {
        wal_dir.join(crate::segment::segment_filename(index))
    }

    // ══════════════════════════════════════════════════════════════════════
    // Happy path
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn committed_transaction_is_replayed_after_reopen() {
        let (_dir, wal) = wal_dir();
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            write_tx(&mut writer, 1, b"row-one");
            writer.sync().unwrap();
        }

        let recovery = crate::recover(&wal).unwrap();
        assert_eq!(
            recovery.committed.len(),
            1,
            "one committed transaction must be replayed"
        );
        let tx = &recovery.committed[0];
        assert_eq!(tx.tx_id, 1);
        assert_eq!(tx.data_payloads.len(), 1, "the Data record must be kept");
        assert_eq!(tx.data_payloads[0].row_data, b"row-one");
        assert!(!recovery.torn_write_detected);
        assert_eq!(recovery.discarded_tx_count, 0);
    }

    #[test]
    fn multiple_committed_transactions_replay_in_sequence_order() {
        let (_dir, wal) = wal_dir();
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            write_tx(&mut writer, 10, b"first");
            write_tx(&mut writer, 20, b"second");
            write_tx(&mut writer, 30, b"third");
            writer.sync().unwrap();
        }

        let recovery = crate::recover(&wal).unwrap();
        let tx_ids: Vec<u64> = recovery.committed.iter().map(|t| t.tx_id).collect();
        assert_eq!(tx_ids, vec![10, 20, 30]);
    }

    #[test]
    fn uncommitted_transaction_is_discarded() {
        let (_dir, wal) = wal_dir();
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            let payload = data_payload(b"never-committed");
            writer.append(7, RecordType::Begin, Vec::new()).unwrap();
            writer
                .append_record(7, RecordType::Data, &payload)
                .unwrap();
            writer.sync().unwrap();
            // No Commit record.
        }

        let recovery = crate::recover(&wal).unwrap();
        assert!(
            recovery.committed.is_empty(),
            "a transaction without a Commit record must never be replayed"
        );
        assert_eq!(recovery.discarded_tx_count, 1);
    }

    #[test]
    fn rolled_back_transaction_is_discarded() {
        let (_dir, wal) = wal_dir();
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            let payload = data_payload(b"rolled-back");
            writer.append(8, RecordType::Begin, Vec::new()).unwrap();
            writer
                .append_record(8, RecordType::Data, &payload)
                .unwrap();
            writer
                .append(8, RecordType::Rollback, Vec::new())
                .unwrap();
            writer.sync().unwrap();
        }

        let recovery = crate::recover(&wal).unwrap();
        assert!(recovery.committed.is_empty(), "rollback must discard the transaction");
        assert_eq!(
            recovery.discarded_tx_count, 0,
            "an explicitly rolled-back transaction is not an in-flight discard"
        );
    }

    #[test]
    fn sequence_numbers_continue_after_reopen() {
        let (_dir, wal) = wal_dir();
        let first_seq;
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            first_seq = write_record_and_seq(&mut writer, b"one");
            writer.sync().unwrap();
        }

        let mut writer = WalWriter::open(&wal).unwrap();
        let second_seq = write_record_and_seq(&mut writer, b"two");
        assert!(
            second_seq > first_seq,
            "sequence must increase after reopen (got {second_seq} after {first_seq})"
        );

        let recovery = crate::recover(&wal).unwrap();
        let mut seqs: Vec<u64> = recovery
            .committed
            .iter()
            .map(|t| t.commit_record.header.sequence)
            .collect();
        assert_eq!(seqs.len(), 2);
        seqs.sort_unstable();
        seqs.dedup();
        assert_eq!(seqs.len(), 2, "WAL sequence numbers must be unique");
    }

    fn write_record_and_seq(writer: &mut WalWriter, row: &[u8]) -> u64 {
        let payload = data_payload(row);
        writer.append(1, RecordType::Begin, Vec::new()).unwrap();
        writer
            .append_record(1, RecordType::Data, &payload)
            .unwrap();
        let commit = unsigned_commit(std::slice::from_ref(&payload));
        writer
            .append_record(1, RecordType::Commit, &commit)
            .unwrap()
            .header
            .sequence
    }

    // ══════════════════════════════════════════════════════════════════════
    // Torn writes and corruption
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn torn_tail_stops_replay_and_preserves_prior_transactions() {
        let (_dir, wal) = wal_dir();
        let seg;
        let len_after_first;
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            write_tx(&mut writer, 1, b"durable-first");
            writer.sync().unwrap();
            seg = segment_path(&wal, 0);
            len_after_first = std::fs::metadata(&seg).unwrap().len();
            write_tx(&mut writer, 2, b"torn-second");
            writer.sync().unwrap();
        }

        // Remove the last 5 bytes (part of the second Commit record's CRC).
        let file = OpenOptions::new().write(true).open(&seg).unwrap();
        let full_len = std::fs::metadata(&seg).unwrap().len();
        assert!(full_len > len_after_first + 5);
        file.set_len(full_len - 5).unwrap();
        file.sync_all().unwrap();

        let recovery = crate::recover(&wal).unwrap();
        assert_eq!(
            recovery.committed.len(),
            1,
            "transactions before the tear must survive"
        );
        assert_eq!(recovery.committed[0].tx_id, 1);
        assert!(
            recovery.torn_write_detected,
            "a truncated record must be reported as a torn write"
        );

        // The torn transaction must not be replayed.
        assert!(
            recovery.committed.iter().all(|t| t.tx_id != 2),
            "a transaction whose Commit record was torn must not be replayed"
        );
    }

    #[test]
    fn corrupted_payload_byte_is_reported_as_checksum_mismatch() {
        let (_dir, wal) = wal_dir();
        let seg;
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            write_tx(&mut writer, 1, b"UNIQUE-ROW-MARKER-1234567890");
            writer.sync().unwrap();
            seg = segment_path(&wal, 0);
        }

        // Flip one byte inside the Data payload.
        let mut bytes = std::fs::read(&seg).unwrap();
        let marker = b"UNIQUE-ROW-MARKER-1234567890";
        let pos = bytes
            .windows(marker.len())
            .position(|w| w == marker)
            .expect("row marker must be present in the segment");
        bytes[pos + 3] ^= 0xFF;
        std::fs::write(&seg, &bytes).unwrap();

        let reader = WalReader::open(&wal).unwrap();
        let errors: Vec<WalError> = reader.filter_map(|r| r.err()).collect();
        assert!(
            errors
                .iter()
                .any(|e| matches!(e, WalError::ChecksumMismatch { .. })),
            "a flipped payload byte must surface WalError::ChecksumMismatch, got {errors:?}"
        );

        let recovery = crate::recover(&wal).unwrap();
        assert!(
            recovery.torn_write_detected,
            "recovery must flag the corrupted record"
        );
    }

    #[test]
    fn truncated_record_returns_typed_error() {
        let (_dir, wal) = wal_dir();
        std::fs::create_dir_all(&wal).unwrap();
        let seg = segment_path(&wal, 0);
        let mut file = std::fs::File::create(&seg).unwrap();
        // Valid magic, but the rest of the 34-byte header is missing.
        file.write_all(&crate::WAL_MAGIC.to_le_bytes()).unwrap();
        file.sync_all().unwrap();

        let reader = WalReader::open(&wal).unwrap();
        let errors: Vec<WalError> = reader.filter_map(|r| r.err()).collect();
        assert!(
            errors
                .iter()
                .any(|e| matches!(e, WalError::TruncatedRecord { .. })),
            "a partial header must yield WalError::TruncatedRecord, got {errors:?}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Commit signatures
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn valid_commit_signature_passes_verified_recovery() {
        let (_dir, wal) = wal_dir();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            let payload = data_payload(b"signed-row");
            writer.append(9, RecordType::Begin, Vec::new()).unwrap();
            writer
                .append_record(9, RecordType::Data, &payload)
                .unwrap();
            let commit = signed_commit(std::slice::from_ref(&payload), &key);
            writer
                .append_record(9, RecordType::Commit, &commit)
                .unwrap();
            writer.sync().unwrap();
        }

        let recovery = crate::recover_verified(&wal, None)
            .expect("a correctly signed commit must pass verified recovery");
        assert_eq!(recovery.committed.len(), 1);
    }

    #[test]
    fn forged_commit_signature_is_rejected() {
        let (_dir, wal) = wal_dir();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            let payload = data_payload(b"signed-row");
            writer.append(9, RecordType::Begin, Vec::new()).unwrap();
            writer
                .append_record(9, RecordType::Data, &payload)
                .unwrap();
            let mut commit = signed_commit(std::slice::from_ref(&payload), &key);
            commit.signature[0] ^= 0xFF;
            writer
                .append_record(9, RecordType::Commit, &commit)
                .unwrap();
            writer.sync().unwrap();
        }

        let err = crate::recover_verified(&wal, None)
            .expect_err("a forged signature must fail verified recovery");
        assert!(
            matches!(err, WalError::SignatureInvalid { .. }),
            "expected SignatureInvalid, got {err:?}"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): recovery never recomputes row_hash from row_data, and \
                verify_commit_full hashes the untrusted row_hash field.  A WAL \
                rewrite with valid CRC and a valid commit signature can therefore \
                swap row_data for arbitrary content and still pass verified recovery"]
    fn data_row_hash_must_be_verified_against_row_data() {
        let (_dir, wal) = wal_dir();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            // row_hash claims to describe b"trusted-row", but row_data is
            // different.  Recovery must reject this inconsistency.
            let payload = DataPayload {
                table_id: 1,
                page_id: 0,
                slot_id: 0,
                mutation: MutationKind::Insert,
                row_data: b"attacker-controlled-row".to_vec(),
                row_hash: *blake3::hash(b"trusted-row").as_bytes(),
                prev_hash: None,
            };
            writer.append(9, RecordType::Begin, Vec::new()).unwrap();
            writer
                .append_record(9, RecordType::Data, &payload)
                .unwrap();
            let commit = signed_commit(std::slice::from_ref(&payload), &key);
            writer
                .append_record(9, RecordType::Commit, &commit)
                .unwrap();
            writer.sync().unwrap();
        }

        assert!(
            crate::recover_verified(&wal, None).is_err(),
            "a Data record whose row_hash does not match row_data must be rejected"
        );
    }

    #[test]
    #[ignore = "DEFECT (P0): verify_commit_signature() treats a malformed (non-64-byte) \
                signature as an unsigned legacy record and returns Ok, so truncating the \
                signature to 63 bytes disables signature verification entirely"]
    fn malformed_signature_length_must_not_be_accepted() {
        let (_dir, wal) = wal_dir();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            let payload = data_payload(b"signed-row");
            writer.append(9, RecordType::Begin, Vec::new()).unwrap();
            writer
                .append_record(9, RecordType::Data, &payload)
                .unwrap();
            let mut commit = signed_commit(std::slice::from_ref(&payload), &key);
            commit.signature.truncate(63);
            writer
                .append_record(9, RecordType::Commit, &commit)
                .unwrap();
            writer.sync().unwrap();
        }

        assert!(
            crate::recover_verified(&wal, None).is_err(),
            "a non-zero but malformed signature must be rejected, not treated as unsigned"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Append after a torn tail — confirmed durability defect
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    #[ignore = "DEFECT (P0): WalWriter::open() resumes at EOF *after* the torn bytes and \
                never truncates the torn tail, so every transaction committed after the \
                restart following a tear is unreachable by recovery"]
    fn records_written_after_a_torn_tail_are_recoverable() {
        let (_dir, wal) = wal_dir();
        let seg;
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            write_tx(&mut writer, 1, b"first");
            writer.sync().unwrap();
            seg = segment_path(&wal, 0);
            write_tx(&mut writer, 2, b"torn");
            writer.sync().unwrap();
        }

        let full_len = std::fs::metadata(&seg).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&seg)
            .unwrap()
            .set_len(full_len - 5)
            .unwrap();

        // Restart, then append a new committed transaction.
        {
            let mut writer = WalWriter::open(&wal).unwrap();
            write_tx(&mut writer, 3, b"after-restart");
            writer.sync().unwrap();
        }

        let recovery = crate::recover(&wal).unwrap();
        assert!(
            recovery.committed.iter().any(|t| t.tx_id == 1),
            "the transaction before the tear must still be replayed"
        );
        assert!(
            recovery.committed.iter().any(|t| t.tx_id == 3),
            "a transaction committed after the restart must be recoverable; \
             recovery currently stops at the un-truncated torn tail (committed={:?})",
            recovery
                .committed
                .iter()
                .map(|t| t.tx_id)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn encrypted_wal_requires_the_correct_key() {
        let (_dir, wal) = wal_dir();
        let key = [0x42u8; 32];
        let wrong = [0x24u8; 32];
        {
            let mut writer = WalWriter::open_encrypted(&wal, key).unwrap();
            write_tx(&mut writer, 1, b"secret-row");
            writer.sync().unwrap();
        }

        let good = crate::recover_verified(&wal, Some(key)).expect("correct key must decrypt");
        assert_eq!(good.committed.len(), 1);
        assert_eq!(good.committed[0].data_payloads[0].row_data, b"secret-row");

        let recovery = crate::recover_verified(&wal, Some(wrong))
            .expect("recovery reports a torn write rather than a hard error");
        assert!(
            recovery.committed.is_empty(),
            "no transaction may be replayed with the wrong key"
        );
        assert!(recovery.torn_write_detected);
    }

}
