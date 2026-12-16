// Regression tests for the gateway's ledger-derived investigation facts.
//
// Run with: node --test gateway/server.test.mjs
//
// The gateway talks to a ledger over TLS. These tests replace that boundary
// with a fake query function so every rule-input can be exercised without a
// running database. The test module must set environment before importing
// server.mjs because the server reads configuration at module load.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.VLEDGER_TLS_INSECURE = '1'; // loopback-only; avoids needing a CA file
process.env.R5_THRESHOLD_AMOUNT = '5000000';

const { investigate } = await import('./server.mjs');

const ZERO = '0'.repeat(64);
const seq = 1;
const entryRow = {
  sequence: '1',
  id: '11111111-1111-1111-1111-111111111111',
  status: 'Posted',
  description: 'Wire to Acme',
  domain: 'main',
  effective_at: '2026-01-01T00:00:00+00:00',
  posted_at: '2026-01-01T00:00:01+00:00',
  external_ref: 'TXN-00412',
  content_hash: 'a'.repeat(64),
  chain_hash: 'b'.repeat(64),
  lines: 'ignored by this test',
  metadata: '{"counterparty_id":"CP-119"}',
  effective_status: 'Posted',
  reverses_entry_id: '',
  reversed_by: '',
  approved_by: '',
  prev_hash: ZERO,
};
const previousRow = {
  sequence: '0',
  id: '00000000-0000-0000-0000-000000000000',
  status: 'Posted',
  posted_at: '2026-01-01T00:00:00+00:00',
  content_hash: 'c'.repeat(64),
  chain_hash: 'd'.repeat(64),
  prev_hash: ZERO,
  metadata: '',
  effective_status: 'Posted',
  reverses_entry_id: '',
  reversed_by: '',
  approved_by: '',
};
const lineRows = [
  { sequence: '1', account_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', dr_cr: 'Debit', amount: '1200000', currency: 'USD' },
  { sequence: '1', account_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', dr_cr: 'Credit', amount: '1200000', currency: 'USD' },
];
const accountRows = [
  { id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', code: 'CASH', name: 'Cash', status: 'Active', domain: 'main', currency: 'USD', balance: '0', require_four_eyes: 'false', exposure_limit: 'NULL', legal_hold: 'false' },
  { id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', code: 'REV', name: 'Revenue', status: 'Active', domain: 'main', currency: 'USD', balance: '0', require_four_eyes: 'false', exposure_limit: 'NULL', legal_hold: 'false' },
];
const proof = { root_hex: 'e'.repeat(64), leaf_count: 1, verified: true };

function makeQuery(overrides = {}) {
  const state = {
    entry: { ...entryRow },
    previous: { ...previousRow },
    lines: lineRows,
    accounts: accountRows,
    proof,
    merkleRoot: 'e'.repeat(64),
    verifyEntry: { sequence: '1', status: 'VALID', content_hash: 'a'.repeat(64), chain_hash: 'b'.repeat(64) },
    verifyChain: { status: 'OK', entries_verified: '2', chain_tip: 'b'.repeat(64) },
    ...overrides,
  };
  const empty = { message: '', rows: [], proof: null };
  const entryFor = n => {
    if (state.entry && n === Number(state.entry.sequence)) return state.entry;
    if (state.previous && n === Number(state.previous.sequence)) return state.previous;
    return null;
  };
  return async (sql, withProof = false) => {
    let m;
    if ((m = /^SELECT \* FROM ledger WHERE sequence = (\d+)$/.exec(sql))) {
      const entry = entryFor(Number(m[1]));
      return { ...empty, message: entry ? '1 rows' : '0 rows', rows: entry ? [entry] : [], proof: withProof ? state.proof : null };
    }
    if ((m = /^SELECT VERIFY_ENTRY\((\d+)\)$/.exec(sql))) {
      return { ...empty, message: state.verifyEntry ? 'Entry hash verified' : 'entry not found', rows: state.verifyEntry ? [state.verifyEntry] : [] };
    }
    if ((m = /^SELECT VERIFY_CHAIN\((\d+), (\d+)\)$/.exec(sql))) {
      return {
        ...empty,
        message: state.verifyChain ? 'Chain range verified' : `INTEGRITY FAILURE: chain broken at ${m[2]}`,
        rows: state.verifyChain ? [state.verifyChain] : [],
      };
    }
    if ((m = /^SELECT MERKLE_ROOT\((\d+), (\d+)\)$/.exec(sql))) {
      return { ...empty, message: 'root', rows: state.merkleRoot ? [{ merkle_root: state.merkleRoot }] : [] };
    }
    if ((m = /^SELECT \* FROM ledger_lines WHERE sequence = (\d+)$/.exec(sql))) {
      return { ...empty, message: 'lines', rows: state.lines };
    }
    if (/^SELECT \* FROM accounts WHERE id IN/.test(sql)) {
      if (state.accountsError) throw new Error(state.accountsError);
      return { ...empty, message: 'accounts', rows: state.accounts };
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };
}

const get = (result, field) => result.fields[field].value;

test('happy path: every rule input is derived from ledger facts', async () => {
  const result = await investigate(makeQuery(), '1');
  assert.equal(result.found, true);
  assert.equal(get(result, 'hash_match'), 'yes');
  assert.equal(get(result, 'prior_hash_match'), 'yes');
  assert.equal(get(result, 'merkle'), 'yes');
  assert.equal(get(result, 'timestamp'), 'yes');
  assert.equal(get(result, 'amount'), '1200000');
  assert.equal(get(result, 'reversal'), 'no');
  assert.equal(get(result, 'foureyes_required'), 'no');
  assert.equal(get(result, 'txn_id'), 'TXN-00412');
  assert.equal(get(result, 'counterparty'), 'CP-119');
  assert.equal(result.fields.counterparty_approved.source, 'analyst');
  assert.equal(get(result, 'counterparty_approved'), null);
  assert.equal(result.threshold.value, '5000000');
  assert.equal(result.lines.length, 2);
  assert.deepEqual(result.notes, []);
});

test('first entry with no exposed prev_hash leaves R3 evidence unavailable', async () => {
  const result = await investigate(makeQuery({ entry: { ...entryRow, prev_hash: '' } }), '1');
  assert.equal(get(result, 'prior_hash_match'), null);
  assert.match(result.fields.prior_hash_match.detail, /unavailable/);
});

test('R2: VERIFY_ENTRY mismatch or response-row mismatch fails', async () => {
  let result = await investigate(makeQuery({ verifyEntry: { sequence: '1', status: 'CORRUPTED', content_hash: 'a'.repeat(64), chain_hash: 'b'.repeat(64) } }), '1');
  assert.equal(get(result, 'hash_match'), 'no');
  result = await investigate(makeQuery({ verifyEntry: { sequence: '2', status: 'VALID', content_hash: 'a'.repeat(64), chain_hash: 'b'.repeat(64) } }), '1');
  assert.equal(get(result, 'hash_match'), 'no');
});

test('R3: an INTEGRITY FAILURE is a definite chain failure, not missing evidence', async () => {
  const result = await investigate(makeQuery({
    entry: { ...entryRow, sequence: '2', prev_hash: 'd'.repeat(64) },
    previous: { ...previousRow, sequence: '1', chain_hash: 'd'.repeat(64) },
    verifyChain: null,
  }), '2');
  assert.equal(get(result, 'prior_hash_match'), 'no');
  assert.match(result.fields.prior_hash_match.detail, /INTEGRITY FAILURE/);
});

test('R3: VERIFY_CHAIN is authoritative when the predecessor is outside the user domain', async () => {
  const scoped = await investigate(makeQuery({
    entry: { ...entryRow, sequence: '2', prev_hash: 'd'.repeat(64) },
    previous: null,
  }), '2');
  assert.equal(get(scoped, 'prior_hash_match'), 'yes');

  const missing = await investigate(makeQuery({
    entry: { ...entryRow, sequence: '2', prev_hash: 'd'.repeat(64) },
    previous: null,
    verifyChain: { status: 'OK', entries_verified: '1', chain_tip: 'b'.repeat(64) },
  }), '2');
  assert.equal(get(missing, 'prior_hash_match'), 'no');
});

test('R3: chain tip or prev_hash mismatch fails', async () => {
  const base = {
    entry: { ...entryRow, sequence: '2', prev_hash: 'd'.repeat(64) },
    previous: { ...previousRow, sequence: '1', chain_hash: 'd'.repeat(64) },
  };
  let result = await investigate(makeQuery({ ...base, verifyChain: { status: 'OK', entries_verified: '2', chain_tip: 'f'.repeat(64) } }), '2');
  assert.equal(get(result, 'prior_hash_match'), 'no');
  result = await investigate(makeQuery({ ...base, entry: { ...base.entry, prev_hash: 'f'.repeat(64) } }), '2');
  assert.equal(get(result, 'prior_hash_match'), 'no');
});

test('R7: missing proof or missing Merkle root leaves evidence unavailable (R1 STOP)', async () => {
  const noProof = await investigate(makeQuery({ proof: null }), '1');
  assert.equal(get(noProof, 'merkle'), null);
  const noRoot = await investigate(makeQuery({ merkleRoot: null }), '1');
  assert.equal(get(noRoot, 'merkle'), null);
});

test('R7: proof root must equal MERKLE_ROOT(seq, seq)', async () => {
  const bad = await investigate(makeQuery({ merkleRoot: 'f'.repeat(64) }), '1');
  assert.equal(get(bad, 'merkle'), 'no');
});

test('R9: account require_four_eyes policy comes from the ledger', async () => {
  const fourEyesAccounts = accountRows.map((a, i) => i === 0 ? { ...a, require_four_eyes: 'true' } : a);
  const pending = await investigate(makeQuery({ accounts: fourEyesAccounts }), '1');
  assert.equal(get(pending, 'foureyes_required'), 'yes');
  assert.deepEqual(pending.approval.required_by_accounts, ['CASH']);

  const approved = await investigate(makeQuery({
    accounts: fourEyesAccounts,
    entry: { ...entryRow, approved_by: 'bob' },
  }), '1');
  assert.equal(get(approved, 'foureyes_required'), 'no');
  assert.equal(approved.approval.approved_by, 'bob');
});

test('R9: unavailable account policy leaves the answer unknown so R1 stops', async () => {
  const missing = await investigate(makeQuery({ accounts: [accountRows[0]] }), '1');
  assert.equal(get(missing, 'foureyes_required'), null);
  assert.equal(missing.approval.policy_known, false);

  const error = await investigate(makeQuery({ accountsError: 'boom' }), '1');
  assert.equal(get(error, 'foureyes_required'), null);
  assert.match(error.fields.foureyes_required.detail, /boom/);
});

test('R9: entries with too many referenced accounts stop instead of building unbounded SQL', async () => {
  const manyAccounts = Array.from({ length: 300 }, (_, i) => ({
    account_id: `00000000-0000-0000-0000-${String(i).padStart(12, '0')}`,
    dr_cr: i % 2 === 0 ? 'Debit' : 'Credit',
    amount: '1200000',
    currency: 'USD',
  }));
  const result = await investigate(makeQuery({ lines: manyAccounts }), '1');
  assert.equal(get(result, 'foureyes_required'), null);
  assert.equal(result.approval.policy_known, false);
  assert.match(result.notes.join(' '), /policy lookup capped/);
});

test('reversal state reflects the ledger effective_status and reversal links', async () => {
  const reversed = await investigate(makeQuery({
    entry: { ...entryRow, effective_status: 'Reversed', reversed_by: '22222222-2222-2222-2222-222222222222' },
  }), '1');
  assert.equal(get(reversed, 'reversal'), 'yes');
  assert.equal(get(reversed, 'correction'), 'new_entry');

  const reversal = await investigate(makeQuery({
    entry: { ...entryRow, effective_status: 'Reversal', reverses_entry_id: '22222222-2222-2222-2222-222222222222' },
  }), '1');
  assert.equal(get(reversal, 'reversal'), 'yes');
});

test('counterparty allow-list is gateway policy, not ledger data', async () => {
  const approved = await investigate(makeQuery(), '1', new Set(['CP-119']));
  assert.equal(approved.fields.counterparty_approved.source, 'gateway allow-list');
  assert.equal(get(approved, 'counterparty_approved'), 'yes');

  const rejected = await investigate(makeQuery(), '1', new Set(['CP-999']));
  assert.equal(get(rejected, 'counterparty_approved'), 'no');

  const noList = await investigate(makeQuery(), '1');
  assert.equal(noList.fields.counterparty_approved.source, 'analyst');
  assert.equal(get(noList, 'counterparty_approved'), null);
});

test('unbalanced and non-USD ledger entries produce warnings', async () => {
  const unbalanced = await investigate(makeQuery({
    lines: [
      { ...lineRows[0], amount: '1200000' },
      { ...lineRows[1], amount: '1' },
    ],
  }), '1');
  assert.match(unbalanced.notes.join(' '), /unbalanced/);

  const eur = await investigate(makeQuery({
    lines: lineRows.map(l => ({ ...l, currency: 'EUR' })),
  }), '1');
  assert.match(eur.notes.join(' '), /Currency is EUR/);
});

test('entry not found returns found=false without inventing rule inputs', async () => {
  const result = await investigate(makeQuery({ entry: null }), '1');
  assert.equal(result.found, false);
  assert.deepEqual(result.fields, {});
});