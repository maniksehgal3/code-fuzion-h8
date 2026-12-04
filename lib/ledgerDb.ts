import type { Pool, PoolClient } from "pg";
import { pool } from "@/lib/db";
import { loadTrustedKeys } from "@/lib/trustedKeys";
import { parsePayload } from "@/lib/payload";
import {
  planPublishBatch,
  type LedgerEntry,
  type PublishItem,
} from "@/lib/ledger";

export interface LedgerEntryRow {
  seq: number | string;
  result_ref: string;
  prev_hash: string;
  payload: string;
  payload_hash: string;
  signatures: string;
  sigs_hash: string;
  entry_hash: string;
  registry_sig: string;
}

const HEX_64_REGEX = /^[0-9a-f]{64}$/;

/**
 * Converts a snake_case ledger_entries row into a camelCase LedgerEntry.
 * Ensures seq is always a JavaScript number.
 */
export function rowToEntry(row: LedgerEntryRow): LedgerEntry {
  return {
    seq: Number(row.seq),
    resultRef: row.result_ref,
    prevHash: row.prev_hash,
    payload: row.payload,
    payloadHash: row.payload_hash,
    signatures: row.signatures,
    sigsHash: row.sigs_hash,
    entryHash: row.entry_hash,
    registrySig: row.registry_sig,
  };
}

/**
 * Loads all ledger entries ordered by seq ascending.
 */
export async function loadEntries(
  client: Pool | PoolClient
): Promise<LedgerEntry[]> {
  const res = await client.query<LedgerEntryRow>(
    "SELECT seq, result_ref, prev_hash, payload, payload_hash, signatures, sigs_hash, entry_hash, registry_sig FROM ledger_entries ORDER BY seq"
  );
  return res.rows.map(rowToEntry);
}

/**
 * Validates, chains, signs, and atomically inserts a batch of PUBLISH items
 * into ledger_entries and results inside a single advisory-locked transaction.
 */
export async function publishBatchToDb(
  items: PublishItem[]
): Promise<{ firstSeq: number; lastSeq: number; count: number }> {
  const trustedKeys = loadTrustedKeys();
  const { ledgerId } = trustedKeys;

  const registryPrivateKeyHex = process.env.REGISTRY_PRIVATE_KEY;
  if (
    typeof registryPrivateKeyHex !== "string" ||
    !HEX_64_REGEX.test(registryPrivateKeyHex)
  ) {
    throw new Error(
      "REGISTRY_PRIVATE_KEY must be set to exactly 64 lowercase hex characters."
    );
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(8)");

    const existingEntries = await loadEntries(client);

    const { entries } = await planPublishBatch({
      ledgerId,
      existingEntries,
      items,
      trustedKeys,
      registryPrivateKeyHex,
    });

    for (const entry of entries) {
      await client.query(
        `INSERT INTO ledger_entries (
          seq, result_ref, prev_hash, payload, payload_hash,
          signatures, sigs_hash, entry_hash, registry_sig
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          entry.seq,
          entry.resultRef,
          entry.prevHash,
          entry.payload,
          entry.payloadHash,
          entry.signatures,
          entry.sigsHash,
          entry.entryHash,
          entry.registrySig,
        ]
      );

      const parsed = parsePayload(entry.payload, ledgerId);
      await client.query(
        `INSERT INTO results (
          result_ref, roll_no, name, exam, marks, ledger_seq
        ) VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
        [
          entry.resultRef,
          parsed.roll,
          parsed.name,
          parsed.exam,
          JSON.stringify(parsed.marks),
          entry.seq,
        ]
      );
    }

    await client.query("COMMIT");

    return {
      firstSeq: entries[0].seq,
      lastSeq: entries[entries.length - 1].seq,
      count: entries.length,
    };
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch {
      // Ignore rollback errors so the original error is rethrown
    }
    throw err;
  } finally {
    client.release();
  }
}
