import { describe, it, expect, vi } from "vitest";

vi.hoisted(() => {
  if (!process.env.DATABASE_URL) {
    process.env.DATABASE_URL = "postgres://unused:unused@localhost:5432/unused";
  }
});

import { rowToEntry, type LedgerEntryRow } from "@/lib/ledgerDb";

describe("rowToEntry", () => {
  it("maps all snake_case columns to camelCase LedgerEntry fields", () => {
    const row: LedgerEntryRow = {
      seq: 42,
      result_ref: "a".repeat(32),
      prev_hash: "b".repeat(64),
      payload: '{"v":1}',
      payload_hash: "c".repeat(64),
      signatures: '[{"keyId":"k1","sig":"s1"}]',
      sigs_hash: "d".repeat(64),
      entry_hash: "e".repeat(64),
      registry_sig: "f".repeat(128),
    };

    const entry = rowToEntry(row);

    expect(entry).toEqual({
      seq: 42,
      resultRef: "a".repeat(32),
      prevHash: "b".repeat(64),
      payload: '{"v":1}',
      payloadHash: "c".repeat(64),
      signatures: '[{"keyId":"k1","sig":"s1"}]',
      sigsHash: "d".repeat(64),
      entryHash: "e".repeat(64),
      registrySig: "f".repeat(128),
    });
    expect(typeof entry.seq).toBe("number");
  });

  it("coerces string seq from pg into a number", () => {
    const row: LedgerEntryRow = {
      seq: "7",
      result_ref: "1".repeat(32),
      prev_hash: "0".repeat(64),
      payload: "{}",
      payload_hash: "2".repeat(64),
      signatures: "[]",
      sigs_hash: "3".repeat(64),
      entry_hash: "4".repeat(64),
      registry_sig: "5".repeat(128),
    };

    const entry = rowToEntry(row);

    expect(entry.seq).toBe(7);
    expect(typeof entry.seq).toBe("number");
  });
});
