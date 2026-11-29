/**
 * tests/ledger.test.ts
 *
 * Comprehensive Vitest suite for lib/ledger.ts.
 *
 * Key design decisions:
 * - All key pairs are generated fresh in-memory using ed.keygenAsync().
 * - Random IDs (entryId, resultRef, salt) use node:crypto randomBytes, not Math.random.
 * - trustedKeys fixtures are small in-memory objects — not the real trusted-keys.json.
 * - keyIds in fixtures are arbitrary 16-char hex strings; planPublishBatch only looks
 *   them up by keyId in the passed trustedKeys, it does not revalidate keyId integrity.
 * - canonical() rejects decimals, so all scores are safe integers.
 * - createdAt is normalised to .000Z to satisfy the strict ISO-UTC regex in parsePayload.
 */

import { describe, it, expect, beforeAll } from "vitest";
import { randomBytes } from "node:crypto";
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";

// Noble Ed25519 v3 requires a SHA-512 implementation to be injected
ed.hashes.sha512 = sha512;

import { canonical } from "@/lib/canonical";
import {
  GENESIS_PREV_HASH,
  payloadSigningMessage,
  registrySigningMessage,
  signMessage,
  computeEntryHash,
  hashPayload,
  hashSignatures,
} from "@/lib/crypto";
import {
  buildEntry,
  checkEntryIntegrity,
  checkChain,
  planPublishBatch,
  LedgerUnhealthyError,
} from "@/lib/ledger";
import type { LedgerEntry, SignatureItem, PublishItem } from "@/lib/ledger";
import type { TrustedKeysData } from "@/lib/trustedKeys";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** 32 random lowercase hex chars (16 random bytes). */
function makeHex32(): string {
  return randomBytes(16).toString("hex");
}

/** 64 random lowercase hex chars (32 random bytes). */
function makeHex64(): string {
  return randomBytes(32).toString("hex");
}

/** Current UTC timestamp with millisecond precision, normalised to .000Z. */
function nowIso(): string {
  return new Date().toISOString().replace(/\.\d+Z$/, ".000Z");
}

// ---------------------------------------------------------------------------
// Module-level key pairs (generated once, shared across tests)
// ---------------------------------------------------------------------------

type KeyPair = { secretKey: Uint8Array; publicKey: Uint8Array };

let publisherKP: KeyPair;
let registryKP: KeyPair;
let anotherKP: KeyPair; // wrong key for signature mismatch tests
let approverAKP: KeyPair;

let pubHex: (b: Uint8Array) => string;
let secHex: (b: Uint8Array) => string;

/** In-memory trustedKeys fixture for a "test-ledger-1" ledger. */
let trustedKeys: TrustedKeysData;

/** Publisher keyId used in the fixture. */
const PUBLISHER_KID = "aa00000000000000";
const APPROVER_A_KID = "bb00000000000000";
const APPROVER_B_KID = "cc00000000000000";
const REGISTRY_KID = "dd00000000000000";

beforeAll(async () => {
  publisherKP = await ed.keygenAsync();
  registryKP = await ed.keygenAsync();
  anotherKP = await ed.keygenAsync();
  approverAKP = await ed.keygenAsync();

  pubHex = ed.etc.bytesToHex;
  secHex = ed.etc.bytesToHex;

  trustedKeys = {
    ledgerId: "test-ledger-1",
    keys: [
      { keyId: PUBLISHER_KID, role: "publisher", publicKey: pubHex(publisherKP.publicKey) },
      { keyId: APPROVER_A_KID, role: "approverA", publicKey: pubHex(approverAKP.publicKey) },
      { keyId: APPROVER_B_KID, role: "approverB", publicKey: pubHex(anotherKP.publicKey) },
      { keyId: REGISTRY_KID, role: "registry", publicKey: pubHex(registryKP.publicKey) },
    ],
  };
});

// ---------------------------------------------------------------------------
// Payload builder helpers
// ---------------------------------------------------------------------------

function makePublishObj(override: Record<string, unknown> = {}): Record<string, unknown> {
  // Each call gets a unique roll number by default so multiple items in one batch
  // do not collide on the roll+exam uniqueness check.
  const uniqueRoll = "R" + randomBytes(7).toString("hex"); // 15 chars, always unique
  return {
    createdAt: nowIso(),
    entryId: makeHex32(),
    exam: "Final2026",
    ledgerId: "test-ledger-1",
    marks: [["CS101", 90, 100]],
    name: "Alice",
    reason: "",
    resultRef: makeHex32(),
    roll: uniqueRoll,
    salt: makeHex32(),
    supersedes: null,
    type: "PUBLISH",
    v: 1,
    ...override,
  };
}

/** Returns canonical JSON for a valid PUBLISH payload. */
function makePublishText(override: Record<string, unknown> = {}): string {
  return canonical(makePublishObj(override));
}

/** Signs a payloadText and returns a SignatureItem with the publisher keyId. */
async function signWithPublisher(payloadText: string): Promise<SignatureItem> {
  const msg = payloadSigningMessage(payloadText);
  const sig = await signMessage(msg, secHex(publisherKP.secretKey));
  return { keyId: PUBLISHER_KID, sig };
}

/** Builds a valid PublishItem. */
async function makePublishItem(override: Record<string, unknown> = {}): Promise<PublishItem> {
  const payloadText = makePublishText(override);
  const sig = await signWithPublisher(payloadText);
  return { payloadText, signatures: [sig] };
}

// ---------------------------------------------------------------------------
// planPublishBatch convenience wrapper
// ---------------------------------------------------------------------------

async function runBatch(
  items: PublishItem[],
  existingEntries: LedgerEntry[] = []
): Promise<LedgerEntry[]> {
  const result = await planPublishBatch({
    ledgerId: "test-ledger-1",
    existingEntries,
    items,
    trustedKeys,
    registryPrivateKeyHex: secHex(registryKP.secretKey),
  });
  return result.entries;
}

// ---------------------------------------------------------------------------
// 1. Valid batch of 3 — seq, prevHash chain, checkChain passes
// ---------------------------------------------------------------------------

describe("valid batch of 3", () => {
  it("produces seq 1-2-3, correct prevHash chain, and passes checkChain", async () => {
    const items = [
      await makePublishItem(),
      await makePublishItem(),
      await makePublishItem(),
    ];
    const entries = await runBatch(items);

    expect(entries).toHaveLength(3);
    expect(entries[0].seq).toBe(1);
    expect(entries[1].seq).toBe(2);
    expect(entries[2].seq).toBe(3);
    expect(entries[0].prevHash).toBe(GENESIS_PREV_HASH);
    expect(entries[1].prevHash).toBe(entries[0].entryHash);
    expect(entries[2].prevHash).toBe(entries[1].entryHash);

    const findings = await checkChain(entries, "test-ledger-1", pubHex(registryKP.publicKey));
    expect(findings).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 2. Second batch continues from last seq/hash
// ---------------------------------------------------------------------------

describe("second batch", () => {
  it("continues seq and prevHash from the first batch", async () => {
    const first = await runBatch([await makePublishItem(), await makePublishItem()]);
    const second = await runBatch([await makePublishItem()], first);

    expect(second[0].seq).toBe(3);
    expect(second[0].prevHash).toBe(first[1].entryHash);

    const all = [...first, ...second];
    const findings = await checkChain(all, "test-ledger-1", pubHex(registryKP.publicKey));
    expect(findings).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 3–7. Signature and key-role failures
// ---------------------------------------------------------------------------

describe("signature and key failures", () => {
  it("rejects an unknown keyId", async () => {
    const payloadText = makePublishText();
    const msg = payloadSigningMessage(payloadText);
    const sig = await signMessage(msg, secHex(publisherKP.secretKey));
    const item: PublishItem = {
      payloadText,
      signatures: [{ keyId: "0000000000000000", sig }],
    };
    await expect(runBatch([item])).rejects.toThrow(/unknown keyId/);
  });

  it("rejects a keyId whose role is not publisher", async () => {
    const payloadText = makePublishText();
    const msg = payloadSigningMessage(payloadText);
    const sig = await signMessage(msg, secHex(approverAKP.secretKey));
    const item: PublishItem = {
      payloadText,
      signatures: [{ keyId: APPROVER_A_KID, sig }],
    };
    await expect(runBatch([item])).rejects.toThrow(/role.*expected.*publisher/i);
  });

  it("rejects a valid publisher keyId signed with a different private key", async () => {
    const payloadText = makePublishText();
    const msg = payloadSigningMessage(payloadText);
    const wrongSig = await signMessage(msg, secHex(anotherKP.secretKey));
    const item: PublishItem = {
      payloadText,
      signatures: [{ keyId: PUBLISHER_KID, sig: wrongSig }],
    };
    await expect(runBatch([item])).rejects.toThrow(/signature verification failed/);
  });

  it("rejects zero signatures", async () => {
    const payloadText = makePublishText();
    const item: PublishItem = { payloadText, signatures: [] };
    await expect(runBatch([item])).rejects.toThrow(/exactly 1 signature/);
  });

  it("rejects two signatures", async () => {
    const payloadText = makePublishText();
    const msg = payloadSigningMessage(payloadText);
    const sig = await signMessage(msg, secHex(publisherKP.secretKey));
    const item: PublishItem = {
      payloadText,
      signatures: [{ keyId: PUBLISHER_KID, sig }, { keyId: PUBLISHER_KID, sig }],
    };
    await expect(runBatch([item])).rejects.toThrow(/exactly 1 signature/);
  });
});

// ---------------------------------------------------------------------------
// 8. Payload edited after signing
// ---------------------------------------------------------------------------

describe("edited payload", () => {
  it("rejects a payload that was altered after signing", async () => {
    const payloadText = makePublishText();
    const msg = payloadSigningMessage(payloadText);
    const sig = await signMessage(msg, secHex(publisherKP.secretKey));
    // Alter one character in the signed text
    const tampered = payloadText.slice(0, -1) + (payloadText.endsWith("1") ? "2" : "1");
    const item: PublishItem = { payloadText: tampered, signatures: [{ keyId: PUBLISHER_KID, sig }] };
    await expect(runBatch([item])).rejects.toThrow();
  });
});

// ---------------------------------------------------------------------------
// 9. CORRECTION payload rejected
// ---------------------------------------------------------------------------

describe("CORRECTION payload", () => {
  it("is rejected by planPublishBatch", async () => {
    const corrObj = {
      createdAt: nowIso(),
      entryId: makeHex32(),
      exam: "Final2026",
      ledgerId: "test-ledger-1",
      marks: [["CS101", 90, 100]],
      name: "Alice",
      reason: "Data entry error",
      resultRef: makeHex32(),
      roll: "R" + randomBytes(7).toString("hex"),
      salt: makeHex32(),
      supersedes: makeHex64(),
      type: "CORRECTION",
      v: 1,
    };
    const payloadText = canonical(corrObj);
    const sig = await signWithPublisher(payloadText);
    const item: PublishItem = { payloadText, signatures: [sig] };
    await expect(runBatch([item])).rejects.toThrow(/PUBLISH/);
  });
});

// ---------------------------------------------------------------------------
// 10–13. Duplicate detection
// ---------------------------------------------------------------------------

describe("duplicate detection", () => {
  it("rejects duplicate roll+exam within batch", async () => {
    const rollExam = { roll: "12500099", exam: "MidSem2026" };
    const a = await makePublishItem(rollExam);
    const b = await makePublishItem(rollExam);
    await expect(runBatch([a, b])).rejects.toThrow(/duplicate roll\+exam/i);
  });

  it("rejects duplicate roll+exam against existing ledger", async () => {
    const rollExam = { roll: "12500098", exam: "MidSem2026" };
    const existing = await runBatch([await makePublishItem(rollExam)]);
    const item = await makePublishItem(rollExam);
    await expect(runBatch([item], existing)).rejects.toThrow(/duplicate roll\+exam/i);
  });

  it("rejects duplicate entryId within batch and against existing", async () => {
    const entryId = makeHex32();
    const a = await makePublishItem({ entryId });
    const b = await makePublishItem({ entryId }); // same entryId, different sig+salt
    // Both have same entryId → batch collision
    await expect(runBatch([a, b])).rejects.toThrow(/duplicate entryId/i);

    // Against existing
    const existing = await runBatch([await makePublishItem({ entryId })]);
    const item = await makePublishItem({ entryId });
    await expect(runBatch([item], existing)).rejects.toThrow(/duplicate entryId/i);
  });

  it("rejects duplicate resultRef within batch and against existing", async () => {
    const resultRef = makeHex32();
    const a = await makePublishItem({ resultRef });
    const b = await makePublishItem({ resultRef });
    await expect(runBatch([a, b])).rejects.toThrow(/duplicate resultRef/i);

    const existing = await runBatch([await makePublishItem({ resultRef })]);
    const item = await makePublishItem({ resultRef });
    await expect(runBatch([item], existing)).rejects.toThrow(/duplicate resultRef/i);
  });
});

// ---------------------------------------------------------------------------
// 14. All-or-nothing: [valid, valid, invalid] throws, no partial entries returned
// ---------------------------------------------------------------------------

describe("all-or-nothing batch", () => {
  it("throws when third item is invalid, returning no partial result", async () => {
    const rollExam = { roll: "12500077", exam: "AllOrNothing" };
    const a = await makePublishItem();
    const b = await makePublishItem();
    const c = await makePublishItem(rollExam);
    const d = await makePublishItem(rollExam); // duplicate of c

    await expect(runBatch([a, b, c, d])).rejects.toThrow(/duplicate roll\+exam/i);
  });
});

// ---------------------------------------------------------------------------
// 15. Mismatched registry private key → "registry key does not match trusted-keys.json"
// ---------------------------------------------------------------------------

describe("buildEntry registry key mismatch", () => {
  it("throws if the registry private key does not match the public key", async () => {
    const payloadText = makePublishText();
    await expect(
      buildEntry({
        ledgerId: "test-ledger-1",
        seq: 1,
        prevHash: GENESIS_PREV_HASH,
        payloadText,
        signatures: [await signWithPublisher(payloadText)],
        registryPrivateKeyHex: secHex(anotherKP.secretKey), // wrong private key
        registryPublicKeyHex: pubHex(registryKP.publicKey),
      })
    ).rejects.toThrow("registry key does not match trusted-keys.json");
  });
});

// ---------------------------------------------------------------------------
// 16–17. Batch size limits
// ---------------------------------------------------------------------------

describe("batch size limits", () => {
  it("rejects an empty batch (0 items)", async () => {
    await expect(runBatch([])).rejects.toThrow(/1.500/);
  });

  it("rejects a batch of 501 items", async () => {
    // We just test the size check; we don't actually sign 501 payloads.
    // Pass an array of 501 objects that would each be a valid-looking PublishItem.
    // The size check fires before any per-item validation.
    const items: PublishItem[] = Array.from({ length: 501 }, () => ({
      payloadText: "{}",
      signatures: [],
    }));
    await expect(runBatch(items)).rejects.toThrow(/1.500/);
  });
});

// ---------------------------------------------------------------------------
// 18. ENTRY_EDITED triggers LedgerUnhealthyError in planPublishBatch
// ---------------------------------------------------------------------------

describe("chain health check in planPublishBatch", () => {
  it("throws LedgerUnhealthyError when payload was altered in existing entry", async () => {
    const existing = await runBatch([await makePublishItem()]);
    // Tamper payload (replace last char)
    const bad: LedgerEntry[] = [
      {
        ...existing[0],
        payload: existing[0].payload.slice(0, -1) + (existing[0].payload.endsWith("1") ? "2" : "1"),
      },
    ];
    const item = await makePublishItem();
    const err = await runBatch([item], bad).catch((e) => e);
    expect(err).toBeInstanceOf(LedgerUnhealthyError);
    const findings = (err as LedgerUnhealthyError).findings;
    expect(findings.some((f) => f.code === "ENTRY_EDITED")).toBe(true);
  });

  it("throws LedgerUnhealthyError when a middle entry is deleted (ENTRY_MISSING)", async () => {
    const entries = await runBatch([
      await makePublishItem(),
      await makePublishItem(),
      await makePublishItem(),
    ]);
    // Remove the second entry
    const broken = [entries[0], entries[2]];
    const err = await runBatch([await makePublishItem()], broken).catch((e) => e);
    expect(err).toBeInstanceOf(LedgerUnhealthyError);
    const findings = (err as LedgerUnhealthyError).findings;
    expect(findings.some((f) => f.code === "ENTRY_MISSING")).toBe(true);
  });

  it("throws LedgerUnhealthyError when prevHash is altered (CHAIN_BREAK)", async () => {
    const entries = await runBatch([await makePublishItem(), await makePublishItem()]);
    // Tamper prevHash of second entry
    const broken: LedgerEntry[] = [
      entries[0],
      { ...entries[1], prevHash: makeHex64() },
    ];
    const err = await runBatch([await makePublishItem()], broken).catch((e) => e);
    expect(err).toBeInstanceOf(LedgerUnhealthyError);
    const findings = (err as LedgerUnhealthyError).findings;
    expect(findings.some((f) => f.code === "CHAIN_BREAK" || f.code === "ENTRY_EDITED")).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 21. Attacker rewrite: tamper payload → recompute hashes (no registry key) →
//     checkChain returns BAD_REGISTRY_SIG at the tampered entry
// ---------------------------------------------------------------------------

describe("attacker full rewrite without registry key", () => {
  it("checkChain returns BAD_REGISTRY_SIG at the tampered entry", async () => {
    const entries = await runBatch([
      await makePublishItem(),
      await makePublishItem(),
    ]);

    // Attacker changes the payload of entry[0] and recomputes all public hashes
    // but cannot produce a valid registry signature without the registry private key.
    const tamperedPayloadText = makePublishText({ name: "Attacker" });
    // Recompute hashes the attacker CAN compute
    const newPayloadHash = hashPayload(tamperedPayloadText);
    const sigItem = JSON.parse(entries[0].signatures) as SignatureItem[];
    const newSigsHash = hashSignatures(sigItem);
    const newEntryHash = computeEntryHash({
      seq: entries[0].seq,
      resultRef: entries[0].resultRef,
      prevHash: entries[0].prevHash,
      payloadHash: newPayloadHash,
      sigsHash: newSigsHash,
    });

    const tamperedEntry0: LedgerEntry = {
      ...entries[0],
      payload: tamperedPayloadText,
      payloadHash: newPayloadHash,
      sigsHash: newSigsHash,
      entryHash: newEntryHash,
      // registrySig is kept — but it was computed over the OLD entryHash, so it will fail
    };

    // Also update entry[1].prevHash to point to the new entryHash
    const tamperedEntry1: LedgerEntry = {
      ...entries[1],
      prevHash: newEntryHash,
    };

    const tampered = [tamperedEntry0, tamperedEntry1];
    const findings = await checkChain(tampered, "test-ledger-1", pubHex(registryKP.publicKey));

    // At minimum, entry[0] should have BAD_REGISTRY_SIG
    expect(findings.some((f) => f.code === "BAD_REGISTRY_SIG" && f.seq === 1)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 22. checkEntryIntegrity returns findings (not throw) for garbage input
// ---------------------------------------------------------------------------

describe("checkEntryIntegrity on garbage input", () => {
  it("returns findings without throwing for a completely invalid entry", async () => {
    const garbage: LedgerEntry = {
      seq: 99,
      resultRef: "not-a-valid-ref",
      prevHash: "garbage",
      payload: "this is not json",
      payloadHash: "0000000000000000000000000000000000000000000000000000000000000000",
      signatures: "not-json",
      sigsHash: "0000000000000000000000000000000000000000000000000000000000000000",
      entryHash: "0000000000000000000000000000000000000000000000000000000000000000",
      registrySig: "0".repeat(128),
    };

    let findings: ReturnType<typeof checkEntryIntegrity> extends Promise<infer F> ? F : never;
    await expect(
      checkEntryIntegrity(garbage, "test-ledger-1", pubHex(registryKP.publicKey))
        .then((f) => { findings = f; return f; })
    ).resolves.not.toThrow();

    const resolvedFindings = await checkEntryIntegrity(
      garbage,
      "test-ledger-1",
      pubHex(registryKP.publicKey)
    );
    expect(resolvedFindings.length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// Extra: checkChain on empty ledger returns no findings
// ---------------------------------------------------------------------------

describe("checkChain on empty ledger", () => {
  it("returns no findings", async () => {
    const findings = await checkChain([], "test-ledger-1", pubHex(registryKP.publicKey));
    expect(findings).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Extra: buildEntry resultRef comes from payload, not from caller override
// ---------------------------------------------------------------------------

describe("buildEntry resultRef source", () => {
  it("resultRef in entry matches what parsePayload returns, not anything else", async () => {
    const payloadText = makePublishText();
    const parsed = JSON.parse(payloadText) as { resultRef: string };
    const entry = await buildEntry({
      ledgerId: "test-ledger-1",
      seq: 1,
      prevHash: GENESIS_PREV_HASH,
      payloadText,
      signatures: [await signWithPublisher(payloadText)],
      registryPrivateKeyHex: secHex(registryKP.secretKey),
      registryPublicKeyHex: pubHex(registryKP.publicKey),
    });
    expect(entry.resultRef).toBe(parsed.resultRef);
  });
});

// ---------------------------------------------------------------------------
// Extra: signatures TEXT is sorted by keyId (canonical form)
// ---------------------------------------------------------------------------

describe("buildEntry signatures ordering", () => {
  it("sorts signatures by keyId regardless of input order", async () => {
    const payloadText = makePublishText();
    const msg = payloadSigningMessage(payloadText);

    const sig1 = await signMessage(msg, secHex(publisherKP.secretKey));
    const sig2 = await signMessage(msg, secHex(approverAKP.secretKey));

    // Pass in reverse order: APPROVER_A_KID > PUBLISHER_KID alphabetically?
    // aa vs bb: bb is later, so pass [bb, aa] and expect sorted [aa, bb]
    const unsorted: SignatureItem[] = [
      { keyId: APPROVER_A_KID, sig: sig2 },
      { keyId: PUBLISHER_KID, sig: sig1 },
    ];
    const entry = await buildEntry({
      ledgerId: "test-ledger-1",
      seq: 1,
      prevHash: GENESIS_PREV_HASH,
      payloadText,
      signatures: unsorted,
      registryPrivateKeyHex: secHex(registryKP.secretKey),
      registryPublicKeyHex: pubHex(registryKP.publicKey),
    });

    const storedSigs = JSON.parse(entry.signatures) as SignatureItem[];
    // Should be sorted ascending by keyId
    expect(storedSigs[0].keyId <= storedSigs[1].keyId).toBe(true);
    // PUBLISHER_KID = "aa..." sorts before APPROVER_A_KID = "bb..."
    expect(storedSigs[0].keyId).toBe(PUBLISHER_KID);
    expect(storedSigs[1].keyId).toBe(APPROVER_A_KID);
  });
});
