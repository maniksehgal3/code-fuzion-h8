import { describe, it, expect, beforeAll } from "vitest";
import { randomBytes } from "node:crypto";
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";

ed.hashes.sha512 = sha512;

import { canonical } from "@/lib/canonical";
import {
  GENESIS_PREV_HASH,
  computeEntryHash,
  hashPayload,
  hashSignatures,
  payloadSigningMessage,
  signMessage,
} from "@/lib/crypto";
import { buildEntry, type LedgerEntry, type SignatureItem } from "@/lib/ledger";
import type { MarkEntry } from "@/lib/payload";
import type { ResultRow } from "@/lib/audit";
import type { TrustedKeysData } from "@/lib/trustedKeys";
import { verifyEntry } from "@/lib/verify";

const LEDGER_ID = "verify-test-1";
const PUBLISHER_KID = "pub0000000000001";
const APPROVER_A_KID = "appA000000000001";
const APPROVER_B_KID = "appB000000000001";
const REGISTRY_KID = "reg0000000000001";

function hex32(): string {
  return randomBytes(16).toString("hex");
}

function nowIso(): string {
  return new Date().toISOString();
}

type KeyPair = { secretKey: Uint8Array; publicKey: Uint8Array };
let publisherKP: KeyPair;
let approverAKP: KeyPair;
let approverBKP: KeyPair;
let registryKP: KeyPair;
let trustedKeys: TrustedKeysData;

const toHex = ed.etc.bytesToHex;

beforeAll(async () => {
  publisherKP = await ed.keygenAsync();
  approverAKP = await ed.keygenAsync();
  approverBKP = await ed.keygenAsync();
  registryKP = await ed.keygenAsync();

  trustedKeys = {
    ledgerId: LEDGER_ID,
    keys: [
      { keyId: PUBLISHER_KID, role: "publisher", publicKey: toHex(publisherKP.publicKey) },
      { keyId: APPROVER_A_KID, role: "approverA", publicKey: toHex(approverAKP.publicKey) },
      { keyId: APPROVER_B_KID, role: "approverB", publicKey: toHex(approverBKP.publicKey) },
      { keyId: REGISTRY_KID, role: "registry", publicKey: toHex(registryKP.publicKey) },
    ],
  };
});

async function makePublish(params: {
  seq: number;
  prevHash: string;
  roll?: string;
  name?: string;
  exam?: string;
  marks?: MarkEntry[];
}): Promise<{ entry: LedgerEntry; row: ResultRow }> {
  const resultRef = hex32();
  const roll = params.roll ?? `125${randomBytes(3).toString("hex")}`;
  const name = params.name ?? "Alice";
  const exam = params.exam ?? "Final2026";
  const marks: MarkEntry[] = params.marks ?? [
    ["CS101", 92, 100],
    ["MA101", 84, 100],
  ];

  const payloadText = canonical({
    v: 1,
    ledgerId: LEDGER_ID,
    type: "PUBLISH",
    entryId: hex32(),
    resultRef,
    roll,
    name,
    exam,
    marks,
    supersedes: null,
    reason: "",
    createdAt: nowIso(),
    salt: hex32(),
  });

  const sig = await signMessage(
    payloadSigningMessage(payloadText),
    toHex(publisherKP.secretKey)
  );

  const entry = await buildEntry({
    ledgerId: LEDGER_ID,
    seq: params.seq,
    prevHash: params.prevHash,
    payloadText,
    signatures: [{ keyId: PUBLISHER_KID, sig }],
    registryPrivateKeyHex: toHex(registryKP.secretKey),
    registryPublicKeyHex: toHex(registryKP.publicKey),
  });

  const row: ResultRow = {
    result_ref: resultRef,
    roll_no: roll,
    name,
    exam,
    marks,
    ledger_seq: params.seq,
  };

  return { entry, row };
}

async function makeChain3(): Promise<{
  entries: LedgerEntry[];
  rows: ResultRow[];
}> {
  const r1 = await makePublish({ seq: 1, prevHash: GENESIS_PREV_HASH, name: "Alice" });
  const r2 = await makePublish({ seq: 2, prevHash: r1.entry.entryHash, name: "Bob" });
  const r3 = await makePublish({ seq: 3, prevHash: r2.entry.entryHash, name: "Carol" });
  return {
    entries: [r1.entry, r2.entry, r3.entry],
    rows: [r1.row, r2.row, r3.row],
  };
}

describe("verifyEntry", () => {
  it("healthy entry returns VALID with student data from payload", async () => {
    const { entries, rows } = await makeChain3();
    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 2,
      hash: entries[1].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[1],
    });

    expect(res.status).toBe("VALID");
    expect(res.reasons).toEqual([]);
    expect(res.student).toMatchObject({
      seq: 2,
      entryHash: entries[1].entryHash,
      type: "PUBLISH",
      roll: rows[1].roll_no,
      name: "Bob",
      exam: "Final2026",
      marks: rows[1].marks,
    });
  });

  it("unknown seq returns NOT_FOUND with no student", async () => {
    const { entries, rows } = await makeChain3();
    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 99,
      hash: entries[0].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[0],
    });

    expect(res.status).toBe("NOT_FOUND");
    expect(res.student).toBeUndefined();
  });

  it("right seq, wrong hash returns TAMPERED with HASH_MISMATCH", async () => {
    const { entries, rows } = await makeChain3();
    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: "0".repeat(64),
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[0],
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.student).toBeUndefined();
    expect(res.reasons.some((r) => r.code === "HASH_MISMATCH")).toBe(true);
  });

  it("payload edited after signing returns TAMPERED", async () => {
    const { entries, rows } = await makeChain3();
    entries[0] = {
      ...entries[0],
      payload: entries[0].payload.replace("Alice", "Eve"),
    };

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: entries[0].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[0],
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.student).toBeUndefined();
  });

  it("attacker rewrite without registry key returns TAMPERED with BAD_REGISTRY_SIG", async () => {
    const { entries, rows } = await makeChain3();
    const tamperedPayload = entries[0].payload.replace("Alice", "Attacker");
    const newPayloadHash = hashPayload(tamperedPayload);
    const sigs = JSON.parse(entries[0].signatures) as SignatureItem[];
    const newSigsHash = hashSignatures(sigs);
    const newEntryHash = computeEntryHash({
      seq: entries[0].seq,
      resultRef: entries[0].resultRef,
      prevHash: entries[0].prevHash,
      payloadHash: newPayloadHash,
      sigsHash: newSigsHash,
    });

    entries[0] = {
      ...entries[0],
      payload: tamperedPayload,
      payloadHash: newPayloadHash,
      sigsHash: newSigsHash,
      entryHash: newEntryHash,
    };

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: newEntryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[0],
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.reasons.some((r) => r.code === "BAD_REGISTRY_SIG")).toBe(true);
  });

  it("signature made by a non-publisher key returns TAMPERED with BAD_PUBLISHER_SIG", async () => {
    const { entries, rows } = await makeChain3();
    const payloadText = entries[0].payload;
    const wrongSig = await signMessage(
      payloadSigningMessage(payloadText),
      toHex(approverAKP.secretKey)
    );
    const rebuilt = await buildEntry({
      ledgerId: LEDGER_ID,
      seq: 1,
      prevHash: GENESIS_PREV_HASH,
      payloadText,
      signatures: [{ keyId: APPROVER_A_KID, sig: wrongSig }],
      registryPrivateKeyHex: toHex(registryKP.secretKey),
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries: [rebuilt],
      seq: 1,
      hash: rebuilt.entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[0],
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.reasons.some((r) => r.code === "BAD_PUBLISHER_SIG")).toBe(true);
  });

  it("garbage signatures text returns TAMPERED without throwing", async () => {
    const { entries, rows } = await makeChain3();
    entries[0] = {
      ...entries[0],
      signatures: "{not-valid-json",
    };

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: entries[0].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[0],
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.student).toBeUndefined();
  });

  it("earlier entry prevHash broken makes target entry TAMPERED", async () => {
    const { entries, rows } = await makeChain3();
    entries[0] = {
      ...entries[0],
      prevHash: "f".repeat(64),
    };

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 3,
      hash: entries[2].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[2],
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.student).toBeUndefined();
  });

  it("damage only in a later entry leaves earlier entry VALID", async () => {
    const { entries, rows } = await makeChain3();
    entries[2] = {
      ...entries[2],
      payload: entries[2].payload.replace("Carol", "TamperedLater"),
    };

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: entries[0].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: rows[0],
    });

    expect(res.status).toBe("VALID");
    expect(res.student?.name).toBe("Alice");
  });

  it("resultRow with edited name returns TAMPERED DB_EDITED_RESULT naming name and no student", async () => {
    const { entries, rows } = await makeChain3();
    const badRow: ResultRow = { ...rows[0], name: "Different Name" };

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: entries[0].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: badRow,
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.student).toBeUndefined();
    expect(
      res.reasons.some(
        (r) => r.code === "DB_EDITED_RESULT" && r.detail.includes("name")
      )
    ).toBe(true);
  });

  it("resultRow edited marks, roll_no, and ledger_seq are each flagged", async () => {
    const { entries, rows } = await makeChain3();
    const badRow: ResultRow = {
      ...rows[0],
      marks: [["CS101", 100, 100]],
      roll_no: "99999999",
      ledger_seq: 99,
    };

    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: entries[0].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: badRow,
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.student).toBeUndefined();
    expect(
      res.reasons.some(
        (r) => r.code === "DB_EDITED_RESULT" && r.detail.includes("marks")
      )
    ).toBe(true);
    expect(
      res.reasons.some(
        (r) => r.code === "DB_EDITED_RESULT" && r.detail.includes("roll_no")
      )
    ).toBe(true);
    expect(
      res.reasons.some(
        (r) => r.code === "DB_EDITED_RESULT" && r.detail.includes("ledger_seq")
      )
    ).toBe(true);
  });

  it("resultRow null returns TAMPERED with RESULT_MISSING", async () => {
    const { entries } = await makeChain3();
    const res = await verifyEntry({
      ledgerId: LEDGER_ID,
      entries,
      seq: 1,
      hash: entries[0].entryHash,
      registryPublicKeyHex: toHex(registryKP.publicKey),
      trustedKeys,
      resultRow: null,
    });

    expect(res.status).toBe("TAMPERED");
    expect(res.student).toBeUndefined();
    expect(res.reasons.some((r) => r.code === "RESULT_MISSING")).toBe(true);
  });
});
