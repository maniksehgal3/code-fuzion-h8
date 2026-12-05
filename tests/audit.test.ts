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
import { audit, type ResultRow } from "@/lib/audit";

const LEDGER_ID = "audit-test-1";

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

const toHex = ed.etc.bytesToHex;

beforeAll(async () => {
  publisherKP = await ed.keygenAsync();
  approverAKP = await ed.keygenAsync();
  approverBKP = await ed.keygenAsync();
  registryKP = await ed.keygenAsync();
});

async function makePublishEntry(params: {
  seq: number;
  prevHash: string;
  roll?: string;
  name?: string;
  exam?: string;
  marks?: MarkEntry[];
  resultRef?: string;
}): Promise<{ entry: LedgerEntry; row: ResultRow }> {
  const resultRef = params.resultRef ?? hex32();
  const roll = params.roll ?? `125${randomBytes(3).toString("hex")}`;
  const name = params.name ?? "Alice";
  const exam = params.exam ?? "Final2026";
  const marks: MarkEntry[] = params.marks ?? [
    ["CS101", 90, 100],
    ["MA101", 85, 100],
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
    signatures: [{ keyId: "pub0000000000001", sig }],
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

async function makeCorrectionEntry(params: {
  seq: number;
  prevHash: string;
  supersedesEntryHash: string;
  resultRef: string;
  roll: string;
  name: string;
  exam: string;
  marks: MarkEntry[];
}): Promise<LedgerEntry> {
  const payloadText = canonical({
    v: 1,
    ledgerId: LEDGER_ID,
    type: "CORRECTION",
    entryId: hex32(),
    resultRef: params.resultRef,
    roll: params.roll,
    name: params.name,
    exam: params.exam,
    marks: params.marks,
    supersedes: params.supersedesEntryHash,
    reason: "Re-evaluation",
    createdAt: nowIso(),
    salt: hex32(),
  });

  const msg = payloadSigningMessage(payloadText);
  const sigA = await signMessage(msg, toHex(approverAKP.secretKey));
  const sigB = await signMessage(msg, toHex(approverBKP.secretKey));

  return buildEntry({
    ledgerId: LEDGER_ID,
    seq: params.seq,
    prevHash: params.prevHash,
    payloadText,
    signatures: [
      { keyId: "appA000000000001", sig: sigA },
      { keyId: "appB000000000001", sig: sigB },
    ],
    registryPrivateKeyHex: toHex(registryKP.secretKey),
    registryPublicKeyHex: toHex(registryKP.publicKey),
  });
}

async function makeHealthy3(): Promise<{
  entries: LedgerEntry[];
  resultRows: ResultRow[];
}> {
  const r1 = await makePublishEntry({ seq: 1, prevHash: GENESIS_PREV_HASH });
  const r2 = await makePublishEntry({ seq: 2, prevHash: r1.entry.entryHash });
  const r3 = await makePublishEntry({ seq: 3, prevHash: r2.entry.entryHash });
  return {
    entries: [r1.entry, r2.entry, r3.entry],
    resultRows: [r1.row, r2.row, r3.row],
  };
}

describe("audit", () => {
  it("healthy ledger of 3 with matching result rows is ok with zero findings", async () => {
    const { entries, resultRows } = await makeHealthy3();
    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report).toEqual({
      ok: true,
      entryCount: 3,
      resultCount: 3,
      findings: [],
    });
  });

  it("detects a marks edit in one result row with DB_EDITED_RESULT", async () => {
    const { entries, resultRows } = await makeHealthy3();
    const originalMarks = resultRows[1].marks as MarkEntry[];
    const editedMarks: MarkEntry[] = [["CS101", 100, 100], ["MA101", 85, 100]];
    resultRows[1] = { ...resultRows[1], marks: editedMarks };

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      code: "DB_EDITED_RESULT",
      seq: 2,
      resultRef: entries[1].resultRef,
      field: "marks",
      expected: canonical(originalMarks),
      found: canonical(editedMarks),
    });
  });

  it("detects edited roll_no, name, and ledger_seq as separate findings", async () => {
    const { entries, resultRows } = await makeHealthy3();
    resultRows[0] = {
      ...resultRows[0],
      roll_no: "99999999",
      name: "Tampered Name",
      ledger_seq: 99,
    };

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(report.findings).toHaveLength(3);
    const fields = report.findings.map((f) => f.field).sort();
    expect(fields).toEqual(["ledger_seq", "name", "roll_no"]);
    expect(report.findings.every((f) => f.code === "DB_EDITED_RESULT")).toBe(true);
    expect(report.findings.every((f) => f.seq === 1)).toBe(true);
  });

  it("detects a deleted result row as RESULT_MISSING at the right seq", async () => {
    const { entries, resultRows } = await makeHealthy3();
    const remainingRows = [resultRows[0], resultRows[2]];

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows: remainingRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      code: "RESULT_MISSING",
      seq: 2,
      resultRef: entries[1].resultRef,
    });
  });

  it("detects an extra fake result row as RESULT_ORPHAN", async () => {
    const { entries, resultRows } = await makeHealthy3();
    const orphanRef = hex32();
    resultRows.push({
      result_ref: orphanRef,
      roll_no: "12599999",
      name: "Ghost",
      exam: "Final2026",
      marks: [["CS101", 100, 100]],
      ledger_seq: 4,
    });

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      code: "RESULT_ORPHAN",
      resultRef: orphanRef,
    });
  });

  it("detects a ledger payload edited without recomputing anything as ENTRY_EDITED", async () => {
    const { entries, resultRows } = await makeHealthy3();
    entries[0] = {
      ...entries[0],
      payload: entries[0].payload.replace("Alice", "Mallory"),
    };

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(
      report.findings.some((f) => f.code === "ENTRY_EDITED" && f.seq === 1)
    ).toBe(true);
  });

  it("detects an attacker hash-rewrite without registry key as BAD_REGISTRY_SIG", async () => {
    const { entries, resultRows } = await makeHealthy3();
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
    entries[1] = {
      ...entries[1],
      prevHash: newEntryHash,
    };

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(
      report.findings.some((f) => f.code === "BAD_REGISTRY_SIG" && f.seq === 1)
    ).toBe(true);
  });

  it("detects a deleted middle ledger entry as ENTRY_MISSING", async () => {
    const { entries, resultRows } = await makeHealthy3();
    const brokenEntries = [entries[0], entries[2]];

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries: brokenEntries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(report.findings.some((f) => f.code === "ENTRY_MISSING")).toBe(true);
  });

  it("uses the latest CORRECTION entry for a resultRef and flags stale marks", async () => {
    const ref = hex32();
    const oldMarks: MarkEntry[] = [["CS101", 60, 100]];
    const newMarks: MarkEntry[] = [["CS101", 88, 100]];

    const r1 = await makePublishEntry({
      seq: 1,
      prevHash: GENESIS_PREV_HASH,
      resultRef: ref,
      roll: "12500001",
      name: "Alice",
      exam: "Final2026",
      marks: oldMarks,
    });

    const corrEntry = await makeCorrectionEntry({
      seq: 2,
      prevHash: r1.entry.entryHash,
      supersedesEntryHash: r1.entry.entryHash,
      resultRef: ref,
      roll: "12500001",
      name: "Alice",
      exam: "Final2026",
      marks: newMarks,
    });

    const entries = [r1.entry, corrEntry];

    // Updated row matches correction -> ok
    const updatedReport = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows: [{ ...r1.row, marks: newMarks, ledger_seq: 2 }],
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });
    expect(updatedReport.ok).toBe(true);
    expect(updatedReport.findings).toEqual([]);

    // Stale row still holding old marks -> DB_EDITED_RESULT
    const staleReport = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows: [r1.row],
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });
    expect(staleReport.ok).toBe(false);
    expect(
      staleReport.findings.some(
        (f) => f.code === "DB_EDITED_RESULT" && f.field === "marks" && f.seq === 2
      )
    ).toBe(true);
  });

  it("handles garbage in resultRows marks (string, number, null) without throwing", async () => {
    const { entries, resultRows } = await makeHealthy3();
    resultRows[0] = { ...resultRows[0], marks: "not-an-array" };
    resultRows[1] = { ...resultRows[1], marks: 12345 };
    resultRows[2] = { ...resultRows[2], marks: null };

    const report = await audit({
      ledgerId: LEDGER_ID,
      entries,
      resultRows,
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report.ok).toBe(false);
    expect(report.findings).toHaveLength(3);
    expect(
      report.findings.every(
        (f) => f.code === "DB_EDITED_RESULT" && f.field === "marks"
      )
    ).toBe(true);
  });

  it("empty ledger and empty results is ok with zero findings", async () => {
    const report = await audit({
      ledgerId: LEDGER_ID,
      entries: [],
      resultRows: [],
      registryPublicKeyHex: toHex(registryKP.publicKey),
    });

    expect(report).toEqual({
      ok: true,
      entryCount: 0,
      resultCount: 0,
      findings: [],
    });
  });
});
