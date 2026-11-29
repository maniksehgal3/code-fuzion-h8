import { canonical } from "@/lib/canonical";
import {
  GENESIS_PREV_HASH,
  hashPayload,
  hashSignatures,
  computeEntryHash,
  registrySigningMessage,
  payloadSigningMessage,
  signMessage,
  verifyMessage,
} from "@/lib/crypto";
import { parsePayload } from "@/lib/payload";
import type { TrustedKeysData } from "@/lib/trustedKeys";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type SignatureItem = { keyId: string; sig: string };

export type PublishItem = {
  payloadText: string;
  signatures: SignatureItem[];
};

/** A single row of the ledger_entries table. payload and signatures are TEXT. */
export type LedgerEntry = {
  seq: number;
  resultRef: string;
  prevHash: string;
  /** The signed payload text — stays TEXT so signatures cover the exact bytes. */
  payload: string;
  payloadHash: string;
  /** canonical(signatures sorted by keyId) — TEXT so it is deterministic. */
  signatures: string;
  sigsHash: string;
  entryHash: string;
  registrySig: string;
};

/** A single integrity or chain finding. */
export type Finding = {
  code: string;
  seq?: number;
  detail: string;
};

// ---------------------------------------------------------------------------
// LedgerUnhealthyError
// ---------------------------------------------------------------------------

/** Thrown by planPublishBatch when checkChain reports any findings. */
export class LedgerUnhealthyError extends Error {
  constructor(public readonly findings: Finding[]) {
    super(`Ledger has ${findings.length} integrity finding(s)`);
    this.name = "LedgerUnhealthyError";
  }
}

// ---------------------------------------------------------------------------
// buildEntry
// ---------------------------------------------------------------------------

/**
 * Builds a fully-hashed and registry-signed LedgerEntry.
 *
 * Steps:
 *  1. Sort signatures by keyId (UTF-16 code unit order).
 *  2. Serialise signatures as canonical JSON (TEXT column).
 *  3. Derive resultRef from parsePayload — never trusted from caller.
 *  4. Compute payloadHash, sigsHash, entryHash.
 *  5. Sign entryHash with the registry key; verify the signature immediately.
 *     Throws if the registry key pair does not match.
 */
export async function buildEntry(params: {
  ledgerId: string;
  seq: number;
  prevHash: string;
  payloadText: string;
  signatures: SignatureItem[];
  registryPrivateKeyHex: string;
  registryPublicKeyHex: string;
}): Promise<LedgerEntry> {
  const {
    ledgerId,
    seq,
    prevHash,
    payloadText,
    registryPrivateKeyHex,
    registryPublicKeyHex,
  } = params;

  // 1. Sort signatures by keyId (stable UTF-16 code unit order)
  const sorted: SignatureItem[] = [...params.signatures].sort((a, b) =>
    a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0
  );

  // 2. Signatures TEXT column = canonical(sorted array)
  const signaturesText = canonical(sorted);

  // 3. resultRef comes exclusively from parsePayload (validates the payload too)
  const parsed = parsePayload(payloadText, ledgerId);
  const { resultRef } = parsed;

  // 4. Hashes
  const payloadHash = hashPayload(payloadText);
  const sigsHash = hashSignatures(sorted); // hashSignatures re-sorts; sorted input is fine
  const entryHash = computeEntryHash({
    seq,
    resultRef,
    prevHash,
    payloadHash,
    sigsHash,
  });

  // 5. Registry signature — covers ledgerId + seq + entryHash to prevent replay/reorder
  const regMsg = registrySigningMessage(ledgerId, seq, entryHash);
  const registrySig = await signMessage(regMsg, registryPrivateKeyHex);

  // Immediately verify the registry signature so a misconfigured key pair fails loudly
  const ok = await verifyMessage(regMsg, registrySig, registryPublicKeyHex);
  if (!ok) {
    throw new Error("registry key does not match trusted-keys.json");
  }

  return {
    seq,
    resultRef,
    prevHash,
    payload: payloadText,
    payloadHash,
    signatures: signaturesText,
    sigsHash,
    entryHash,
    registrySig,
  };
}

// ---------------------------------------------------------------------------
// checkEntryIntegrity
// ---------------------------------------------------------------------------

/**
 * Recomputes all hashes and verifies the registry signature for a single entry.
 * Never throws — all errors are returned as findings.
 *
 * Finding codes:
 *   ENTRY_EDITED   – any hash, resultRef, or signatures-text mismatch
 *   BAD_REGISTRY_SIG – registry signature verification failed
 */
export async function checkEntryIntegrity(
  entry: LedgerEntry,
  ledgerId: string,
  registryPublicKeyHex: string
): Promise<Finding[]> {
  const findings: Finding[] = [];

  try {
    // --- Payload hash ---
    const recomputedPayloadHash = hashPayload(entry.payload);
    if (recomputedPayloadHash !== entry.payloadHash) {
      findings.push({
        code: "ENTRY_EDITED",
        seq: entry.seq,
        detail: `seq ${entry.seq}: payloadHash mismatch (payload was altered)`,
      });
    }

    // --- Parse payload to check resultRef ---
    let parsedResultRef: string | null = null;
    try {
      const parsed = parsePayload(entry.payload, ledgerId);
      parsedResultRef = parsed.resultRef;
    } catch (err) {
      findings.push({
        code: "ENTRY_EDITED",
        seq: entry.seq,
        detail: `seq ${entry.seq}: payload fails parsePayload: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
    if (parsedResultRef !== null && parsedResultRef !== entry.resultRef) {
      findings.push({
        code: "ENTRY_EDITED",
        seq: entry.seq,
        detail: `seq ${entry.seq}: resultRef mismatch (payload says "${parsedResultRef}", entry stores "${entry.resultRef}")`,
      });
    }

    // --- Signatures text integrity ---
    let parsedSigs: SignatureItem[] | null = null;
    try {
      const rawSigs: unknown = JSON.parse(entry.signatures);
      if (!Array.isArray(rawSigs)) throw new Error("not an array");
      parsedSigs = rawSigs as SignatureItem[];
      // Check canonical: re-sort and re-serialize must equal stored text
      const reSorted = [...parsedSigs].sort((a, b) =>
        a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0
      );
      const reCanonical = canonical(reSorted);
      if (reCanonical !== entry.signatures) {
        findings.push({
          code: "ENTRY_EDITED",
          seq: entry.seq,
          detail: `seq ${entry.seq}: signatures text is not canonical/sorted`,
        });
        parsedSigs = null; // can't trust the parsed sigs for further checks
      }
    } catch (err) {
      findings.push({
        code: "ENTRY_EDITED",
        seq: entry.seq,
        detail: `seq ${entry.seq}: signatures field is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
      parsedSigs = null;
    }

    // --- sigsHash and entryHash ---
    if (parsedSigs !== null) {
      const recomputedSigsHash = hashSignatures(parsedSigs);
      if (recomputedSigsHash !== entry.sigsHash) {
        findings.push({
          code: "ENTRY_EDITED",
          seq: entry.seq,
          detail: `seq ${entry.seq}: sigsHash mismatch`,
        });
      }

      const recomputedEntryHash = computeEntryHash({
        seq: entry.seq,
        resultRef: entry.resultRef,
        prevHash: entry.prevHash,
        payloadHash: entry.payloadHash,
        sigsHash: entry.sigsHash,
      });
      if (recomputedEntryHash !== entry.entryHash) {
        findings.push({
          code: "ENTRY_EDITED",
          seq: entry.seq,
          detail: `seq ${entry.seq}: entryHash mismatch`,
        });
      }
    }

    // --- Registry signature ---
    const regMsg = registrySigningMessage(ledgerId, entry.seq, entry.entryHash);
    const sigOk = await verifyMessage(regMsg, entry.registrySig, registryPublicKeyHex);
    if (!sigOk) {
      findings.push({
        code: "BAD_REGISTRY_SIG",
        seq: entry.seq,
        detail: `seq ${entry.seq}: registry signature verification failed`,
      });
    }
  } catch (unexpected) {
    // Safety net — should not normally be reached
    findings.push({
      code: "ENTRY_EDITED",
      seq: entry.seq,
      detail: `seq ${entry.seq}: unexpected error during integrity check: ${unexpected instanceof Error ? unexpected.message : String(unexpected)}`,
    });
  }

  return findings;
}

// ---------------------------------------------------------------------------
// checkChain
// ---------------------------------------------------------------------------

/**
 * Verifies the entire chain of ledger entries.
 * Sorts entries by seq, then checks:
 *   - First seq must be 1 (ENTRY_MISSING if not)
 *   - No gaps between consecutive seqs (ENTRY_MISSING)
 *   - prevHash of each entry must equal the entryHash of the prior entry
 *     (GENESIS_PREV_HASH for seq 1) (CHAIN_BREAK)
 *   - Calls checkEntryIntegrity on every entry regardless of chain errors
 *
 * Never stops early — all findings are accumulated and returned.
 */
export async function checkChain(
  entries: LedgerEntry[],
  ledgerId: string,
  registryPublicKeyHex: string
): Promise<Finding[]> {
  const findings: Finding[] = [];

  if (entries.length === 0) {
    return findings; // empty ledger is valid
  }

  // Sort by seq
  const sorted = [...entries].sort((a, b) => a.seq - b.seq);

  // Check first seq
  if (sorted[0].seq !== 1) {
    findings.push({
      code: "ENTRY_MISSING",
      detail: `first seq is ${sorted[0].seq}, expected 1`,
    });
  }

  // Check gaps and prevHash chain
  for (let i = 0; i < sorted.length; i++) {
    const entry = sorted[i];

    if (i > 0) {
      const prev = sorted[i - 1];
      // Gap check
      if (entry.seq !== prev.seq + 1) {
        findings.push({
          code: "ENTRY_MISSING",
          detail: `gap in chain: seq ${prev.seq} is followed by seq ${entry.seq}`,
        });
      }
      // prevHash chain check
      if (entry.prevHash !== prev.entryHash) {
        findings.push({
          code: "CHAIN_BREAK",
          seq: entry.seq,
          detail: `seq ${entry.seq}: prevHash does not match entryHash of seq ${prev.seq}`,
        });
      }
    } else {
      // First entry must use GENESIS_PREV_HASH
      if (entry.prevHash !== GENESIS_PREV_HASH) {
        findings.push({
          code: "CHAIN_BREAK",
          seq: entry.seq,
          detail: `seq ${entry.seq}: prevHash must be GENESIS_PREV_HASH for first entry`,
        });
      }
    }

    // Always run per-entry integrity check
    const entryFindings = await checkEntryIntegrity(
      entry,
      ledgerId,
      registryPublicKeyHex
    );
    findings.push(...entryFindings);
  }

  return findings;
}

// ---------------------------------------------------------------------------
// planPublishBatch
// ---------------------------------------------------------------------------

/**
 * Validates and builds a batch of new PUBLISH entries, all-or-nothing.
 *
 * Rules (enforced in this order):
 *   a. 1–500 items
 *   b. checkChain on existingEntries — throws LedgerUnhealthyError if any finding
 *   c. Build duplicate-detection sets from existing entries
 *   d. Validate every item: parsePayload, type=PUBLISH, exactly 1 sig, publisher
 *      role, valid signature, no duplicate entryId/resultRef/roll+exam
 *   e. Build entries with consecutive seq numbers and chained prevHash values
 *
 * Any failure throws a clear error naming the 1-based item number.
 * No partial result is ever returned.
 */
export async function planPublishBatch(params: {
  ledgerId: string;
  existingEntries: LedgerEntry[];
  items: PublishItem[];
  trustedKeys: TrustedKeysData;
  registryPrivateKeyHex: string;
}): Promise<{ entries: LedgerEntry[] }> {
  const { ledgerId, existingEntries, items, trustedKeys, registryPrivateKeyHex } =
    params;

  // Derive registry public key from trustedKeys (never from caller)
  const registryKeyEntry = trustedKeys.keys.find((k) => k.role === "registry");
  if (!registryKeyEntry) {
    throw new Error("trustedKeys has no registry key");
  }
  const registryPublicKeyHex = registryKeyEntry.publicKey;

  // a. Batch size check
  if (items.length < 1 || items.length > 500) {
    throw new Error(
      `Batch must contain 1–500 items (got ${items.length}).`
    );
  }

  // b. Chain health check — refuse to append to a broken ledger
  const chainFindings = await checkChain(
    existingEntries,
    ledgerId,
    registryPublicKeyHex
  );
  if (chainFindings.length > 0) {
    throw new LedgerUnhealthyError(chainFindings);
  }

  // c. Build duplicate-detection sets from existing entries
  const existingEntryIds = new Set<string>();
  const existingResultRefs = new Set<string>();
  const existingRollExam = new Set<string>();

  for (const entry of existingEntries) {
    // These parses cannot throw because checkChain passed above
    const p = parsePayload(entry.payload, ledgerId);
    existingEntryIds.add(p.entryId);
    existingResultRefs.add(p.resultRef);
    if (p.type === "PUBLISH") {
      existingRollExam.add(`${p.roll}|${p.exam}`);
    }
  }

  // Working sets accumulate values from earlier items in this batch
  const batchEntryIds = new Set<string>(existingEntryIds);
  const batchResultRefs = new Set<string>(existingResultRefs);
  const batchRollExam = new Set<string>(existingRollExam);

  // d. Validate every item — all must pass before we build any entry
  const validatedItems: Array<{
    payloadText: string;
    sig: SignatureItem;
    pubKey: string;
  }> = [];

  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const itemNum = i + 1;

    // Parse and validate payload
    let payload;
    try {
      payload = parsePayload(item.payloadText, ledgerId);
    } catch (err) {
      throw new Error(
        `item ${itemNum}: payload is invalid: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    // Must be PUBLISH
    if (payload.type !== "PUBLISH") {
      throw new Error(
        `item ${itemNum}: payload type must be PUBLISH (got "${payload.type}")`
      );
    }

    // Exactly one signature
    if (item.signatures.length !== 1) {
      throw new Error(
        `item ${itemNum}: must have exactly 1 signature (got ${item.signatures.length})`
      );
    }
    const sig = item.signatures[0];

    // keyId must exist in trustedKeys
    const keyEntry = trustedKeys.keys.find((k) => k.keyId === sig.keyId);
    if (!keyEntry) {
      throw new Error(
        `item ${itemNum}: unknown keyId "${sig.keyId}"`
      );
    }

    // Key must be the publisher
    if (keyEntry.role !== "publisher") {
      throw new Error(
        `item ${itemNum}: keyId "${sig.keyId}" has role "${keyEntry.role}", expected "publisher"`
      );
    }

    // Verify signature
    const sigMsg = payloadSigningMessage(item.payloadText);
    const sigOk = await verifyMessage(sigMsg, sig.sig, keyEntry.publicKey);
    if (!sigOk) {
      throw new Error(
        `item ${itemNum}: signature verification failed for keyId "${sig.keyId}"`
      );
    }

    // Duplicate entryId
    if (batchEntryIds.has(payload.entryId)) {
      throw new Error(
        `item ${itemNum}: duplicate entryId "${payload.entryId}"`
      );
    }

    // Duplicate resultRef
    if (batchResultRefs.has(payload.resultRef)) {
      throw new Error(
        `item ${itemNum}: duplicate resultRef "${payload.resultRef}"`
      );
    }

    // Duplicate roll+exam
    const rollExamKey = `${payload.roll}|${payload.exam}`;
    if (batchRollExam.has(rollExamKey)) {
      throw new Error(
        `item ${itemNum}: duplicate roll+exam combination ("${payload.roll}" / "${payload.exam}")`
      );
    }

    // All good — add to working sets
    batchEntryIds.add(payload.entryId);
    batchResultRefs.add(payload.resultRef);
    batchRollExam.add(rollExamKey);

    validatedItems.push({ payloadText: item.payloadText, sig, pubKey: keyEntry.publicKey });
  }

  // e. Build entries with consecutive seq numbers and chained prevHash values
  const sortedExisting = [...existingEntries].sort((a, b) => a.seq - b.seq);
  let lastSeq = sortedExisting.length > 0 ? sortedExisting[sortedExisting.length - 1].seq : 0;
  let lastHash =
    sortedExisting.length > 0
      ? sortedExisting[sortedExisting.length - 1].entryHash
      : GENESIS_PREV_HASH;

  const newEntries: LedgerEntry[] = [];
  for (let i = 0; i < validatedItems.length; i++) {
    const { payloadText, sig } = validatedItems[i];
    lastSeq += 1;
    const entry = await buildEntry({
      ledgerId,
      seq: lastSeq,
      prevHash: lastHash,
      payloadText,
      signatures: [sig],
      registryPrivateKeyHex,
      registryPublicKeyHex,
    });
    lastHash = entry.entryHash;
    newEntries.push(entry);
  }

  return { entries: newEntries };
}
