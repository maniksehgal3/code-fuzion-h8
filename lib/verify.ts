import { canonical } from "@/lib/canonical";
import { payloadSigningMessage, verifyMessage } from "@/lib/crypto";
import { checkChain, type LedgerEntry, type SignatureItem } from "@/lib/ledger";
import { parsePayload, type MarkEntry, type PayloadType } from "@/lib/payload";
import type { ResultRow } from "@/lib/audit";
import type { TrustedKeysData } from "@/lib/trustedKeys";

export type VerifyReason = {
  code: string;
  detail: string;
};

export type VerifiedStudent = {
  seq: number;
  entryHash: string;
  type: PayloadType;
  roll: string;
  name: string;
  exam: string;
  marks: MarkEntry[];
  createdAt: string;
};

export type VerifyResult = {
  status: "VALID" | "TAMPERED" | "NOT_FOUND";
  reasons: VerifyReason[];
  student?: VerifiedStudent;
};

/**
 * Verifies a single ledger entry (at seq with expected entryHash) against
 * the ledger prefix up to seq, trusted publisher signature, and the projected
 * resultRow. Never throws on bad data.
 */
export async function verifyEntry(params: {
  ledgerId: string;
  entries: LedgerEntry[];
  seq: number;
  hash: string;
  registryPublicKeyHex: string;
  trustedKeys: TrustedKeysData;
  resultRow: ResultRow | null;
}): Promise<VerifyResult> {
  const {
    ledgerId,
    entries,
    seq,
    hash,
    registryPublicKeyHex,
    trustedKeys,
    resultRow,
  } = params;

  try {
    // 1. Target entry must exist
    const target = entries.find((e) => e.seq === seq);
    if (!target) {
      return { status: "NOT_FOUND", reasons: [] };
    }

    // 2. Entry hash must match requested hash
    if (target.entryHash !== hash) {
      return {
        status: "TAMPERED",
        reasons: [
          {
            code: "HASH_MISMATCH",
            detail: `seq ${seq}: entryHash does not match expected hash`,
          },
        ],
      };
    }

    // 3. Check chain integrity for entries with seq <= target seq
    const prefixEntries = entries.filter((e) => e.seq <= seq);
    const chainFindings = await checkChain(
      prefixEntries,
      ledgerId,
      registryPublicKeyHex
    );
    if (chainFindings.length > 0) {
      return {
        status: "TAMPERED",
        reasons: chainFindings.map((f) => ({
          code: f.code,
          detail: f.detail,
        })),
      };
    }

    // 4. Parse payload and check publisher signature for PUBLISH payloads
    const payload = parsePayload(target.payload, ledgerId);

    if (payload.type === "PUBLISH") {
      let sigs: SignatureItem[];
      try {
        const parsedSigs: unknown = JSON.parse(target.signatures);
        if (!Array.isArray(parsedSigs)) {
          throw new Error("signatures is not an array");
        }
        sigs = parsedSigs as SignatureItem[];
      } catch {
        return {
          status: "TAMPERED",
          reasons: [
            {
              code: "BAD_PUBLISHER_SIG",
              detail: `seq ${seq}: signatures text is not valid JSON`,
            },
          ],
        };
      }

      const publisherKey = trustedKeys.keys.find(
        (k) => k.role === "publisher"
      );

      if (
        sigs.length !== 1 ||
        typeof sigs[0]?.keyId !== "string" ||
        typeof sigs[0]?.sig !== "string" ||
        !publisherKey ||
        sigs[0].keyId !== publisherKey.keyId
      ) {
        return {
          status: "TAMPERED",
          reasons: [
            {
              code: "BAD_PUBLISHER_SIG",
              detail: `seq ${seq}: expected exactly one signature from trusted publisher`,
            },
          ],
        };
      }

      const sigOk = await verifyMessage(
        payloadSigningMessage(target.payload),
        sigs[0].sig,
        publisherKey.publicKey
      );
      if (!sigOk) {
        return {
          status: "TAMPERED",
          reasons: [
            {
              code: "BAD_PUBLISHER_SIG",
              detail: `seq ${seq}: publisher signature verification failed`,
            },
          ],
        };
      }
    }

    // 5. resultRow must exist and match the signed payload
    if (!resultRow) {
      return {
        status: "TAMPERED",
        reasons: [
          {
            code: "RESULT_MISSING",
            detail: `seq ${seq}: no matching row in results table`,
          },
        ],
      };
    }

    const dbReasons: VerifyReason[] = [];

    if (resultRow.result_ref !== payload.resultRef) {
      dbReasons.push({
        code: "DB_EDITED_RESULT",
        detail: `seq ${seq}: result_ref mismatch`,
      });
    }
    if (resultRow.roll_no !== payload.roll) {
      dbReasons.push({
        code: "DB_EDITED_RESULT",
        detail: `seq ${seq}: roll_no mismatch`,
      });
    }
    if (resultRow.name !== payload.name) {
      dbReasons.push({
        code: "DB_EDITED_RESULT",
        detail: `seq ${seq}: name mismatch`,
      });
    }
    if (resultRow.exam !== payload.exam) {
      dbReasons.push({
        code: "DB_EDITED_RESULT",
        detail: `seq ${seq}: exam mismatch`,
      });
    }
    if (resultRow.ledger_seq !== target.seq) {
      dbReasons.push({
        code: "DB_EDITED_RESULT",
        detail: `seq ${seq}: ledger_seq mismatch`,
      });
    }

    const expectedMarksCanonical = canonical(payload.marks);
    let marksMatch = false;
    try {
      marksMatch = canonical(resultRow.marks) === expectedMarksCanonical;
    } catch {
      marksMatch = false;
    }
    if (!marksMatch) {
      dbReasons.push({
        code: "DB_EDITED_RESULT",
        detail: `seq ${seq}: marks mismatch`,
      });
    }

    if (dbReasons.length > 0) {
      return {
        status: "TAMPERED",
        reasons: dbReasons,
      };
    }

    // 6. All checks passed: return student data from the signed payload
    return {
      status: "VALID",
      reasons: [],
      student: {
        seq: target.seq,
        entryHash: target.entryHash,
        type: payload.type,
        roll: payload.roll,
        name: payload.name,
        exam: payload.exam,
        marks: payload.marks,
        createdAt: payload.createdAt,
      },
    };
  } catch (err) {
    return {
      status: "TAMPERED",
      reasons: [
        {
          code: "VERIFY_ERROR",
          detail: err instanceof Error ? err.message : String(err),
        },
      ],
    };
  }
}
