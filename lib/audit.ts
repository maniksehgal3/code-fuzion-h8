import { canonical } from "@/lib/canonical";
import { checkChain, type LedgerEntry } from "@/lib/ledger";
import { parsePayload, type MarkEntry } from "@/lib/payload";

export type ResultRow = {
  result_ref: string;
  roll_no: string;
  name: string;
  exam: string;
  marks: unknown;
  ledger_seq: number;
};

export type AuditFinding = {
  code: string;
  seq?: number;
  resultRef?: string;
  field?: string;
  expected?: string;
  found?: string;
  detail: string;
};

export type AuditReport = {
  ok: boolean;
  entryCount: number;
  resultCount: number;
  findings: AuditFinding[];
};

interface ExpectedResult {
  roll: string;
  name: string;
  exam: string;
  marks: MarkEntry[];
  seq: number;
}

/**
 * Audits the entire ledger chain and compares projected result rows against
 * what the ledger entries commit to. Never throws on bad data.
 */
export async function audit(params: {
  ledgerId: string;
  entries: LedgerEntry[];
  resultRows: ResultRow[];
  registryPublicKeyHex: string;
}): Promise<AuditReport> {
  const { ledgerId, entries, resultRows, registryPublicKeyHex } = params;
  const findings: AuditFinding[] = [];

  try {
    // 1. Chain & entry cryptographic integrity
    const chainFindings = await checkChain(
      entries,
      ledgerId,
      registryPublicKeyHex
    );
    for (const cf of chainFindings) {
      findings.push({
        code: cf.code,
        ...(cf.seq !== undefined ? { seq: cf.seq } : {}),
        detail: cf.detail,
      });
    }

    // 2. Build expected results map (sorted by seq so latest CORRECTION wins)
    const sortedEntries = [...entries].sort((a, b) => a.seq - b.seq);
    const expectedMap = new Map<string, ExpectedResult>();

    for (const entry of sortedEntries) {
      try {
        const parsed = parsePayload(entry.payload, ledgerId);
        expectedMap.set(parsed.resultRef, {
          roll: parsed.roll,
          name: parsed.name,
          exam: parsed.exam,
          marks: parsed.marks,
          seq: entry.seq,
        });
      } catch {
        // Already reported by checkChain
      }
    }

    // Index resultRows by result_ref
    const rowMap = new Map<string, ResultRow>();
    for (const row of resultRows) {
      rowMap.set(row.result_ref, row);
    }

    // 3. Compare each expected resultRef against the results table
    for (const [resultRef, exp] of expectedMap.entries()) {
      const row = rowMap.get(resultRef);
      if (!row) {
        findings.push({
          code: "RESULT_MISSING",
          seq: exp.seq,
          resultRef,
          detail: `seq ${exp.seq}: missing result row for resultRef "${resultRef}"`,
        });
        continue;
      }

      if (row.roll_no !== exp.roll) {
        findings.push({
          code: "DB_EDITED_RESULT",
          seq: exp.seq,
          resultRef,
          field: "roll_no",
          expected: exp.roll,
          found: String(row.roll_no),
          detail: `seq ${exp.seq}: roll_no mismatch for resultRef "${resultRef}"`,
        });
      }

      if (row.name !== exp.name) {
        findings.push({
          code: "DB_EDITED_RESULT",
          seq: exp.seq,
          resultRef,
          field: "name",
          expected: exp.name,
          found: String(row.name),
          detail: `seq ${exp.seq}: name mismatch for resultRef "${resultRef}"`,
        });
      }

      if (row.exam !== exp.exam) {
        findings.push({
          code: "DB_EDITED_RESULT",
          seq: exp.seq,
          resultRef,
          field: "exam",
          expected: exp.exam,
          found: String(row.exam),
          detail: `seq ${exp.seq}: exam mismatch for resultRef "${resultRef}"`,
        });
      }

      const expectedMarksCanonical = canonical(exp.marks);
      let foundMarksCanonical: string;
      try {
        foundMarksCanonical = canonical(row.marks);
      } catch {
        foundMarksCanonical = "INVALID";
      }

      if (foundMarksCanonical !== expectedMarksCanonical) {
        findings.push({
          code: "DB_EDITED_RESULT",
          seq: exp.seq,
          resultRef,
          field: "marks",
          expected: expectedMarksCanonical,
          found: foundMarksCanonical,
          detail: `seq ${exp.seq}: marks mismatch for resultRef "${resultRef}"`,
        });
      }

      if (row.ledger_seq !== exp.seq) {
        findings.push({
          code: "DB_EDITED_RESULT",
          seq: exp.seq,
          resultRef,
          field: "ledger_seq",
          expected: String(exp.seq),
          found: String(row.ledger_seq),
          detail: `seq ${exp.seq}: ledger_seq mismatch for resultRef "${resultRef}"`,
        });
      }
    }

    // 4. Detect orphan rows in results
    for (const row of resultRows) {
      if (!expectedMap.has(row.result_ref)) {
        findings.push({
          code: "RESULT_ORPHAN",
          resultRef: row.result_ref,
          detail: `orphan result row for unknown resultRef "${row.result_ref}"`,
        });
      }
    }
  } catch (err) {
    findings.push({
      code: "AUDIT_ERROR",
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 5. Sort deterministically by seq (missing seq last), then by code
  findings.sort((a, b) => {
    const seqA = a.seq ?? Number.POSITIVE_INFINITY;
    const seqB = b.seq ?? Number.POSITIVE_INFINITY;
    if (seqA !== seqB) return seqA - seqB;
    return a.code < b.code ? -1 : a.code > b.code ? 1 : 0;
  });

  return {
    ok: findings.length === 0,
    entryCount: entries.length,
    resultCount: resultRows.length,
    findings,
  };
}
