import { pool } from "@/lib/db";
import { loadEntries } from "@/lib/ledgerDb";
import { audit, type AuditReport, type ResultRow } from "@/lib/audit";
import { getKeyByRole, loadTrustedKeys } from "@/lib/trustedKeys";

/**
 * Runs a full ledger + results audit inside a repeatable-read read-only
 * transaction so both tables are read from a single consistent snapshot.
 */
export async function runAuditFromDb(): Promise<AuditReport> {
  const { ledgerId } = loadTrustedKeys();
  const registryKey = getKeyByRole("registry");

  const client = await pool.connect();
  try {
    await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");

    const entries = await loadEntries(client);
    const resultsRes = await client.query<ResultRow>(
      "SELECT result_ref, roll_no, name, exam, marks, ledger_seq FROM results ORDER BY ledger_seq"
    );

    const report = await audit({
      ledgerId,
      entries,
      resultRows: resultsRes.rows,
      registryPublicKeyHex: registryKey.publicKey,
    });

    await client.query("COMMIT");
    return report;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch {
      // Preserve original error
    }
    throw err;
  } finally {
    client.release();
  }
}
