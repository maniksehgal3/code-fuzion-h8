import { pool } from "@/lib/db";
import { loadTrustedKeys, getKeyByRole } from "@/lib/trustedKeys";
import { checkChain } from "@/lib/ledger";
import { loadEntries } from "@/lib/ledgerDb";

async function main(): Promise<void> {
  const { ledgerId } = loadTrustedKeys();
  const registryKey = getKeyByRole("registry");

  const entries = await loadEntries(pool);
  const findings = await checkChain(entries, ledgerId, registryKey.publicKey);

  console.log(`Entries: ${entries.length}`);
  for (const finding of findings) {
    console.log(
      finding.seq !== undefined
        ? `${finding.code} seq=${finding.seq}`
        : `${finding.code}`
    );
  }

  if (findings.length > 0) {
    process.exitCode = 1;
  }
}

main()
  .catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  })
  .finally(async () => {
    await pool.end();
  });
