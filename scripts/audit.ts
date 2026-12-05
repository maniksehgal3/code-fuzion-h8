import { pool } from "@/lib/db";
import { runAuditFromDb } from "@/lib/auditDb";

async function main(): Promise<void> {
  const report = await runAuditFromDb();
  console.log(`entries ${report.entryCount}, results ${report.resultCount}`);

  if (report.findings.length === 0) {
    console.log("AUDIT OK");
    return;
  }

  for (const f of report.findings) {
    const parts = [f.code];
    if (f.seq !== undefined) parts.push(`seq=${f.seq}`);
    if (f.resultRef !== undefined) parts.push(`resultRef=${f.resultRef.slice(0, 8)}`);
    if (f.field !== undefined) parts.push(`field=${f.field}`);
    if (f.expected !== undefined) parts.push(`expected=${f.expected}`);
    if (f.found !== undefined) parts.push(`found=${f.found}`);
    console.log(parts.join(" "));
  }

  process.exitCode = 1;
}

main()
  .catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  })
  .finally(async () => {
    await pool.end();
  });
