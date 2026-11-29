import { pool } from "@/lib/db";

async function migrate(): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    await client.query(`
      CREATE TABLE IF NOT EXISTS ledger_entries (
        seq          integer primary key,
        result_ref   text not null,
        prev_hash    text not null unique,
        payload      text not null,
        payload_hash text not null,
        signatures   text not null,
        sigs_hash    text not null,
        entry_hash   text not null unique,
        registry_sig text not null
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS results (
        result_ref text primary key,
        roll_no text not null,
        name text not null,
        exam text not null,
        marks jsonb not null,
        ledger_seq integer not null,
        unique (roll_no, exam)
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS correction_requests (
        id text primary key,
        payload text not null,
        status text not null default 'pending'
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS approvals (
        request_id text references correction_requests(id),
        key_id text not null,
        sig text not null,
        primary key (request_id, key_id)
      );
    `);

    await client.query("COMMIT");

    const result = await client.query<{ table_name: string }>(`
      SELECT table_name
      FROM information_schema.tables
      WHERE table_schema = 'public'
        AND table_type = 'BASE TABLE'
      ORDER BY table_name ASC;
    `);

    for (const row of result.rows) {
      console.log(row.table_name);
    }
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Migration failed:", error);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

migrate();
