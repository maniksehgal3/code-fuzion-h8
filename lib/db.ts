import { Pool } from "pg";

const connectionString = process.env.DATABASE_URL;

if (!connectionString) {
  throw new Error("DATABASE_URL environment variable is missing.");
}

/**
 * PostgreSQL connection pool.
 * Note: Project rules require parameterised queries only (never concatenate user inputs into SQL strings).
 */
export const pool = new Pool({
  connectionString,
});

export default pool;
