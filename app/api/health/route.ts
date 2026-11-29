import { NextResponse } from "next/server";
import { pool } from "@/lib/db";

// Route Handlers run dynamically at request time by default under Next.js Cache Components

export async function GET() {
  try {
    await pool.query("SELECT 1");
    return NextResponse.json({ ok: true });
  } catch (error) {
    console.error("Database health check failed:", error);
    return NextResponse.json({ ok: false }, { status: 500 });
  }
}
