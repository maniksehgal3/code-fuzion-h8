import { NextResponse } from "next/server";
import { isAdminPasswordValid } from "@/lib/adminAuth";
import { runAuditFromDb } from "@/lib/auditDb";

// Route Handlers run dynamically in the Node.js runtime by default under Next.js Cache Components

export async function GET(request: Request) {
  const passwordValid = isAdminPasswordValid(
    request.headers.get("x-admin-password"),
    process.env.ADMIN_PASSWORD
  );

  if (!passwordValid) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }

  try {
    const report = await runAuditFromDb();
    return NextResponse.json(report, { status: 200 });
  } catch (err) {
    if (err instanceof Error) {
      console.error(err.name, err.message);
    } else {
      console.error("Error", "unknown error");
    }
    return NextResponse.json({ error: "internal error" }, { status: 500 });
  }
}
