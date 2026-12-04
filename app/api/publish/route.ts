import { NextResponse } from "next/server";
import { isAdminPasswordValid } from "@/lib/adminAuth";
import { LedgerUnhealthyError, type PublishItem } from "@/lib/ledger";
import { publishBatchToDb } from "@/lib/ledgerDb";

// Route Handlers run dynamically in the Node.js runtime by default under Next.js Cache Components

function isValidPublishItem(value: unknown): value is PublishItem {
  if (typeof value !== "object" || value === null) return false;
  const obj = value as Record<string, unknown>;
  if (typeof obj.payloadText !== "string") return false;
  if (!Array.isArray(obj.signatures)) return false;

  for (const sig of obj.signatures) {
    if (typeof sig !== "object" || sig === null) return false;
    const s = sig as Record<string, unknown>;
    if (typeof s.keyId !== "string" || typeof s.sig !== "string") {
      return false;
    }
  }
  return true;
}

function isPlanPublishValidationError(err: Error): boolean {
  return (
    err.message.startsWith("item ") ||
    err.message.startsWith("Batch must contain ")
  );
}

export async function POST(request: Request) {
  const passwordValid = isAdminPasswordValid(
    request.headers.get("x-admin-password"),
    process.env.ADMIN_PASSWORD
  );

  if (!passwordValid) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON body" }, { status: 400 });
  }

  if (
    typeof body !== "object" ||
    body === null ||
    !Array.isArray((body as Record<string, unknown>).items)
  ) {
    return NextResponse.json(
      { error: "body must be an object with an items array" },
      { status: 400 }
    );
  }

  const rawItems = (body as Record<string, unknown>).items as unknown[];
  if (rawItems.length === 0 || rawItems.length > 500) {
    return NextResponse.json(
      { error: "items must contain between 1 and 500 entries" },
      { status: 400 }
    );
  }

  for (let i = 0; i < rawItems.length; i++) {
    if (!isValidPublishItem(rawItems[i])) {
      return NextResponse.json(
        { error: `item ${i + 1} has invalid shape` },
        { status: 400 }
      );
    }
  }

  const items = rawItems as PublishItem[];

  try {
    const result = await publishBatchToDb(items);
    return NextResponse.json(result, { status: 200 });
  } catch (err) {
    if (err instanceof LedgerUnhealthyError) {
      return NextResponse.json(
        {
          error: "ledger failed integrity checks",
          findings: err.findings.map((f) => ({ code: f.code, seq: f.seq })),
        },
        { status: 409 }
      );
    }

    if (err instanceof Error && isPlanPublishValidationError(err)) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }

    if (err instanceof Error) {
      console.error(err.name, err.message);
    } else {
      console.error("Error", "unknown error");
    }
    return NextResponse.json({ error: "internal error" }, { status: 500 });
  }
}
