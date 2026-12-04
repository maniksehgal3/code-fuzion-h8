import { readFileSync } from "node:fs";
import path from "node:path";
import { randomBytes, randomInt } from "node:crypto";
import { pool } from "@/lib/db";
import { canonical } from "@/lib/canonical";
import { payloadSigningMessage, signMessage } from "@/lib/crypto";
import { loadTrustedKeys, getKeyByRole } from "@/lib/trustedKeys";
import { publishBatchToDb } from "@/lib/ledgerDb";
import type { PublishItem } from "@/lib/ledger";

const DEMO_NAMES = [
  "Aarav Sharma",
  "Diya Patel",
  "Rohan Verma",
  "Ananya Nair",
  "Kabir Mehta",
  "Sneha Iyer",
  "Vikram Singh",
  "Meera Joshi",
];

function parseCount(): number {
  const raw = process.argv[2] ?? process.env.SEED_COUNT;
  if (raw === undefined || raw === "") {
    return 3;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 500) {
    throw new Error("Seed count must be an integer between 1 and 500.");
  }
  return n;
}

async function main(): Promise<void> {
  const count = parseCount();
  const exam = process.argv[3] ?? `DEMO-${Date.now()}`;

  const { ledgerId } = loadTrustedKeys();
  const publisherKey = getKeyByRole("publisher");
  const publisherPrivateKeyHex = readFileSync(
    path.join(process.cwd(), "keys", "publisher.private.hex"),
    "utf8"
  ).trim();

  const items: PublishItem[] = [];

  for (let i = 0; i < count; i++) {
    const roll = `125${String(i + 1).padStart(5, "0")}`;
    const name = DEMO_NAMES[i % DEMO_NAMES.length];
    const payload = {
      v: 1 as const,
      ledgerId,
      type: "PUBLISH" as const,
      entryId: randomBytes(16).toString("hex"),
      resultRef: randomBytes(16).toString("hex"),
      roll,
      name,
      exam,
      marks: [
        ["CS101", randomInt(0, 101), 100],
        ["MA101", randomInt(0, 101), 100],
        ["PH101", randomInt(0, 101), 100],
      ],
      supersedes: null,
      reason: "",
      createdAt: new Date().toISOString(),
      salt: randomBytes(16).toString("hex"),
    };

    const payloadText = canonical(payload);
    const sig = await signMessage(
      payloadSigningMessage(payloadText),
      publisherPrivateKeyHex
    );

    items.push({
      payloadText,
      signatures: [{ keyId: publisherKey.keyId, sig }],
    });
  }

  const result = await publishBatchToDb(items);
  console.log(
    `Published ${result.count} entries (seq ${result.firstSeq}..${result.lastSeq}).`
  );
}

main()
  .catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  })
  .finally(async () => {
    await pool.end();
  });
