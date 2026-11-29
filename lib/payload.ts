import { canonical } from "@/lib/canonical";

export type PayloadType = "PUBLISH" | "CORRECTION";

export type MarkEntry = [code: string, score: number | null, max: number];

export interface Payload {
  v: 1;
  ledgerId: string;
  type: PayloadType;
  entryId: string;
  resultRef: string;
  roll: string;
  name: string;
  exam: string;
  marks: MarkEntry[];
  supersedes: string | null;
  reason: string;
  createdAt: string;
  salt: string;
}

const REQUIRED_KEYS = [
  "createdAt",
  "entryId",
  "exam",
  "ledgerId",
  "marks",
  "name",
  "reason",
  "resultRef",
  "roll",
  "salt",
  "supersedes",
  "type",
  "v",
] as const;

const HEX_32_REGEX = /^[0-9a-f]{32}$/;
const HEX_64_REGEX = /^[0-9a-f]{64}$/;
const ISO_UTC_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/**
 * Parses and strictly validates a payload text against the required schema.
 * Throws a descriptive error if any validation rule fails.
 */
export function parsePayload(text: string, expectedLedgerId: string): Payload {
  // 1. Must be valid JSON
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Payload text is not valid JSON.");
  }

  // 2. Must be a plain object
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Payload must be a plain JSON object.");
  }

  // 3. Must equal canonical(parsed) exactly
  let canonicalText: string;
  try {
    canonicalText = canonical(parsed);
  } catch (err) {
    throw new Error(
      `Payload fails canonical encoding: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (text !== canonicalText) {
    throw new Error(
      "Payload text is not in canonical JSON form (must have sorted keys, NFC normalization, and no extra whitespace)."
    );
  }

  const p = parsed as Record<string, unknown>;
  const keys = Object.keys(p);

  // 4. Exact 13 fields (no extra, no missing)
  if (keys.length !== REQUIRED_KEYS.length) {
    throw new Error(
      `Payload has invalid number of fields. Expected ${REQUIRED_KEYS.length}, got ${keys.length}.`
    );
  }

  for (const reqKey of REQUIRED_KEYS) {
    if (!(reqKey in p)) {
      throw new Error(`Payload missing required field: "${reqKey}".`);
    }
  }

  // 5. v must be 1
  if (p.v !== 1) {
    throw new Error(`Invalid version: expected 1, got ${JSON.stringify(p.v)}.`);
  }

  // 6. ledgerId must match expectedLedgerId
  if (typeof p.ledgerId !== "string" || p.ledgerId !== expectedLedgerId) {
    throw new Error(
      `Invalid ledgerId: expected "${expectedLedgerId}", got "${String(p.ledgerId)}".`
    );
  }

  // 7. type must be PUBLISH or CORRECTION
  if (p.type !== "PUBLISH" && p.type !== "CORRECTION") {
    throw new Error(
      `Invalid type: expected "PUBLISH" or "CORRECTION", got "${String(p.type)}".`
    );
  }

  // 8. entryId, resultRef, salt must be exactly 32 lowercase hex characters
  if (typeof p.entryId !== "string" || !HEX_32_REGEX.test(p.entryId)) {
    throw new Error(
      `Invalid entryId: must be exactly 32 lowercase hex characters.`
    );
  }
  if (typeof p.resultRef !== "string" || !HEX_32_REGEX.test(p.resultRef)) {
    throw new Error(
      `Invalid resultRef: must be exactly 32 lowercase hex characters.`
    );
  }
  if (typeof p.salt !== "string" || !HEX_32_REGEX.test(p.salt)) {
    throw new Error(`Invalid salt: must be exactly 32 lowercase hex characters.`);
  }

  // 9. roll, name, exam: non-empty strings, max 100 characters, no leading/trailing whitespace
  const stringFields = [
    { name: "roll", value: p.roll },
    { name: "name", value: p.name },
    { name: "exam", value: p.exam },
  ] as const;

  for (const { name, value } of stringFields) {
    if (typeof value !== "string") {
      throw new Error(`Field "${name}" must be a string.`);
    }
    if (value.length === 0 || value.length > 100) {
      throw new Error(`Field "${name}" must be between 1 and 100 characters.`);
    }
    if (value !== value.trim()) {
      throw new Error(
        `Field "${name}" must not have leading or trailing whitespace.`
      );
    }
  }

  // 10. marks: non-empty array
  if (!Array.isArray(p.marks) || p.marks.length === 0) {
    throw new Error(`Field "marks" must be a non-empty array.`);
  }

  const seenCodes = new Set<string>();
  let prevCode: string | null = null;
  const validatedMarks: MarkEntry[] = [];

  for (let i = 0; i < p.marks.length; i++) {
    const item = p.marks[i];
    if (!Array.isArray(item) || item.length !== 3) {
      throw new Error(
        `Each mark entry in "marks" must be a tuple of [code, score, max].`
      );
    }
    const [code, score, max] = item;

    if (typeof code !== "string") {
      throw new Error(`Subject code must be a string.`);
    }
    if (code.length === 0 || code.length > 20) {
      throw new Error(
        `Subject code "${code}" must be between 1 and 20 characters.`
      );
    }
    if (code !== code.trim()) {
      throw new Error(
        `Subject code "${code}" must not have leading or trailing whitespace.`
      );
    }

    // Unique & sorted ascending (default string sort / UTF-16 code unit order)
    if (seenCodes.has(code)) {
      throw new Error(`Duplicate subject code found in marks: "${code}".`);
    }
    seenCodes.add(code);

    if (prevCode !== null && code <= prevCode) {
      throw new Error(
        `Subject codes must be sorted ascending. Found "${code}" after "${prevCode}".`
      );
    }
    prevCode = code;

    // max: integer from 1 to 1000
    if (
      typeof max !== "number" ||
      !Number.isSafeInteger(max) ||
      max < 1 ||
      max > 1000
    ) {
      throw new Error(
        `Maximum mark for subject "${code}" must be an integer between 1 and 1000.`
      );
    }

    // score: null (absent) or integer from 0 to max
    if (score === null) {
      // valid absent mark
    } else if (
      typeof score === "number" &&
      Number.isSafeInteger(score) &&
      score >= 0 &&
      score <= max
    ) {
      // valid score
    } else {
      if (typeof score === "number" && !Number.isInteger(score)) {
        throw new Error(
          `Score for subject "${code}" cannot be a decimal (received ${score}).`
        );
      }
      throw new Error(
        `Score for subject "${code}" must be null (absent) or an integer between 0 and ${max} (received ${score}).`
      );
    }

    validatedMarks.push([code, score, max]);
  }

  // 11. createdAt: ISO 8601 UTC string with exact format and valid date roundtrip
  if (typeof p.createdAt !== "string" || !ISO_UTC_REGEX.test(p.createdAt)) {
    throw new Error(
      `Invalid createdAt: must be an ISO 8601 UTC string matching YYYY-MM-DDTHH:mm:ss.sssZ.`
    );
  }
  const dateObj = new Date(p.createdAt);
  if (
    Number.isNaN(dateObj.getTime()) ||
    dateObj.toISOString() !== p.createdAt
  ) {
    throw new Error(
      `Invalid createdAt: date string does not round-trip to an equivalent ISO UTC timestamp.`
    );
  }

  // 12. PUBLISH vs CORRECTION rules
  if (p.type === "PUBLISH") {
    if (p.supersedes !== null) {
      throw new Error(
        `PUBLISH payload must have supersedes set to null (received ${JSON.stringify(p.supersedes)}).`
      );
    }
    if (p.reason !== "") {
      throw new Error(
        `PUBLISH payload must have reason set to "" (received ${JSON.stringify(p.reason)}).`
      );
    }
  } else {
    // CORRECTION
    if (typeof p.supersedes !== "string" || !HEX_64_REGEX.test(p.supersedes)) {
      throw new Error(
        `CORRECTION payload must have supersedes set to exactly 64 lowercase hex characters.`
      );
    }
    if (typeof p.reason !== "string" || p.reason.trim().length === 0) {
      throw new Error(
        `CORRECTION payload must have a non-empty reason string.`
      );
    }
  }

  return {
    v: 1,
    ledgerId: p.ledgerId as string,
    type: p.type as PayloadType,
    entryId: p.entryId as string,
    resultRef: p.resultRef as string,
    roll: p.roll as string,
    name: p.name as string,
    exam: p.exam as string,
    marks: validatedMarks,
    supersedes: p.supersedes as string | null,
    reason: p.reason as string,
    createdAt: p.createdAt as string,
    salt: p.salt as string,
  };
}
