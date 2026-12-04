import { canonical } from "@/lib/canonical";
import { parsePayload, type MarkEntry } from "@/lib/payload";

export type StudentInput = {
  roll: string;
  name: string;
  exam: string;
  marks: [string, number | null, number][];
};

/**
 * Generates 16 random bytes as 32 lowercase hex characters using Web Crypto
 * (works in both browser and Node.js).
 */
export function randomHex32(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Builds, canonicalizes, and validates a 13-field PUBLISH payload string.
 * Trims roll, name, exam, and subject codes, and sorts marks ascending by code.
 */
export function buildPayloadText(
  ledgerId: string,
  student: StudentInput,
  randomHex: () => string
): string {
  const trimmedMarks: MarkEntry[] = student.marks
    .map(([code, score, max]): MarkEntry => [code.trim(), score, max])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const payload = {
    v: 1,
    ledgerId,
    type: "PUBLISH",
    entryId: randomHex(),
    resultRef: randomHex(),
    roll: student.roll.trim(),
    name: student.name.trim(),
    exam: student.exam.trim(),
    marks: trimmedMarks,
    supersedes: null,
    reason: "",
    createdAt: new Date().toISOString(),
    salt: randomHex(),
  };

  const text = canonical(payload);
  parsePayload(text, ledgerId);
  return text;
}
