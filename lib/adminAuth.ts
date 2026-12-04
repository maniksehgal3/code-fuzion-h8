import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Compares a user-supplied admin password against the expected password using
 * SHA-256 digests and constant-time comparison so lengths never leak.
 * Never throws.
 */
export function isAdminPasswordValid(
  given: string | null,
  expected: string | undefined
): boolean {
  try {
    if (
      typeof given !== "string" ||
      typeof expected !== "string" ||
      given.length === 0 ||
      expected.length === 0
    ) {
      return false;
    }

    const givenDigest = createHash("sha256").update(given, "utf8").digest();
    const expectedDigest = createHash("sha256")
      .update(expected, "utf8")
      .digest();

    return timingSafeEqual(givenDigest, expectedDigest);
  } catch {
    return false;
  }
}
