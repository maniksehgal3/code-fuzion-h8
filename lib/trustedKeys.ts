import rawTrustedKeys from "@/trusted-keys.json";
import { sha256Hex } from "@/lib/crypto";
import * as ed from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha2.js";

export type TrustedRole = "publisher" | "approverA" | "approverB" | "registry";

export const TRUSTED_ROLES: readonly TrustedRole[] = [
  "publisher",
  "approverA",
  "approverB",
  "registry",
] as const;

export interface TrustedKeyEntry {
  keyId: string;
  role: TrustedRole;
  publicKey: string;
}

export interface TrustedKeysData {
  ledgerId: string;
  keys: TrustedKeyEntry[];
}

/**
 * Validates and returns typed trusted keys data from an unknown JSON input.
 * Throws a clear error on any schema, role, key format, or keyId integrity failure.
 */
export function parseTrustedKeys(json: unknown): TrustedKeysData {
  if (typeof json !== "object" || json === null) {
    throw new Error("Invalid trusted keys JSON: expected a non-null object.");
  }

  const record = json as Record<string, unknown>;

  // 1. ledgerId missing or empty
  if (typeof record.ledgerId !== "string" || record.ledgerId.trim() === "") {
    throw new Error("Invalid trusted keys: ledgerId is missing or empty.");
  }

  // 2. keys array check
  if (!Array.isArray(record.keys)) {
    throw new Error("Invalid trusted keys: keys must be an array.");
  }

  const seenRoles = new Set<TrustedRole>();
  const seenKeyIds = new Set<string>();
  const parsedKeys: TrustedKeyEntry[] = [];

  for (const item of record.keys) {
    if (typeof item !== "object" || item === null) {
      throw new Error("Invalid trusted key entry: expected an object.");
    }

    const keyItem = item as Record<string, unknown>;

    // 3. Role validation
    if (
      typeof keyItem.role !== "string" ||
      !TRUSTED_ROLES.includes(keyItem.role as TrustedRole)
    ) {
      throw new Error(
        `Invalid trusted key role: "${keyItem.role}". Allowed roles are: ${TRUSTED_ROLES.join(", ")}.`
      );
    }

    const role = keyItem.role as TrustedRole;

    // 4. Duplicate role check
    if (seenRoles.has(role)) {
      throw new Error(`Duplicate role found in trusted keys: "${role}".`);
    }
    seenRoles.add(role);

    // 5. publicKey format check: exactly 64 lowercase hex characters
    if (
      typeof keyItem.publicKey !== "string" ||
      !/^[0-9a-f]{64}$/.test(keyItem.publicKey)
    ) {
      throw new Error(
        `Invalid publicKey for role "${role}": must be exactly 64 lowercase hexadecimal characters.`
      );
    }
    const publicKey = keyItem.publicKey;

    // 6. keyId presence check
    if (typeof keyItem.keyId !== "string" || keyItem.keyId.trim() === "") {
      throw new Error(`Invalid keyId for role "${role}": keyId is missing or empty.`);
    }
    const keyId = keyItem.keyId;

    // 7. Duplicate keyId check
    if (seenKeyIds.has(keyId)) {
      throw new Error(`Duplicate keyId found in trusted keys: "${keyId}".`);
    }
    seenKeyIds.add(keyId);

    // 8. keyId integrity check
    const expectedFromHex = sha256Hex(publicKey).slice(0, 16);
    let expectedFromBytes: string | null = null;
    try {
      const pubBytes = ed.etc.hexToBytes(publicKey);
      expectedFromBytes = ed.etc.bytesToHex(sha256(pubBytes)).slice(0, 16);
    } catch {
      // ignore
    }

    if (keyId !== expectedFromHex && keyId !== expectedFromBytes) {
      throw new Error(
        `keyId "${keyId}" for role "${role}" does not match SHA-256 of publicKey. Expected "${expectedFromHex}".`
      );
    }

    parsedKeys.push({
      keyId,
      role,
      publicKey,
    });
  }

  // 9. Missing role check
  for (const expectedRole of TRUSTED_ROLES) {
    if (!seenRoles.has(expectedRole)) {
      throw new Error(`Missing required trusted key role: "${expectedRole}".`);
    }
  }

  return {
    ledgerId: record.ledgerId,
    keys: parsedKeys,
  };
}

let cachedTrustedKeys: TrustedKeysData | null = null;

/**
 * Loads and validates trusted keys from the committed trusted-keys.json file.
 */
export function loadTrustedKeys(): TrustedKeysData {
  if (!cachedTrustedKeys) {
    cachedTrustedKeys = parseTrustedKeys(rawTrustedKeys);
  }
  return cachedTrustedKeys;
}

/**
 * Looks up a trusted key entry by its keyId. Returns undefined if not found.
 */
export function getKeyById(keyId: string): TrustedKeyEntry | undefined {
  const data = loadTrustedKeys();
  return data.keys.find((k) => k.keyId === keyId);
}

/**
 * Looks up a trusted key entry by its role. Throws if not found.
 */
export function getKeyByRole(role: TrustedRole): TrustedKeyEntry {
  const data = loadTrustedKeys();
  const found = data.keys.find((k) => k.role === role);
  if (!found) {
    throw new Error(`Trusted key not found for role: "${role}".`);
  }
  return found;
}
