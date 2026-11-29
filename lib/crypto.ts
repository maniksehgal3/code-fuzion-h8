import * as ed from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha2.js";
import { canonical } from "@/lib/canonical";

/**
 * Computes the lowercase hex-encoded SHA-256 digest of a UTF-8 string.
 */
export function sha256Hex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  return ed.etc.bytesToHex(sha256(bytes));
}

/**
 * Genesis previous hash constant representing 64 zero characters.
 */
export const GENESIS_PREV_HASH: string = "0".repeat(64);

/**
 * Formats a domain-separated payload signing message.
 * canonical(["H8:payload:v1", payloadText])
 */
export function payloadSigningMessage(payloadText: string): string {
  return canonical(["H8:payload:v1", payloadText]);
}

/**
 * Formats a domain-separated registry signing message.
 * canonical(["H8:registry:v1", ledgerId, seq, entryHash])
 */
export function registrySigningMessage(
  ledgerId: string,
  seq: number,
  entryHash: string
): string {
  return canonical(["H8:registry:v1", ledgerId, seq, entryHash]);
}

/**
 * Computes the SHA-256 hash of a payload text.
 */
export function hashPayload(payloadText: string): string {
  return sha256Hex(payloadText);
}

export interface SignatureEntry {
  keyId: string;
  sig: string;
}

/**
 * Hashes an array of signatures deterministically.
 * Input order does not matter; entries are sorted by keyId before canonical encoding.
 */
export function hashSignatures(sigs: SignatureEntry[]): string {
  const sorted = [...sigs].sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));
  return sha256Hex(canonical(sorted));
}

export interface EntryHashParams {
  seq: number;
  resultRef: string;
  prevHash: string;
  payloadHash: string;
  sigsHash: string;
}

/**
 * Computes the canonical entry hash for an audit ledger entry.
 * canonical(["H8:entry:v1", seq, resultRef, prevHash, payloadHash, sigsHash])
 */
export function computeEntryHash(params: EntryHashParams): string {
  return sha256Hex(
    canonical([
      "H8:entry:v1",
      params.seq,
      params.resultRef,
      params.prevHash,
      params.payloadHash,
      params.sigsHash,
    ])
  );
}

/**
 * Signs a message with an Ed25519 private key (in hex), returning the hex signature.
 */
export async function signMessage(
  message: string,
  privateKeyHex: string
): Promise<string> {
  const cleanPriv = privateKeyHex.trim();
  const msgBytes = new TextEncoder().encode(message);
  const privBytes = ed.etc.hexToBytes(cleanPriv);
  const sigBytes = await ed.signAsync(msgBytes, privBytes);
  return ed.etc.bytesToHex(sigBytes);
}

/**
 * Verifies an Ed25519 signature against a message and public key (in hex).
 * It must NEVER throw. Malformed hex, wrong lengths, or library errors return false.
 */
export async function verifyMessage(
  message: string,
  signatureHex: string,
  publicKeyHex: string
): Promise<boolean> {
  // Uses default ZIP-215 verification semantics (pass { zip215: false } for strict RFC 8032 mode)
  try {
    if (
      typeof message !== "string" ||
      typeof signatureHex !== "string" ||
      typeof publicKeyHex !== "string"
    ) {
      return false;
    }

    const cleanSig = signatureHex.trim();
    const cleanPub = publicKeyHex.trim();

    // Ed25519 signatures are 64 bytes (128 hex chars), public keys are 32 bytes (64 hex chars)
    if (cleanSig.length !== 128 || cleanPub.length !== 64) {
      return false;
    }

    const sigBytes = ed.etc.hexToBytes(cleanSig);
    const pubBytes = ed.etc.hexToBytes(cleanPub);
    const msgBytes = new TextEncoder().encode(message);

    return await ed.verifyAsync(sigBytes, msgBytes, pubBytes);
  } catch {
    return false;
  }
}
