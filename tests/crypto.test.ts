import { describe, it, expect } from "vitest";
import * as ed from "@noble/ed25519";
import {
  sha256Hex,
  GENESIS_PREV_HASH,
  payloadSigningMessage,
  registrySigningMessage,
  hashPayload,
  hashSignatures,
  computeEntryHash,
  signMessage,
  verifyMessage,
} from "@/lib/crypto";

describe("crypto utilities", () => {
  it("computes known NIST SHA-256 answers for empty string and 'abc'", () => {
    // NIST / RFC standard known answer vectors
    expect(sha256Hex("")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    expect(sha256Hex("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  });

  it("exports GENESIS_PREV_HASH as 64 zero characters", () => {
    expect(GENESIS_PREV_HASH).toBe("0".repeat(64));
    expect(GENESIS_PREV_HASH.length).toBe(64);
  });

  it("signs and verifies a message successfully", async () => {
    // Fresh in-memory throwaway key pair generated with WebCrypto CSPRNG (no Math.random)
    const { secretKey, publicKey } = await ed.keygenAsync();
    const privHex = ed.etc.bytesToHex(secretKey);
    const pubHex = ed.etc.bytesToHex(publicKey);

    const message = "Exam Result: Pass";
    const sig = await signMessage(message, privHex);
    const valid = await verifyMessage(message, sig, pubHex);

    expect(valid).toBe(true);
  });

  it("returns false if a single character of the message changes", async () => {
    const { secretKey, publicKey } = await ed.keygenAsync();
    const privHex = ed.etc.bytesToHex(secretKey);
    const pubHex = ed.etc.bytesToHex(publicKey);

    const originalMsg = "Student: Alice, Grade: A";
    const tamperedMsg = "Student: Alice, Grade: B";

    const sig = await signMessage(originalMsg, privHex);

    expect(await verifyMessage(tamperedMsg, sig, pubHex)).toBe(false);
  });

  it("returns false if verified with a different public key", async () => {
    const keyPair1 = await ed.keygenAsync();
    const keyPair2 = await ed.keygenAsync();

    const privHex1 = ed.etc.bytesToHex(keyPair1.secretKey);
    const pubHex2 = ed.etc.bytesToHex(keyPair2.publicKey);

    const message = "Tamper check";
    const sig = await signMessage(message, privHex1);

    expect(await verifyMessage(message, sig, pubHex2)).toBe(false);
  });

  it("enforces domain separation: payload signature does NOT verify as registry signature", async () => {
    const { secretKey, publicKey } = await ed.keygenAsync();
    const privHex = ed.etc.bytesToHex(secretKey);
    const pubHex = ed.etc.bytesToHex(publicKey);

    const data = "sample-data";
    const payloadMsg = payloadSigningMessage(data);
    const registryMsg = registrySigningMessage("lpu-demo-1", 1, sha256Hex(data));

    // Ensure the message strings themselves are completely distinct
    expect(payloadMsg).not.toBe(registryMsg);

    // Sign payload message
    const payloadSig = await signMessage(payloadMsg, privHex);

    // Verifying payloadSig against registryMsg must fail
    expect(await verifyMessage(registryMsg, payloadSig, pubHex)).toBe(false);
  });

  it("returns false and never throws on malformed signatures or keys", async () => {
    const { secretKey, publicKey } = await ed.keygenAsync();
    const privHex = ed.etc.bytesToHex(secretKey);
    const pubHex = ed.etc.bytesToHex(publicKey);
    const validSig = await signMessage("valid message", privHex);

    // Empty strings
    expect(await verifyMessage("msg", "", pubHex)).toBe(false);
    expect(await verifyMessage("msg", validSig, "")).toBe(false);

    // Bad hex characters
    const badHexSig = "z".repeat(128);
    const badHexPub = "z".repeat(64);
    expect(await verifyMessage("msg", badHexSig, pubHex)).toBe(false);
    expect(await verifyMessage("msg", validSig, badHexPub)).toBe(false);

    // Odd-length hex strings
    expect(await verifyMessage("msg", "abc", pubHex)).toBe(false);
    expect(await verifyMessage("msg", validSig, "abc")).toBe(false);

    // Wrong lengths (not 128 chars for signature, not 64 chars for pubkey)
    expect(await verifyMessage("msg", validSig.slice(0, 126), pubHex)).toBe(false);
    expect(await verifyMessage("msg", validSig + "aa", pubHex)).toBe(false);
    expect(await verifyMessage("msg", validSig, pubHex.slice(0, 62))).toBe(false);
    expect(await verifyMessage("msg", validSig, pubHex + "aa")).toBe(false);
  });

  it("changes computeEntryHash if ANY single input field changes", () => {
    const baseline = {
      seq: 1,
      resultRef: "RES-2026-001",
      prevHash: GENESIS_PREV_HASH,
      payloadHash: sha256Hex("payload-1"),
      sigsHash: sha256Hex("sigs-1"),
    };

    const baseHash = computeEntryHash(baseline);

    // Change seq
    expect(computeEntryHash({ ...baseline, seq: 2 })).not.toBe(baseHash);

    // Change resultRef
    expect(computeEntryHash({ ...baseline, resultRef: "RES-2026-002" })).not.toBe(baseHash);

    // Change prevHash
    expect(computeEntryHash({ ...baseline, prevHash: "1".repeat(64) })).not.toBe(baseHash);

    // Change payloadHash
    expect(computeEntryHash({ ...baseline, payloadHash: sha256Hex("payload-2") })).not.toBe(baseHash);

    // Change sigsHash
    expect(computeEntryHash({ ...baseline, sigsHash: sha256Hex("sigs-2") })).not.toBe(baseHash);
  });

  it("produces identical hashSignatures regardless of input signature order", () => {
    const sig1 = { keyId: "key-alpha", sig: "sig1" };
    const sig2 = { keyId: "key-beta", sig: "sig2" };
    const sig3 = { keyId: "key-gamma", sig: "sig3" };

    const orderA = [sig1, sig2, sig3];
    const orderB = [sig3, sig1, sig2];
    const orderC = [sig2, sig3, sig1];

    const hashA = hashSignatures(orderA);
    const hashB = hashSignatures(orderB);
    const hashC = hashSignatures(orderC);

    expect(hashA).toBe(hashB);
    expect(hashA).toBe(hashC);
  });

  it("verifies realistic payload JSON and detects single-mark tampering", async () => {
    const { secretKey, publicKey } = await ed.keygenAsync();
    const privHex = ed.etc.bytesToHex(secretKey);
    const pubHex = ed.etc.bytesToHex(publicKey);

    const originalPayload = JSON.stringify({
      studentId: "12204567",
      course: "CSE408",
      term: "Fall2026",
      marks: {
        midterm: 45,
        endterm: 48,
        total: 93,
      },
    });

    const tamperedPayload = JSON.stringify({
      studentId: "12204567",
      course: "CSE408",
      term: "Fall2026",
      marks: {
        midterm: 45,
        endterm: 49, // Tampered: changed 48 to 49
        total: 94,
      },
    });

    const originalSigningMsg = payloadSigningMessage(originalPayload);
    const tamperedSigningMsg = payloadSigningMessage(tamperedPayload);

    // Compute hashPayload
    expect(hashPayload(originalPayload)).toBe(sha256Hex(originalPayload));

    // Sign original payload
    const signature = await signMessage(originalSigningMsg, privHex);

    // Original verifies
    expect(await verifyMessage(originalSigningMsg, signature, pubHex)).toBe(true);

    // Tampered payload fails verification
    expect(await verifyMessage(tamperedSigningMsg, signature, pubHex)).toBe(false);
  });
});
