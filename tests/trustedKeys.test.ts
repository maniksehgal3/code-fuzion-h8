import { describe, it, expect } from "vitest";
import {
  parseTrustedKeys,
  loadTrustedKeys,
  getKeyById,
  getKeyByRole,
  type TrustedRole,
} from "@/lib/trustedKeys";
import { sha256Hex } from "@/lib/crypto";

describe("trustedKeys module", () => {
  // Helper to create valid sample public keys and keyIds in memory
  function makeValidKey(role: TrustedRole, hexByteChar: string) {
    const publicKey = hexByteChar.repeat(64);
    const keyId = sha256Hex(publicKey).slice(0, 16);
    return { keyId, role, publicKey };
  }

  function makeValidFixture() {
    return {
      ledgerId: "test-ledger-1",
      keys: [
        makeValidKey("publisher", "a"),
        makeValidKey("approverA", "b"),
        makeValidKey("approverB", "c"),
        makeValidKey("registry", "d"),
      ],
    };
  }

  it("successfully parses valid in-memory trusted keys data", () => {
    const valid = makeValidFixture();
    const parsed = parseTrustedKeys(valid);
    expect(parsed.ledgerId).toBe("test-ledger-1");
    expect(parsed.keys).toHaveLength(4);
    expect(parsed.keys[0].role).toBe("publisher");
  });

  describe("parseTrustedKeys error validation", () => {
    it("throws if input is not an object or is null", () => {
      expect(() => parseTrustedKeys(null)).toThrow(/Invalid trusted keys JSON/);
      expect(() => parseTrustedKeys("string")).toThrow(/Invalid trusted keys JSON/);
    });

    it("throws if ledgerId is missing or empty", () => {
      const noLedgerId = makeValidFixture();
      // @ts-expect-error testing missing property
      delete noLedgerId.ledgerId;
      expect(() => parseTrustedKeys(noLedgerId)).toThrow(/ledgerId is missing or empty/);

      const emptyLedgerId = { ...makeValidFixture(), ledgerId: "" };
      expect(() => parseTrustedKeys(emptyLedgerId)).toThrow(/ledgerId is missing or empty/);

      const whitespaceLedgerId = { ...makeValidFixture(), ledgerId: "   " };
      expect(() => parseTrustedKeys(whitespaceLedgerId)).toThrow(/ledgerId is missing or empty/);
    });

    it("throws if keys is missing or not an array", () => {
      const invalidKeys = { ledgerId: "test", keys: "not-an-array" };
      expect(() => parseTrustedKeys(invalidKeys)).toThrow(/keys must be an array/);
    });

    it("throws if a role is unknown/unauthorized", () => {
      const fixture = makeValidFixture();
      // @ts-expect-error testing unauthorized role
      fixture.keys[0].role = "superadmin";
      expect(() => parseTrustedKeys(fixture)).toThrow(/Invalid trusted key role: "superadmin"/);
    });

    it("throws if a role appears twice", () => {
      const fixture = makeValidFixture();
      fixture.keys[1].role = "publisher"; // Duplicate publisher instead of approverA
      expect(() => parseTrustedKeys(fixture)).toThrow(/Duplicate role found in trusted keys: "publisher"/);
    });

    it("throws if a required role is missing", () => {
      const fixture = {
        ledgerId: "test-ledger-1",
        keys: [
          makeValidKey("publisher", "a"),
          makeValidKey("approverA", "b"),
          makeValidKey("approverB", "c"),
          // missing "registry"
        ],
      };
      expect(() => parseTrustedKeys(fixture)).toThrow(/Missing required trusted key role: "registry"/);
    });

    it("throws if publicKey is not exactly 64 lowercase hex characters", () => {
      // Uppercase characters
      const uppercasePub = makeValidFixture();
      const rawPub = "A".repeat(64);
      uppercasePub.keys[0].publicKey = rawPub;
      uppercasePub.keys[0].keyId = sha256Hex(rawPub).slice(0, 16);
      expect(() => parseTrustedKeys(uppercasePub)).toThrow(/must be exactly 64 lowercase hexadecimal characters/);

      // 63 characters (too short)
      const shortPub = makeValidFixture();
      shortPub.keys[0].publicKey = "a".repeat(63);
      expect(() => parseTrustedKeys(shortPub)).toThrow(/must be exactly 64 lowercase hexadecimal characters/);

      // 65 characters (too long)
      const longPub = makeValidFixture();
      longPub.keys[0].publicKey = "a".repeat(65);
      expect(() => parseTrustedKeys(longPub)).toThrow(/must be exactly 64 lowercase hexadecimal characters/);

      // Non-hex characters
      const nonHexPub = makeValidFixture();
      nonHexPub.keys[0].publicKey = "g".repeat(64);
      expect(() => parseTrustedKeys(nonHexPub)).toThrow(/must be exactly 64 lowercase hexadecimal characters/);
    });

    it("throws if duplicate keyId is present", () => {
      const fixture = makeValidFixture();
      // Force second key to have same keyId as first key
      fixture.keys[1].keyId = fixture.keys[0].keyId;
      expect(() => parseTrustedKeys(fixture)).toThrow(/Duplicate keyId found in trusted keys/);
    });

    it("throws if keyId does not equal first 16 hex characters of SHA-256(publicKey)", () => {
      const fixture = makeValidFixture();
      fixture.keys[0].keyId = "0123456789abcdef"; // Wrong keyId
      expect(() => parseTrustedKeys(fixture)).toThrow(/does not match.*SHA-256/);
    });
  });

  describe("loadTrustedKeys, getKeyById, and getKeyByRole with real trusted-keys.json", () => {
    it("successfully loads and validates the committed trusted-keys.json file", () => {
      const data = loadTrustedKeys();
      expect(data).toBeDefined();
      expect(data.ledgerId).toBe("lpu-demo-1");
      expect(data.keys).toHaveLength(4);

      const roles = data.keys.map((k) => k.role);
      expect(roles).toContain("publisher");
      expect(roles).toContain("approverA");
      expect(roles).toContain("approverB");
      expect(roles).toContain("registry");
    });

    it("retrieves key entry by keyId and returns undefined for unknown ID", () => {
      const data = loadTrustedKeys();
      const firstKey = data.keys[0];

      const found = getKeyById(firstKey.keyId);
      expect(found).toBeDefined();
      expect(found?.role).toBe(firstKey.role);
      expect(found?.publicKey).toBe(firstKey.publicKey);

      expect(getKeyById("non-existent-id")).toBeUndefined();
    });

    it("retrieves key entry by role", () => {
      const publisherKey = getKeyByRole("publisher");
      expect(publisherKey.role).toBe("publisher");
      expect(publisherKey.publicKey).toHaveLength(64);

      const registryKey = getKeyByRole("registry");
      expect(registryKey.role).toBe("registry");
      expect(registryKey.publicKey).toHaveLength(64);
    });
  });
});
