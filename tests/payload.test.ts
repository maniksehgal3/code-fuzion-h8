import { describe, it, expect } from "vitest";
import { parsePayload, type Payload } from "@/lib/payload";
import { canonical } from "@/lib/canonical";

describe("payload parser and validator", () => {
  const LEDGER_ID = "lpu-demo-1";

  function makeValidPublishPayload(): Payload {
    return {
      v: 1,
      ledgerId: LEDGER_ID,
      type: "PUBLISH",
      entryId: "a".repeat(32),
      resultRef: "b".repeat(32),
      roll: "12500001",
      name: "Alice Smith",
      exam: "Endterm 2026",
      marks: [
        ["CHEM101", 85, 100],
        ["CS101", 95, 100],
        ["MATH101", 90, 100],
      ],
      supersedes: null,
      reason: "",
      createdAt: "2026-11-29T12:00:00.000Z",
      salt: "c".repeat(32),
    };
  }

  function makeValidCorrectionPayload(): Payload {
    return {
      v: 1,
      ledgerId: LEDGER_ID,
      type: "CORRECTION",
      entryId: "d".repeat(32),
      resultRef: "e".repeat(32),
      roll: "12500001",
      name: "Alice Smith",
      exam: "Endterm 2026",
      marks: [
        ["CHEM101", 88, 100],
        ["CS101", 95, 100],
        ["MATH101", 92, 100],
      ],
      supersedes: "f".repeat(64),
      reason: "Re-evaluation mark update",
      createdAt: "2026-11-29T13:00:00.000Z",
      salt: "1".repeat(32),
    };
  }

  it("successfully parses a valid PUBLISH payload", () => {
    const obj = makeValidPublishPayload();
    const text = canonical(obj);
    const parsed = parsePayload(text, LEDGER_ID);

    expect(parsed.v).toBe(1);
    expect(parsed.type).toBe("PUBLISH");
    expect(parsed.supersedes).toBeNull();
    expect(parsed.reason).toBe("");
    expect(parsed.marks).toHaveLength(3);
  });

  it("successfully parses a valid CORRECTION payload", () => {
    const obj = makeValidCorrectionPayload();
    const text = canonical(obj);
    const parsed = parsePayload(text, LEDGER_ID);

    expect(parsed.v).toBe(1);
    expect(parsed.type).toBe("CORRECTION");
    expect(parsed.supersedes).toBe("f".repeat(64));
    expect(parsed.reason).toBe("Re-evaluation mark update");
  });

  it("accepts absent score null and preserves 0 as distinct from null", () => {
    const obj = makeValidPublishPayload();
    obj.marks = [
      ["CHEM101", null, 100], // absent
      ["CS101", 0, 100], // zero score
      ["MATH101", 50, 100],
    ];
    const text = canonical(obj);
    const parsed = parsePayload(text, LEDGER_ID);

    expect(parsed.marks[0][1]).toBeNull();
    expect(parsed.marks[1][1]).toBe(0);
    expect(parsed.marks[0][1]).not.toBe(parsed.marks[1][1]);
  });

  describe("rejection rules", () => {
    it("rejects non-canonical text with extra spaces", () => {
      const obj = makeValidPublishPayload();
      const extraSpaceJson = JSON.stringify(obj, null, 2);
      expect(() => parsePayload(extraSpaceJson, LEDGER_ID)).toThrow(
        /not in canonical JSON form/
      );
    });

    it("rejects non-canonical text with unsorted keys", () => {
      const rawUnsorted =
        '{"v":1,"ledgerId":"lpu-demo-1","salt":"cccccccccccccccccccccccccccccccc","type":"PUBLISH","entryId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","resultRef":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","roll":"12500001","name":"Alice Smith","exam":"Endterm 2026","marks":[["CHEM101",85,100]],"supersedes":null,"reason":"","createdAt":"2026-11-29T12:00:00.000Z"}';
      expect(() => parsePayload(rawUnsorted, LEDGER_ID)).toThrow(
        /not in canonical JSON form/
      );
    });

    it("rejects wrong ledgerId", () => {
      const obj = makeValidPublishPayload();
      const text = canonical(obj);
      expect(() => parsePayload(text, "other-ledger")).toThrow(
        /Invalid ledgerId/
      );
    });

    it("rejects score above max", () => {
      const obj = makeValidPublishPayload();
      obj.marks = [["CS101", 101, 100]];
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /must be null \(absent\) or an integer between 0 and 100/
      );
    });

    it("rejects score below 0 (e.g. -1)", () => {
      const obj = makeValidPublishPayload();
      obj.marks = [["CS101", -1, 100]];
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /must be null \(absent\) or an integer between 0 and 100/
      );
    });

    it("rejects a decimal score such as 1.5", () => {
      const rawDecimal = canonical(makeValidPublishPayload()).replace(
        '["CS101",95,100]',
        '["CS101",1.5,100]'
      );
      expect(() => parsePayload(rawDecimal, LEDGER_ID)).toThrow(
        /Decimals \(non-integers\) are not permitted/
      );
    });

    it("rejects duplicate subject codes in marks", () => {
      const obj = makeValidPublishPayload();
      obj.marks = [
        ["CS101", 90, 100],
        ["CS101", 95, 100],
      ];
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Duplicate subject code found in marks: "CS101"/
      );
    });

    it("rejects unsorted subject codes in marks", () => {
      const obj = makeValidPublishPayload();
      obj.marks = [
        ["MATH101", 90, 100],
        ["CS101", 95, 100],
      ];
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Subject codes must be sorted ascending/
      );
    });

    it("rejects blank reason on CORRECTION", () => {
      const obj = makeValidCorrectionPayload();
      obj.reason = "";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /CORRECTION payload must have a non-empty reason/
      );

      const objWhitespace = makeValidCorrectionPayload();
      objWhitespace.reason = "   ";
      expect(() => parsePayload(canonical(objWhitespace), LEDGER_ID)).toThrow(
        /CORRECTION payload must have a non-empty reason/
      );
    });

    it("rejects non-empty reason on PUBLISH", () => {
      const obj = makeValidPublishPayload();
      obj.reason = "Initial publish";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /PUBLISH payload must have reason set to ""/
      );
    });

    it("rejects non-null supersedes on PUBLISH", () => {
      const obj = makeValidPublishPayload();
      obj.supersedes = "a".repeat(64);
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /PUBLISH payload must have supersedes set to null/
      );
    });

    it("rejects invalid supersedes on CORRECTION", () => {
      const objNull = makeValidCorrectionPayload();
      objNull.supersedes = null;
      expect(() => parsePayload(canonical(objNull), LEDGER_ID)).toThrow(
        /CORRECTION payload must have supersedes set to exactly 64 lowercase hex characters/
      );

      const objShort = makeValidCorrectionPayload();
      objShort.supersedes = "a".repeat(63);
      expect(() => parsePayload(canonical(objShort), LEDGER_ID)).toThrow(
        /CORRECTION payload must have supersedes set to exactly 64 lowercase hex characters/
      );

      const objUppercase = makeValidCorrectionPayload();
      objUppercase.supersedes = "A".repeat(64);
      expect(() => parsePayload(canonical(objUppercase), LEDGER_ID)).toThrow(
        /CORRECTION payload must have supersedes set to exactly 64 lowercase hex characters/
      );
    });

    it("rejects extra fields", () => {
      const obj = { ...makeValidPublishPayload(), extraField: "not_allowed" };
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Payload has invalid number of fields. Expected 13, got 14/
      );
    });

    it("rejects missing fields", () => {
      const obj = makeValidPublishPayload();
      // @ts-expect-error testing missing field
      delete obj.salt;
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Payload has invalid number of fields. Expected 13, got 12/
      );
    });

    it("rejects roll with leading space", () => {
      const obj = makeValidPublishPayload();
      obj.roll = " 12500001";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Field "roll" must not have leading or trailing whitespace/
      );
    });

    it("rejects roll with trailing space", () => {
      const obj = makeValidPublishPayload();
      obj.roll = "12500001 ";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Field "roll" must not have leading or trailing whitespace/
      );
    });

    it("rejects name with trailing space", () => {
      const obj = makeValidPublishPayload();
      obj.name = "Alice Smith ";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Field "name" must not have leading or trailing whitespace/
      );
    });

    it("rejects subject code with leading space", () => {
      const obj = makeValidPublishPayload();
      obj.marks = [[" CS101", 90, 100]];
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Subject code " CS101" must not have leading or trailing whitespace/
      );
    });

    it("rejects createdAt with impossible date '2026-02-31T00:00:00.000Z'", () => {
      const obj = makeValidPublishPayload();
      obj.createdAt = "2026-02-31T00:00:00.000Z";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Invalid createdAt: date string does not round-trip/
      );
    });

    it("rejects createdAt timestamp without milliseconds", () => {
      const obj = makeValidPublishPayload();
      obj.createdAt = "2026-11-29T12:00:00Z";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Invalid createdAt: must be an ISO 8601 UTC string matching YYYY-MM-DDTHH:mm:ss.sssZ/
      );
    });

    it("rejects createdAt timestamp with a +05:30 offset", () => {
      const obj = makeValidPublishPayload();
      obj.createdAt = "2026-11-29T17:30:00.000+05:30";
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Invalid createdAt: must be an ISO 8601 UTC string matching YYYY-MM-DDTHH:mm:ss.sssZ/
      );
    });

    it("rejects invalid v !== 1", () => {
      const obj = makeValidPublishPayload();
      // @ts-expect-error testing invalid version
      obj.v = 2;
      const text = canonical(obj);
      expect(() => parsePayload(text, LEDGER_ID)).toThrow(
        /Invalid version: expected 1, got 2/
      );
    });

    it("rejects invalid entryId, resultRef, or salt (not 32 lowercase hex)", () => {
      const badEntryId = { ...makeValidPublishPayload(), entryId: "a".repeat(31) };
      expect(() => parsePayload(canonical(badEntryId), LEDGER_ID)).toThrow(
        /Invalid entryId/
      );

      const badResultRef = { ...makeValidPublishPayload(), resultRef: "Z".repeat(32) };
      expect(() => parsePayload(canonical(badResultRef), LEDGER_ID)).toThrow(
        /Invalid resultRef/
      );

      const badSalt = { ...makeValidPublishPayload(), salt: "123" };
      expect(() => parsePayload(canonical(badSalt), LEDGER_ID)).toThrow(
        /Invalid salt/
      );
    });

    it("rejects empty marks array and invalid max mark values", () => {
      const emptyMarks = { ...makeValidPublishPayload(), marks: [] };
      expect(() => parsePayload(canonical(emptyMarks), LEDGER_ID)).toThrow(
        /Field "marks" must be a non-empty array/
      );

      const zeroMax = makeValidPublishPayload();
      zeroMax.marks = [["CS101", 0, 0]];
      expect(() => parsePayload(canonical(zeroMax), LEDGER_ID)).toThrow(
        /Maximum mark for subject "CS101" must be an integer between 1 and 1000/
      );

      const overMax = makeValidPublishPayload();
      overMax.marks = [["CS101", 100, 1001]];
      expect(() => parsePayload(canonical(overMax), LEDGER_ID)).toThrow(
        /Maximum mark for subject "CS101" must be an integer between 1 and 1000/
      );
    });
  });
});
