import { describe, it, expect } from "vitest";
import { canonical } from "@/lib/canonical";

describe("canonical JSON serialization", () => {
  it("ensures object key order does not matter", () => {
    const obj1 = { b: 1, a: 2 };
    const obj2 = { a: 2, b: 1 };
    expect(canonical(obj1)).toBe('{"a":2,"b":1}');
    expect(canonical(obj1)).toBe(canonical(obj2));
  });

  it("ensures array order does matter", () => {
    const arr1 = [1, 2];
    const arr2 = [2, 1];
    expect(canonical(arr1)).toBe("[1,2]");
    expect(canonical(arr2)).toBe("[2,1]");
    expect(canonical(arr1)).not.toBe(canonical(arr2));
  });

  it("handles recursively nested objects and arrays", () => {
    const input = {
      z: { beta: [3, 2, 1], alpha: { d: 4, c: 3 } },
      y: [{ k2: "v2", k1: "v1" }],
    };
    const expected = '{"y":[{"k1":"v1","k2":"v2"}],"z":{"alpha":{"c":3,"d":4},"beta":[3,2,1]}}';
    expect(canonical(input)).toBe(expected);
  });

  it("handles NFC equivalence for string values and object keys", () => {
    // e + combining acute accent (\u0301) vs precomposed é (\u00e9)
    const decomposedStr = "e\u0301";
    const precomposedStr = "\u00e9";

    expect(canonical(decomposedStr)).toBe(canonical(precomposedStr));
    expect(canonical({ [decomposedStr]: 1 })).toBe(canonical({ [precomposedStr]: 1 }));
  });

  it("throws when two object keys collide after NFC normalisation", () => {
    const collidingObj = {
      "e\u0301": 1,
      "\u00e9": 2,
    };
    expect(() => canonical(collidingObj)).toThrow(/Duplicate object key after NFC normalisation/);
  });

  it("accepts null and does not confuse 0 with null", () => {
    expect(canonical(null)).toBe("null");
    expect(canonical(0)).toBe("0");
    expect(canonical(-0)).toBe("0");
    expect(canonical(null)).not.toBe(canonical(0));

    const obj = { zero: 0, empty: null };
    expect(canonical(obj)).toBe('{"empty":null,"zero":0}');
  });

  it("accepts booleans and safe integers", () => {
    expect(canonical(true)).toBe("true");
    expect(canonical(false)).toBe("false");
    expect(canonical(42)).toBe("42");
    expect(canonical(-100)).toBe("-100");
    expect(canonical(Number.MAX_SAFE_INTEGER)).toBe(String(Number.MAX_SAFE_INTEGER));
    expect(canonical(Number.MIN_SAFE_INTEGER)).toBe(String(Number.MIN_SAFE_INTEGER));
  });

  it("accepts shared non-circular references along separate paths", () => {
    const shared = { name: "shared-item", count: 5 };
    const root = {
      left: shared,
      right: shared,
    };
    const expected = '{"left":{"count":5,"name":"shared-item"},"right":{"count":5,"name":"shared-item"}}';
    expect(canonical(root)).toBe(expected);
  });

  it("throws on circular references in objects and arrays", () => {
    const cyclicObj: Record<string, unknown> = { a: 1 };
    cyclicObj.self = cyclicObj;
    expect(() => canonical(cyclicObj)).toThrow(/Circular reference detected/);

    const cyclicArr: unknown[] = [1, 2];
    cyclicArr.push(cyclicArr);
    expect(() => canonical(cyclicArr)).toThrow(/Circular reference detected/);
  });

  it("throws when sparse array holes are present", () => {
    // Array with empty slots: [1, <empty>, 2]
    // eslint-disable-next-line no-sparse-arrays
    const sparseArr = [1, , 2];
    expect(() => canonical(sparseArr)).toThrow(/Undefined values are not permitted/);
  });

  it("throws when an object has symbol keys", () => {
    const sym = Symbol("test");
    const objWithSym = { [sym]: "value", regular: 123 };
    expect(() => canonical(objWithSym)).toThrow(/Symbol keys are not permitted/);
  });

  describe("rejects unsupported types", () => {
    it("throws on undefined", () => {
      expect(() => canonical(undefined)).toThrow(/Undefined values are not permitted/);
      expect(() => canonical({ val: undefined })).toThrow(/Undefined values are not permitted/);
    });

    it("throws on NaN", () => {
      expect(() => canonical(NaN)).toThrow(/NaN is not permitted/);
      expect(() => canonical([NaN])).toThrow(/NaN is not permitted/);
    });

    it("throws on Infinity and -Infinity", () => {
      expect(() => canonical(Infinity)).toThrow(/Infinity is not permitted/);
      expect(() => canonical(-Infinity)).toThrow(/Infinity is not permitted/);
    });

    it("throws on decimals (non-integers)", () => {
      expect(() => canonical(1.5)).toThrow(/Decimals \(non-integers\) are not permitted/);
      expect(() => canonical(-0.01)).toThrow(/Decimals \(non-integers\) are not permitted/);
      expect(() => canonical({ score: 98.6 })).toThrow(/Decimals \(non-integers\) are not permitted/);
    });

    it("throws on unsafe integers", () => {
      expect(() => canonical(Number.MAX_SAFE_INTEGER + 1)).toThrow(/Unsafe integers are not permitted/);
      expect(() => canonical(Number.MIN_SAFE_INTEGER - 1)).toThrow(/Unsafe integers are not permitted/);
    });

    it("throws on BigInt", () => {
      expect(() => canonical(BigInt(100))).toThrow(/BigInt values are not permitted/);
    });

    it("throws on Symbol values", () => {
      expect(() => canonical(Symbol("test"))).toThrow(/Symbol values are not permitted/);
    });

    it("throws on functions", () => {
      expect(() => canonical(() => {})).toThrow(/Function values are not permitted/);
    });

    it("throws on Date instances", () => {
      expect(() => canonical(new Date())).toThrow(/Date instances are not permitted/);
    });

    it("throws on Map instances", () => {
      expect(() => canonical(new Map())).toThrow(/Map instances are not permitted/);
    });

    it("throws on Set instances", () => {
      expect(() => canonical(new Set())).toThrow(/Set instances are not permitted/);
    });

    it("throws on custom class instances", () => {
      class StudentRecord {
        id = 1;
      }
      expect(() => canonical(new StudentRecord())).toThrow(/Class instances and non-plain objects are not permitted/);
    });
  });

  it("verifies fixed known-answer test (KAT)", () => {
    const record = {
      studentId: "STU-001",
      scores: [85, 92, 78],
      passed: true,
      notes: null,
      metadata: {
        semester: 1,
        department: "CS",
      },
    };

    const expected =
      '{"metadata":{"department":"CS","semester":1},"notes":null,"passed":true,"scores":[85,92,78],"studentId":"STU-001"}';

    expect(canonical(record)).toBe(expected);
  });
});
