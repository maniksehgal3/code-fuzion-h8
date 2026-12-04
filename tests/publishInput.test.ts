import { describe, it, expect } from "vitest";
import { canonical } from "@/lib/canonical";
import { parsePayload } from "@/lib/payload";
import {
  buildPayloadText,
  randomHex32,
  type StudentInput,
} from "@/lib/publishInput";

describe("randomHex32", () => {
  it("returns 32 lowercase hex characters", () => {
    const hex = randomHex32();
    expect(hex).toMatch(/^[0-9a-f]{32}$/);
  });
});

describe("buildPayloadText", () => {
  const ledgerId = "lpu-demo-1";

  it("produces canonical JSON that passes parsePayload and sorts marks", () => {
    const student: StudentInput = {
      roll: " 12500001 ",
      name: " Alice Sharma ",
      exam: " MidSem2026 ",
      marks: [
        ["PH101", 88, 100],
        ["CS101", null, 100],
        ["MA101", 0, 100],
      ],
    };

    const text = buildPayloadText(ledgerId, student, randomHex32);
    const parsed = parsePayload(text, ledgerId);

    expect(text).toBe(canonical(parsed));
    expect(parsed.roll).toBe("12500001");
    expect(parsed.name).toBe("Alice Sharma");
    expect(parsed.exam).toBe("MidSem2026");
    expect(parsed.marks).toEqual([
      ["CS101", null, 100],
      ["MA101", 0, 100],
      ["PH101", 88, 100],
    ]);
  });

  it("generates distinct entryId, resultRef, and salt across calls", () => {
    const student: StudentInput = {
      roll: "12500002",
      name: "Bob",
      exam: "Final2026",
      marks: [["CS101", 95, 100]],
    };

    const p1 = parsePayload(buildPayloadText(ledgerId, student, randomHex32), ledgerId);
    const p2 = parsePayload(buildPayloadText(ledgerId, student, randomHex32), ledgerId);

    expect(p1.entryId).not.toBe(p2.entryId);
    expect(p1.resultRef).not.toBe(p2.resultRef);
    expect(p1.salt).not.toBe(p2.salt);
  });
});
