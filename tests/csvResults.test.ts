import { describe, it, expect } from "vitest";
import { parseResultsCsv } from "@/lib/csvResults";

describe("parseResultsCsv", () => {
  it("parses a valid CSV with numeric scores, 0, ABS, and quoted commas", () => {
    const csv = [
      "roll,name,exam,CS101/100,MA101/50",
      '12500001,"Sharma, Alice",Final2026,0,abs',
      "12500002,Bob Verma,Final2026,95,ABS",
    ].join("\n");

    const { students, errors } = parseResultsCsv(csv);

    expect(errors).toEqual([]);
    expect(students).toEqual([
      {
        roll: "12500001",
        name: "Sharma, Alice",
        exam: "Final2026",
        marks: [
          ["CS101", 0, 100],
          ["MA101", null, 50],
        ],
      },
      {
        roll: "12500002",
        name: "Bob Verma",
        exam: "Final2026",
        marks: [
          ["CS101", 95, 100],
          ["MA101", null, 50],
        ],
      },
    ]);
  });

  it("skips extra blank lines", () => {
    const csv = [
      "roll,name,exam,CS101/100",
      "",
      "12500001,Alice,Final2026,80",
      "   ,  ,   ,   ",
      "12500002,Bob,Final2026,90",
      "",
    ].join("\n");

    const { students, errors } = parseResultsCsv(csv);
    expect(errors).toEqual([]);
    expect(students).toHaveLength(2);
  });

  it("rejects an empty file", () => {
    const { students, errors } = parseResultsCsv("   \n  ");
    expect(students).toEqual([]);
    expect(errors.length).toBeGreaterThan(0);
  });

  it("rejects a blank score cell and returns empty students", () => {
    const csv = [
      "roll,name,exam,CS101/100",
      "12500001,Alice,Final2026,",
    ].join("\n");

    const { students, errors } = parseResultsCsv(csv);
    expect(students).toEqual([]);
    expect(errors.some((e) => e.includes("Row 1") && e.includes("CS101/100"))).toBe(true);
  });

  it("rejects a subject header without /MAX", () => {
    const csv = [
      "roll,name,exam,CS101",
      "12500001,Alice,Final2026,80",
    ].join("\n");

    const { students, errors } = parseResultsCsv(csv);
    expect(students).toEqual([]);
    expect(errors.some((e) => e.includes("CS101"))).toBe(true);
  });

  it("rejects MAX 0 and MAX 1001", () => {
    const csv0 = [
      "roll,name,exam,CS101/0",
      "12500001,Alice,Final2026,0",
    ].join("\n");
    const r0 = parseResultsCsv(csv0);
    expect(r0.students).toEqual([]);
    expect(r0.errors.length).toBeGreaterThan(0);

    const csv1001 = [
      "roll,name,exam,CS101/1001",
      "12500001,Alice,Final2026,100",
    ].join("\n");
    const r1001 = parseResultsCsv(csv1001);
    expect(r1001.students).toEqual([]);
    expect(r1001.errors.length).toBeGreaterThan(0);
  });

  it("rejects a score above MAX", () => {
    const csv = [
      "roll,name,exam,CS101/100",
      "12500001,Alice,Final2026,101",
    ].join("\n");

    const { students, errors } = parseResultsCsv(csv);
    expect(students).toEqual([]);
    expect(errors.some((e) => e.includes("Row 1") && e.includes("CS101/100"))).toBe(true);
  });

  it("rejects duplicate roll+exam pairs inside the file", () => {
    const csv = [
      "roll,name,exam,CS101/100",
      "12500001,Alice,Final2026,80",
      "12500001,Alice,Final2026,85",
    ].join("\n");

    const { students, errors } = parseResultsCsv(csv);
    expect(students).toEqual([]);
    expect(errors.some((e) => e.includes("Row 2") && e.toLowerCase().includes("duplicate"))).toBe(true);
  });

  it("rejects duplicate subject headers", () => {
    const csv = [
      "roll,name,exam,CS101/100,CS101/100",
      "12500001,Alice,Final2026,80,85",
    ].join("\n");

    const { students, errors } = parseResultsCsv(csv);
    expect(students).toEqual([]);
    expect(errors.some((e) => e.toLowerCase().includes("duplicate") && e.includes("CS101"))).toBe(true);
  });
});
