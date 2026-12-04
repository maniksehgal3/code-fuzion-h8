import { describe, it, expect } from "vitest";
import { isAdminPasswordValid } from "@/lib/adminAuth";

describe("isAdminPasswordValid", () => {
  it("returns true when given matches expected", () => {
    expect(isAdminPasswordValid("correct-horse-battery", "correct-horse-battery")).toBe(true);
  });

  it("returns false when given does not match expected", () => {
    expect(isAdminPasswordValid("wrong-password", "correct-horse-battery")).toBe(false);
  });

  it("returns false when given is empty", () => {
    expect(isAdminPasswordValid("", "secret")).toBe(false);
  });

  it("returns false when expected is empty", () => {
    expect(isAdminPasswordValid("secret", "")).toBe(false);
  });

  it("returns false when given is null", () => {
    expect(isAdminPasswordValid(null, "secret")).toBe(false);
  });

  it("returns false when expected is undefined", () => {
    expect(isAdminPasswordValid("secret", undefined)).toBe(false);
  });

  it("returns false when lengths differ", () => {
    expect(isAdminPasswordValid("short", "much-longer-secret-value")).toBe(false);
  });
});
