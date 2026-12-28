import { test, expect } from "vitest";
import { isJobError, messageOf } from "./errors";
test("a Job_Error object yields its message", () => {
  const e = {
    code: "decode",
    class: "input",
    message: "Image could not be decoded",
  };
  expect(isJobError(e)).toBe(true);
  expect(messageOf(e)).toBe("Image could not be decoded");
});
test("a string error is returned unchanged", () => {
  expect(messageOf("Export failed")).toBe("Export failed");
});
test("an Error instance falls back to String(e)", () => {
  const e = new Error("boom");
  expect(isJobError(e)).toBe(false);
  expect(messageOf(e)).toBe("Error: boom");
});
test("null, undefined and numbers fall back to String(e)", () => {
  expect(messageOf(null)).toBe("null");
  expect(messageOf(undefined)).toBe("undefined");
  expect(messageOf(42)).toBe("42");
});
test("an object lacking message falls back to String(e)", () => {
  const e = { code: "io", class: "system" };
  expect(isJobError(e)).toBe(false);
  expect(messageOf(e)).toBe("[object Object]");
});
