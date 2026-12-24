import { test, expect } from "vitest";
import { projected } from "./links";
test("a shared identifier remains until its final occurrence in the selected file is covered", () => {
  const links = [{ category: "Email", evidence: { 0: [1, 2], 1: [0] } }];
  expect(projected(links, 0, [2])).toHaveLength(1);
  expect(projected(links, 0, [1, 2])).toHaveLength(0);
  expect(links[0].evidence[0]).toEqual([1, 2]);
});
