import { expect, it } from "vitest";
import { categoryFor } from "../src/garden/categories";

it("uses deterministic subjects and an explicit fallback without positional colour", () => {
  expect(categoryFor("Recover interrupted work")).toEqual(categoryFor("Recover interrupted work"));
  expect(categoryFor("Maintain a working context").name).toBe("Context");
  expect(categoryFor("Unrelated subject").name).toBe("Unclassified");
  expect(categoryFor("Unrelated subject", categoryFor("Runtime Store")).name).toBe("Runtime");
});
