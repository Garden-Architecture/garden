import { describe, it, expect } from "vitest";
import {
  destination,
  safeReopen,
  snapshot,
  restore,
  validateApplication,
  newTab,
} from "../src/model";
describe("navigation boundary", () => {
  it("distinguishes addresses and search terms", () => {
    expect(destination("example.com/path")).toBe("https://example.com/path");
    expect(destination("localhost:9000")).toBe("http://localhost:9000/");
    expect(destination("a garden")).toBe(
      "https://duckduckgo.com/?q=a%20garden",
    );
    expect(destination("https://example.org?q=x")).toBe(
      "https://example.org/?q=x",
    );
  });
  it.each([
    "javascript:alert(1)",
    "file:///etc/passwd",
    "tauri://localhost",
    "data:text/html,test",
    "https://user:secret@example.com",
  ])("rejects dangerous address %s", (u) =>
    expect(() => destination(u)).toThrow(),
  );
  it("supports an explicitly configured search provider", () =>
    expect(
      destination("green spaces", "https://www.google.com/search?q={query}"),
    ).toBe("https://www.google.com/search?q=green%20spaces"));
});
describe("local restoration", () => {
  it("removes query credentials and fragments and page titles from disk snapshots", () => {
    const t = {
      ...newTab(),
      kind: "web" as const,
      url: "https://example.com/path?token=secret#private",
      title: "Private information",
    };
    const s = snapshot([t], t.id, "https://duckduckgo.com/?q={query}");
    expect(JSON.stringify(s)).not.toMatch(/secret|private|Private information/);
    expect(s.tabs[0].url).toBe("https://example.com/path");
    expect(restore(s).active).toBe(t.id);
  });
  it("rejects credentials, privileged protocols and corrupt states", () => {
    expect(safeReopen("https://user:password@example.com")).toBe("");
    expect(safeReopen("file:///secret")).toBe("");
    expect(restore({ tabs: "bad" }).tabs).toHaveLength(1);
  });
  it("preserves independent order and falls back from missing active tab", () => {
    const a = newTab(),
      b = newTab();
    const s = restore(
      snapshot([b, a], "missing", "https://duckduckgo.com/?q={query}"),
    );
    expect(s.tabs.map((t) => t.id)).toEqual([b.id, a.id]);
    expect(s.active).toBe(b.id);
  });
});
it("application registration is explicit and does not grant native permissions", () => {
  const a = {
    id: "test.app",
    name: "Example",
    icon: "◇",
    launchTarget: "http://localhost:8000",
    integrations: ["tools"],
  };
  expect(validateApplication(a)).toEqual(a);
  expect(() =>
    validateApplication({ ...a, launchTarget: "http://example.com" }),
  ).toThrow();
  expect(() =>
    validateApplication({ ...a, integrations: ["native"] }),
  ).toThrow();
});
