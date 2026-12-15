import React from "react";
import { it, expect, vi, afterEach } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
const mocks = vi.hoisted(() => ({
  open: vi.fn().mockResolvedValue(undefined),
  select: vi.fn().mockResolvedValue(undefined),
  close: vi.fn().mockResolvedValue(undefined),
  save: vi.fn().mockResolvedValue(undefined),
  load: vi.fn().mockResolvedValue(null),
  navigate: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("../src/runtime", () => ({
  native: true,
  runtime: {
    ...mocks,
    resize: vi.fn().mockResolvedValue(undefined),
    subscribe: vi.fn().mockResolvedValue(() => {}),
    action: vi.fn().mockResolvedValue(undefined),
  },
  storage: {
    load: mocks.load,
    save: mocks.save,
    applications: vi.fn().mockResolvedValue([]),
  },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => {}),
}));
import { Browser } from "../src/main";
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
it("opens real adapter views for independent website and application tabs, then cleans up", async () => {
  const user = userEvent.setup();
  render(<Browser />);
  await user.type(
    await screen.findByLabelText("New tab address or search"),
    "https://example.com",
  );
  await user.click(screen.getByRole("button", { name: "Go →" }));
  await waitFor(() =>
    expect(mocks.open).toHaveBeenCalledWith(
      expect.stringMatching(/^tab-/),
      "https://example.com/",
      false,
    ),
  );
  const website = mocks.open.mock.calls[0][0];
  await user.click(screen.getByRole("button", { name: "New tab" }));
  await user.click(
    screen.getByRole("button", { name: /Garden Studio Independent/ }),
  );
  await waitFor(() =>
    expect(mocks.open).toHaveBeenCalledWith(
      expect.stringMatching(/^tab-/),
      "garden-demo",
      true,
    ),
  );
  const app = mocks.open.mock.calls.at(-1)![0];
  expect(app).not.toBe(website);
  await user.click(screen.getByRole("button", { name: "Close Garden Studio" }));
  expect(mocks.close).toHaveBeenCalledWith(app);
  expect(screen.getAllByRole("tab")).toHaveLength(2);
});
it("restores ordered eligible tabs through independent native views", async () => {
  mocks.load.mockResolvedValueOnce({
    version: 1,
    tabs: [
      {
        id: "tab-restored",
        kind: "web",
        url: "https://example.org/",
        title: "Website",
      },
      {
        id: "tab-app",
        kind: "app",
        url: "garden-demo",
        appId: "org.garden.studio-demo",
        title: "Garden Studio",
      },
    ],
    active: "tab-app",
    search: "https://duckduckgo.com/?q={query}",
  });
  render(<Browser />);
  await waitFor(() => expect(mocks.open).toHaveBeenCalledTimes(2));
  expect(
    screen.getAllByRole("tab").map((e) => e.getAttribute("aria-selected")),
  ).toEqual(["false", "true"]);
  expect(mocks.select).toHaveBeenCalledWith("tab-app");
});

it("supports keyboard new/close, tab switching and reordering", async () => {
  const user = userEvent.setup();
  render(<Browser />);
  await screen.findByLabelText("New tab address or search");
  await user.keyboard("{Meta>}t{/Meta}");
  expect(screen.getAllByRole("tab")).toHaveLength(2);
  const before = screen.getAllByRole("tab").map((e) => e.id);
  const active = screen.getAllByRole("tab")[1];
  active.focus();
  await user.keyboard("{Alt>}{ArrowLeft}{/Alt}");
  expect(screen.getAllByRole("tab").map((e) => e.id)).toEqual([
    before[1],
    before[0],
  ]);
  await user.keyboard("{Meta>}w{/Meta}");
  expect(screen.getAllByRole("tab")).toHaveLength(1);
});
it("opens and restores Garden Explorer as a Browser tab without a native webview", async () => {
  const user = userEvent.setup();
  const view = render(<Browser />);
  await user.click(await screen.findByRole("button", { name: /Garden Explorer Explore Product knowledge/ }));
  expect(screen.getByRole("tab", { name: /Garden Explorer/ }).getAttribute("aria-selected")).toBe("true");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(mocks.open).not.toHaveBeenCalled();
  await waitFor(() => expect(mocks.save).toHaveBeenCalled());
  const saved = mocks.save.mock.calls.at(-1)![0];
  expect(saved.tabs.some((tab: { kind: string }) => tab.kind === "garden")).toBe(true);
  view.unmount();
  mocks.load.mockResolvedValueOnce(saved);
  render(<Browser />);
  expect(await screen.findByRole("tab", { name: /Garden Explorer/ })).toBeTruthy();
  expect(mocks.open).not.toHaveBeenCalled();
});
