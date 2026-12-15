import React from "react";
import { it, expect, afterEach, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Demo } from "../apps/demo/src/main";
beforeEach(() => {
  const data = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => data.get(key) || null,
    setItem: (key: string, value: string) => data.set(key, value),
    removeItem: (key: string) => data.delete(key),
    clear: () => data.clear(),
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
it("separates Session and Arrangement without losing committed or draft fader state and timeline position", async () => {
  const user = userEvent.setup();
  render(<Demo />);
  expect(screen.getByRole("tabpanel", { name: "Session" })).toBeDefined();
  expect(screen.queryByRole("complementary", { name: "Inspector" })).toBeNull();
  const slider = screen.getByRole("slider", { name: "Explore level" });
  fireEvent.change(slider, { target: { value: "70" } });
  fireEvent.pointerUp(slider);
  fireEvent.blur(slider);
  await user.click(screen.getByRole("tab", { name: "Arrangement" }));
  expect(screen.queryByRole("slider", { name: "Explore level" })).toBeNull();
  fireEvent.change(screen.getByRole("slider", { name: "Playhead" }), {
    target: { value: "68" },
  });
  await user.click(screen.getByRole("tab", { name: "Session" }));
  expect(
    (screen.getByRole("slider", { name: "Explore level" }) as HTMLInputElement)
      .value,
  ).toBe("70");
  fireEvent.change(screen.getByRole("slider", { name: "Explore level" }), {
    target: { value: "75" },
  });
  // Switching without a focus/commit gesture must retain the internal draft too.
  fireEvent.click(screen.getByRole("tab", { name: "Arrangement" }));
  fireEvent.click(screen.getByRole("tab", { name: "Session" }));
  expect(
    (screen.getByRole("slider", { name: "Explore level" }) as HTMLInputElement)
      .value,
  ).toBe("75");
  await user.click(screen.getByRole("tab", { name: "Arrangement" }));
  expect(
    (screen.getByRole("slider", { name: "Playhead" }) as HTMLInputElement)
      .value,
  ).toBe("68");
});
it("slot instances select the same identity, inspect appearances and preserve editor drafts", async () => {
  const user = userEvent.setup();
  render(<Demo />);
  await user.click(
    screen.getByRole("button", { name: "Select Aerial study in Develop" }),
  );
  await user.click(
    screen.getByRole("button", { name: "Inspector", exact: true } as any),
  );
  expect(
    screen.getByText("Stable reference").nextElementSibling?.textContent,
  ).toBe("aerial");
  expect(screen.getByText("Appearances").nextElementSibling?.textContent).toBe(
    "Explore, Develop",
  );
  await user.dblClick(
    screen.getByRole("button", { name: "Select Aerial study in Explore" }),
  );
  expect(screen.getByRole("dialog").getAttribute("aria-modal")).toBeNull();
  await user.type(screen.getByLabelText("Studio note"), " retained");
  await user.click(screen.getByRole("button", { name: "Close tool" }));
  await user.click(
    screen.getByRole("button", { name: "Inspect in modal editor" }),
  );
  expect(screen.getByRole("dialog").getAttribute("aria-modal")).toBe("true");
  expect(
    (screen.getByLabelText("Studio note") as HTMLTextAreaElement).value,
  ).toContain("retained");
});
it("adds shared references with the keyboard alternative and keeps reference/auth fixtures", async () => {
  const user = userEvent.setup();
  render(<Demo />);
  await user.click(
    screen.getByRole("button", { name: "Share", exact: true } as any),
  );
  await user.click(
    screen.getByRole("button", {
      name: "Add Aerial study to selected channel",
    }),
  );
  await user.click(
    screen.getByRole("button", { name: "Inspector", exact: true } as any),
  );
  expect(screen.getByText("Appearances").nextElementSibling?.textContent).toBe(
    "Explore, Develop, Share",
  );
  await user.click(screen.getByText("References · 0"));
  await user.type(screen.getByLabelText("Reference title"), "Example");
  await user.type(
    screen.getByLabelText("Reference URL"),
    "https://example.com",
  );
  await user.click(screen.getByRole("button", { name: "Add reference" }));
  expect(screen.getByText("Example")).toBeDefined();
  await user.click(screen.getByText("Simulated Garden contract"));
  await user.selectOptions(
    screen.getByLabelText("Simulated service response"),
    "denied",
  );
  await user.click(screen.getByRole("button", { name: "Exercise contract" }));
  expect(
    screen.getByText("SIMULATED denied · Protected operation did not run."),
  ).toBeDefined();
});

it("persists committed faders, channel arrangement and panel sizes on reopening without saving drafts", () => {
  const { unmount } = render(<Demo />);
  const slider = screen.getByRole("slider", { name: "Explore level" });
  fireEvent.change(slider, { target: { value: "78" } });
  fireEvent.pointerUp(slider);
  fireEvent.blur(slider);
  fireEvent.keyDown(screen.getByRole("separator", { name: "Library width" }), {
    key: "ArrowRight",
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Inspector", exact: true } as any),
  );
  fireEvent.keyDown(
    screen.getByRole("separator", { name: "Inspector width" }),
    { key: "ArrowLeft" },
  );
  fireEvent.change(slider, { target: { value: "90" } });
  unmount();
  render(<Demo />);
  expect(
    (screen.getByRole("slider", { name: "Explore level" }) as HTMLInputElement)
      .value,
  ).toBe("78");
  expect(
    screen
      .getByRole("separator", { name: "Library width" })
      .getAttribute("aria-valuenow"),
  ).toBe("230");
  fireEvent.click(
    screen.getByRole("button", { name: "Inspector", exact: true } as any),
  );
  expect(
    screen
      .getByRole("separator", { name: "Inspector width" })
      .getAttribute("aria-valuenow"),
  ).toBe("274");
  fireEvent.click(
    screen.getByRole("button", { name: "Detail", exact: true } as any),
  );
  expect(
    screen
      .getByRole("separator", { name: "Detail height" })
      .getAttribute("aria-orientation"),
  ).toBe("horizontal");
  expect(screen.queryByLabelText("Library panel width")).toBeNull();
  expect(screen.queryByRole("spinbutton")).toBeNull();
});
