import React from "react";
import { it, expect, vi, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import { Splitter } from "@garden/ui";
afterEach(cleanup);
it("supports bounded keyboard resizing, precise modifiers and double-click reset", () => {
  const change = vi.fn();
  render(
    <Splitter
      label="Library width"
      orientation="vertical"
      value={220}
      min={160}
      max={360}
      defaultValue={220}
      onChange={change}
    />,
  );
  const separator = screen.getByRole("separator", { name: "Library width" });
  expect(separator.getAttribute("aria-orientation")).toBe("vertical");
  expect(separator.getAttribute("aria-valuenow")).toBe("220");
  fireEvent.keyDown(separator, { key: "ArrowRight" });
  expect(change).toHaveBeenLastCalledWith(230);
  fireEvent.keyDown(separator, { key: "ArrowLeft", shiftKey: true });
  expect(change).toHaveBeenLastCalledWith(219);
  fireEvent.keyDown(separator, { key: "End" });
  expect(change).toHaveBeenLastCalledWith(360);
  fireEvent.doubleClick(separator);
  expect(change).toHaveBeenLastCalledWith(220);
});
it("captures the resize gesture, clamps pointer movement and cleans up cancelled drags", () => {
  const change = vi.fn();
  render(
    <Splitter
      label="Inspector width"
      orientation="vertical"
      value={264}
      min={180}
      max={420}
      defaultValue={264}
      reverse
      onChange={change}
    />,
  );
  const separator = screen.getByRole("separator");
  const pointer = (type: string, x: number) => {
    const e = new MouseEvent(type, { bubbles: true, clientX: x, button: 0 });
    Object.defineProperty(e, "pointerId", { value: 1 });
    fireEvent(separator, e);
  };
  pointer("pointerdown", 800);
  pointer("pointermove", 740);
  expect(change).toHaveBeenLastCalledWith(324);
  expect(document.body.style.userSelect).toBe("none");
  pointer("pointermove", 0);
  expect(change).toHaveBeenLastCalledWith(420);
  pointer("pointercancel", 0);
  expect(document.body.style.userSelect).toBe("");
  const count = change.mock.calls.length;
  pointer("pointermove", 790);
  expect(change).toHaveBeenCalledTimes(count);
});
it("uses vertical movement for a bottom panel and resets within current constraints", () => {
  const change = vi.fn();
  render(
    <Splitter
      label="Detail height"
      orientation="horizontal"
      value={180}
      min={100}
      max={150}
      defaultValue={180}
      reverse
      onChange={change}
    />,
  );
  const separator = screen.getByRole("separator");
  fireEvent.keyDown(separator, { key: "ArrowUp" });
  expect(change).toHaveBeenLastCalledWith(150);
  fireEvent.doubleClick(separator);
  expect(change).toHaveBeenLastCalledWith(150);
});
