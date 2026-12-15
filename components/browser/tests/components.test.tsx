import React from "react";
import { it, expect, vi, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  Library,
  Channels,
  Fader,
  Timeline,
  ToolWindow,
  ReferenceInput,
} from "@garden/ui";
afterEach(cleanup);
const items = [
  { id: "one", title: "One", description: "First", tag: "Audio" },
  { id: "two", title: "Two", tag: "Visual" },
];
it("filters the library and supplies a keyboard alternative to drag", async () => {
  const user = userEvent.setup(),
    add = vi.fn();
  render(<Library items={items} onSelect={() => {}} onAdd={add} />);
  await user.type(screen.getByRole("searchbox"), "One");
  expect(screen.queryByText("Two")).toBeNull();
  await user.click(
    screen.getByRole("button", { name: "Add One to selected channel" }),
  );
  expect(add).toHaveBeenCalledWith("one");
});
it("channels emit relationships and render one identity in two places", async () => {
  const intent = vi.fn();
  render(
    <Channels
      channels={[
        { id: "a", title: "A", itemIds: ["one"], value: 10 },
        { id: "b", title: "B", itemIds: ["one"], value: 20 },
      ]}
      items={items}
      selected="a"
      onSelect={() => {}}
      onIntent={intent}
      onValue={() => {}}
    />,
  );
  expect(screen.getAllByText("One")).toHaveLength(2);
  fireEvent.click(screen.getByLabelText("one in A slot actions"));
  fireEvent.click(
    await screen.findByRole("button", { name: "Remove one from A" }),
  );
  expect(intent).toHaveBeenCalledWith({
    type: "detach",
    channelId: "a",
    itemId: "one",
  });
});
it("fader separates drafts and explicit keyboard commits", () => {
  const commit = vi.fn(),
    draft = vi.fn();
  render(<Fader label="Level" value={30} onDraft={draft} onCommit={commit} />);
  const slider = screen.getByRole("slider");
  fireEvent.change(slider, { target: { value: "55" } });
  expect(draft).toHaveBeenCalledWith(55);
  expect(commit).not.toHaveBeenCalled();
  fireEvent.keyUp(slider, { key: "ArrowRight" });
  expect(commit).toHaveBeenCalledWith(55);
});
it("timeline changes time, expands tracks and emits selected event identity", () => {
  const time = vi.fn(),
    select = vi.fn();
  render(
    <Timeline
      tracks={[
        {
          id: "g",
          title: "Group",
          children: [
            {
              id: "t",
              title: "Lane",
              events: [
                {
                  id: "e",
                  title: "Event",
                  start: 10,
                  end: 20,
                  state: "planned",
                },
              ],
            },
          ],
        },
      ]}
      time={0}
      onTime={time}
      onSelect={select}
    />,
  );
  fireEvent.change(screen.getByLabelText("Playhead"), {
    target: { value: "40" },
  });
  expect(time).toHaveBeenCalledWith(40);
  fireEvent.click(
    screen.getByRole("button", { name: "Event, planned, 10 to 20" }),
  );
  expect(select).toHaveBeenCalledWith("e");
  fireEvent.click(screen.getByRole("button", { name: "Expand Group" }));
  expect(screen.queryByText("Lane")).toBeNull();
});
it("tool closes on Escape and preserves underlying component state", () => {
  const close = vi.fn(),
    lifecycle = vi.fn();
  const { unmount } = render(
    <ToolWindow
      tool={{
        id: "t",
        title: "Editor",
        context: {},
        modal: true,
        onLifecycle: lifecycle,
      }}
      onClose={close}
    >
      <input aria-label="Draft" defaultValue="Kept" />
    </ToolWindow>,
  );
  expect(screen.getByRole("dialog").getAttribute("aria-modal")).toBe("true");
  fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
  expect(close).toHaveBeenCalled();
  unmount();
  expect(lifecycle).toHaveBeenCalledWith("close");
});
it("reference input emits file intent without uploading", () => {
  const intent = vi.fn();
  render(<ReferenceInput onIntent={intent} />);
  const file = new File(["sample"], "sample.txt", { type: "text/plain" });
  fireEvent.change(screen.getByLabelText("Select a file reference"), {
    target: { files: [file] },
  });
  expect(intent.mock.calls[0][0].file).toBe(file);
});

it("commits once across pointer/key release and subsequent blur, with a read-only instrument display", () => {
  const commit = vi.fn();
  render(
    <Fader
      label="Vertical level"
      value={30}
      orientation="vertical"
      step={5}
      onCommit={commit}
    />,
  );
  const range = screen.getByRole("slider");
  expect(range.getAttribute("aria-orientation")).toBe("vertical");
  fireEvent.change(range, { target: { value: "55" } });
  fireEvent.pointerUp(range);
  fireEvent.blur(range);
  expect(commit.mock.calls).toEqual([[55]]);
  fireEvent.keyDown(range, { key: "End" });
  fireEvent.keyUp(range, { key: "End" });
  fireEvent.blur(range);
  expect(commit.mock.calls).toEqual([[55], [100]]);
  expect(screen.queryByRole("spinbutton")).toBeNull();
  expect(screen.getByLabelText("Vertical level readout").textContent).toBe(
    "100",
  );
});
