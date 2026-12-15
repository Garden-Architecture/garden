import React from "react";
import { afterEach, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { GardenExplorer, type GardenRuntimeReader, type GardenReference } from "../src/garden/explorer";

afterEach(cleanup);
const ref = (id: string): GardenReference => ({ tenant: "synthetic", ledger: "product", id });
it("acquires branches and selected details only when requested", async () => {
  const children = vi.fn(async (root: GardenReference) => ({ state: "fresh" as const, value: { root, position: 3, complete: true, children: [{ reference: ref("work"), title: "Work item", hasChildren: false }] } }));
  const detail = vi.fn(async (reference: GardenReference) => ({ state: "fresh" as const, value: { reference, position: 3, title: "Work item", status: "planned", description: "Scoped description" } }));
  const runtime: GardenRuntimeReader = { children, detail };
  const user = userEvent.setup();
  render(<GardenExplorer root={{ reference: ref("root"), title: "Product", hasChildren: true }} runtime={runtime}/>);
  expect(children).not.toHaveBeenCalled(); expect(detail).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Expand Product" }));
  await user.click(await screen.findByRole("button", { name: "Work item" }));
  expect(await screen.findByText("Scoped description")).toBeTruthy();
  expect(screen.getByText("Status: planned")).toBeTruthy();
  expect(children).toHaveBeenCalledTimes(1); expect(detail).toHaveBeenCalledTimes(1);
});
it("withholds the previous detail when access becomes restricted", async () => {
  const detail = vi.fn().mockResolvedValueOnce({ state: "fresh", value: { reference: ref("root"), position: 2, title: "Secret" } }).mockResolvedValueOnce({ state: "restricted" });
  const runtime: GardenRuntimeReader = { children: async () => ({ state: "unavailable" }), detail };
  const user = userEvent.setup(); render(<GardenExplorer root={{ reference: ref("root"), title: "Product", hasChildren: false }} runtime={runtime}/>);
  await user.click(screen.getByRole("button", { name: "Product" })); expect(await screen.findByText("Secret")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Product" })); expect(await screen.findByText("restricted")).toBeTruthy(); expect(screen.queryByText("Secret")).toBeNull();
});
