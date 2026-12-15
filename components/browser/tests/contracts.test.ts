import { it, expect, vi } from "vitest";
import { createGardenConnection } from "../packages/ui/src/contracts";
const context = {
  gardenId: "fixture",
  applicationId: "test.app",
  viewId: "one",
  origin: "https://app.example",
};
it("rejects cross-origin and out-of-bound API calls before using the network", async () => {
  const fetcher = vi.fn();
  const c = createGardenConnection(
    context,
    "https://app.example/api/",
    fetcher,
  );
  expect((await c.request("https://evil.test/api/")).state).toBe("denied");
  expect((await c.request("/secrets")).state).toBe("denied");
  expect(fetcher).not.toHaveBeenCalled();
  expect(() =>
    createGardenConnection(context, "https://evil.test/api/"),
  ).toThrow();
});
it.each([
  [401, "not-authenticated"],
  [403, "denied"],
  [409, "needs-decision"],
  [428, "needs-decision"],
  [410, "revoked"],
  [503, "unavailable"],
])(
  "conveys service outcome %s without inventing success",
  async (status, state) => {
    const c = createGardenConnection(
      context,
      "https://app.example/api/",
      vi.fn().mockResolvedValue({ status, ok: false }),
    );
    expect((await c.request("items")).state).toBe(state);
  },
);
it("conveys successful service data and blocks calls after revocation", async () => {
  const fetcher = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({ id: "service-record" }),
  });
  const c = createGardenConnection(
    context,
    "https://app.example/api/",
    fetcher,
  );
  expect((await c.request("items")).data).toEqual({ id: "service-record" });
  c.revoke();
  expect((await c.request("items")).state).toBe("revoked");
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(fetcher.mock.calls[0][1].redirect).toBe("error");
});
it("revocation suppresses an in-flight response", async () => {
  let resolve: any;
  const c = createGardenConnection(
    context,
    "https://app.example/api/",
    vi.fn(() => new Promise((r) => (resolve = r))) as any,
  );
  const request = c.request("items");
  c.revoke();
  resolve({ ok: true, json: async () => ({ secret: true }) });
  expect((await request).state).toBe("revoked");
});
it("normalises service failure", async () => {
  const c = createGardenConnection(
    context,
    "https://app.example/api/",
    vi.fn().mockRejectedValue(Error("offline")),
  );
  expect((await c.request("items")).state).toBe("unavailable");
});
