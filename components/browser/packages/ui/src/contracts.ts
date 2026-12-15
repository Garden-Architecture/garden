/** No native IPC, policy engine or credential storage is part of these contracts. */
export type AccessState =
  | "allowed"
  | "not-authenticated"
  | "denied"
  | "needs-decision"
  | "revoked"
  | "unavailable";
export interface GardenContext {
  gardenId: string;
  applicationId: string;
  viewId: string;
  origin: string;
  sessionRef?: string;
}
export interface GardenResult<T> {
  state: AccessState;
  data?: T;
  reason: string;
  simulated?: boolean;
}
export interface SessionHandoff {
  version: 1;
  context: GardenContext;
  expiresAt: string;
  scopes: readonly string[];
  onState: (state: AccessState) => void;
  revoke: () => void;
}
export interface GardenConnection {
  context: GardenContext;
  request<T>(endpoint: string, init?: RequestInit): Promise<GardenResult<T>>;
  revoke(): void;
}
/** Each application constructs its own connection; cookies/tokens never pass through Browser chrome. */
export function createGardenConnection(
  context: GardenContext,
  baseUrl: string,
  fetcher: typeof fetch = fetch,
): GardenConnection {
  const base = new URL(baseUrl);
  if (base.origin !== context.origin)
    throw Error("Connection origin does not match application context");
  if (
    base.protocol !== "https:" &&
    !(
      base.protocol === "http:" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(base.hostname)
    )
  )
    throw Error("Garden APIs require HTTPS or loopback");
  let revoked = false;
  const pending = new Set<AbortController>();
  return {
    context,
    revoke() {
      revoked = true;
      pending.forEach((c) => c.abort());
      pending.clear();
    },
    async request<T>(
      endpoint: string,
      init: RequestInit = {},
    ): Promise<GardenResult<T>> {
      if (revoked)
        return { state: "revoked", reason: "Session access was revoked" };
      const target = new URL(endpoint, base);
      if (
        target.origin !== base.origin ||
        !target.pathname.startsWith(
          base.pathname.endsWith("/") ? base.pathname : base.pathname + "/",
        )
      )
        return {
          state: "denied",
          reason: "Endpoint is outside the configured API boundary",
        };
      const controller = new AbortController();
      pending.add(controller);
      const timeout = setTimeout(() => controller.abort(), 15000);
      const abort = () => controller.abort();
      init.signal?.addEventListener("abort", abort);
      try {
        const response = await fetcher(target, {
          ...init,
          credentials: "same-origin",
          redirect: "error",
          signal: controller.signal,
        });
        if (revoked)
          return { state: "revoked", reason: "Session access was revoked" };
        if (response.status === 401)
          return { state: "not-authenticated", reason: "Sign-in required" };
        if (response.status === 403)
          return { state: "denied", reason: "Service denied this request" };
        if (response.status === 409 || response.status === 428)
          return {
            state: "needs-decision",
            reason: "Service requires a decision",
          };
        if (response.status === 410)
          return { state: "revoked", reason: "Service revoked this context" };
        if (!response.ok)
          return {
            state: "unavailable",
            reason: "Garden service is unavailable",
          };
        return {
          state: "allowed",
          data: (await response.json()) as T,
          reason: "Response supplied by the consuming service",
        };
      } catch {
        return {
          state: revoked ? "revoked" : "unavailable",
          reason: revoked
            ? "Session access was revoked"
            : "Garden service could not be reached",
        };
      } finally {
        clearTimeout(timeout);
        pending.delete(controller);
        init.signal?.removeEventListener("abort", abort);
      }
    },
  };
}

/** UI-only requests. A remote transport is intentionally not granted by this package. */
export type BrowserAppRequest =
  | { version: 1; type: "tab.open"; requestId: string; target: string }
  | { version: 1; type: "tab.close"; requestId: string; ownViewId: string }
  | {
      version: 1;
      type: "workspace.navigate";
      requestId: string;
      destinationId: string;
    }
  | {
      version: 1;
      type: "layout.changed";
      requestId: string;
      layout: Readonly<Record<string, number>>;
    };
export interface BrowserAppResponse {
  version: 1;
  requestId: string;
  state: "presented" | "denied" | "unavailable";
  reason?: string;
}
export interface LauncherDestination {
  id: string;
  title: string;
  description?: string;
  onOpen: () => void;
}
