import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
export interface PageEvent {
  id: string;
  url?: string;
  title?: string;
  loading?: boolean;
  error?: string;
  newUrl?: string;
  download?: string;
}
export interface BrowserRuntime {
  open(id: string, url: string, app: boolean): Promise<void>;
  select(id: string): Promise<void>;
  close(id: string): Promise<void>;
  navigate(id: string, url: string): Promise<void>;
  action(
    id: string,
    action: "back" | "forward" | "reload" | "stop",
  ): Promise<void>;
  resize(width: number, height: number): Promise<void>;
  subscribe(fn: (e: PageEvent) => void): Promise<() => void>;
}
export const native = !!(window as any).__TAURI_INTERNALS__;
export const runtime: BrowserRuntime = {
  open: (id, url, app) =>
    invoke("open_view", {
      id,
      url,
      isApp: app,
      viewportHeight: window.innerHeight,
    }),
  select: (id) => invoke("select_view", { id }),
  close: (id) => invoke("close_view", { id }),
  navigate: (id, url) => invoke("navigate_view", { id, url }),
  action: (id, action) => invoke("page_action", { id, action }),
  resize: (width, height) => invoke("resize_views", { width, height }),
  subscribe: async (fn) =>
    listen<PageEvent>("browser-page", (e) => fn(e.payload)),
};
export const storage = {
  load: () => invoke<unknown>("load_workspace"),
  save: (state: unknown) => invoke("save_workspace", { state }),
  register: () => invoke<unknown>("register_application"),
  applications: () => invoke<unknown[]>("load_applications"),
};
