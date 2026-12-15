import type { ChannelData } from "@garden/ui";
const viewLabel = (
  window as unknown as {
    __TAURI_INTERNALS__?: {
      metadata?: { currentWebview?: { label?: string } };
    };
  }
).__TAURI_INTERNALS__?.metadata?.currentWebview?.label;
// A restored Browser tab keeps its label. The fixture never invokes native IPC.
export const preferenceKey = `garden-studio-ui-v2:${viewLabel || "standalone"}`;
export interface Preferences {
  library: number;
  inspector: number;
  detail: number;
  channels: ChannelData[];
  selected: string;
  channel: string;
  time: number;
  view: "session" | "arrangement";
}
export const clamp = (value: number, min: number, max: number) =>
  Math.min(max, Math.max(min, value));
export function loadPreferences(
  initial: ChannelData[],
  ids: string[],
): Preferences {
  const fallback: Preferences = {
    library: 220,
    inspector: 264,
    detail: 180,
    channels: initial,
    selected: "aerial",
    channel: "explore",
    time: 44,
    view: "session",
  };
  try {
    const raw = JSON.parse(localStorage.getItem(preferenceKey) || "null");
    if (!raw)
      return {
        ...fallback,
        library: clamp(
          Number(localStorage.getItem("studio-library-width")) || 220,
          160,
          360,
        ),
      };
    const channels: Array<ChannelData> = Array.isArray(raw.channels)
      ? raw.channels
          .slice(0, 100)
          .filter(
            (c: ChannelData) =>
              c &&
              typeof c.id === "string" &&
              typeof c.title === "string" &&
              c.title.length <= 100 &&
              Array.isArray(c.itemIds) &&
              Number.isFinite(c.value),
          )
          .map((c: ChannelData) => ({
            id: c.id,
            title: c.title,
            itemIds: [...new Set(c.itemIds.filter((id) => ids.includes(id)))],
            value: clamp(c.value, 0, 100),
          }))
      : initial;
    const unique = channels.filter(
      (c, i) => channels.findIndex((x) => x.id === c.id) === i,
    );
    return {
      library: clamp(Number(raw.library) || 220, 160, 360),
      inspector: clamp(Number(raw.inspector) || 264, 180, 420),
      detail: clamp(Number(raw.detail) || 180, 100, 360),
      channels: unique,
      selected: ids.includes(raw.selected) ? raw.selected : "aerial",
      channel: unique.some((c) => c.id === raw.channel)
        ? raw.channel
        : unique[0]?.id || "",
      time: clamp(Number(raw.time) || 0, 0, 100),
      view: raw.view === "arrangement" ? "arrangement" : "session",
    };
  } catch {
    return fallback;
  }
}
export function savePreferences(state: Preferences) {
  try {
    localStorage.setItem(preferenceKey, JSON.stringify(state));
  } catch {
    /* A restricted/full local store must not stop the fixture. */
  }
}
