export interface Tab {
  id: string;
  kind: "new" | "web" | "app" | "garden";
  url: string;
  title: string;
  appId?: string;
  currentUrl?: string;
  loading?: boolean;
  error?: string;
}
export interface Application {
  id: string;
  name: string;
  icon: string;
  launchTarget: string;
  integrations: ("tools" | "navigation")[];
}
export const demo: Application = {
  id: "org.garden.studio-demo",
  name: "Garden Studio",
  icon: "◈",
  launchTarget: "garden-demo",
  integrations: ["tools"],
};
export const newTab = (): Tab => ({
  id: `tab-${crypto.randomUUID()}`,
  kind: "new",
  url: "",
  title: "New tab",
});
export function destination(
  input: string,
  search = "https://duckduckgo.com/?q={query}",
): string {
  const value = input.trim();
  if (!value) throw Error("Enter an address or search.");
  if (/^[a-z][a-z\d+.-]*:/i.test(value) && !/^[\w.-]+:\d+(\/|$)/.test(value)) {
    const u = new URL(value);
    if (!["http:", "https:"].includes(u.protocol) || u.username || u.password)
      throw Error(
        "Only HTTP and HTTPS addresses without credentials are allowed.",
      );
    return u.href;
  }
  if (/^(localhost|[\w-]+(?:\.[\w-]+)+)(:\d+)?([/?#].*)?$/.test(value))
    return destination(
      `${value.startsWith("localhost") ? "http" : "https"}://${value}`,
      search,
    );
  const template = new URL(
    search.replace("{query}", encodeURIComponent(value)),
  );
  if (
    template.protocol !== "https:" ||
    template.username ||
    template.password ||
    !search.includes("{query}")
  )
    throw Error("Search provider must use HTTPS and include {query}.");
  return template.href;
}
export function safeReopen(url: string): string {
  try {
    const u = new URL(url);
    if (!["http:", "https:"].includes(u.protocol) || u.username || u.password)
      return "";
    u.search = "";
    u.hash = "";
    return u.href;
  } catch {
    return "";
  }
}
export function snapshot(tabs: Tab[], active: string, search: string) {
  return {
    version: 1,
    tabs: tabs
      .map((t) => ({
        ...t,
        url: t.kind === "web" ? safeReopen(t.url) : t.url,
        title: t.kind === "web" ? "Website" : t.title,
        currentUrl: undefined,
        loading: undefined,
        error: undefined,
      }))
      .filter((t) => t.kind !== "web" || t.url),
    active,
    search,
  };
}
export function restore(raw: unknown): {
  tabs: Tab[];
  active: string;
  search: string;
} {
  const fallback = () => {
    const t = newTab();
    return {
      tabs: [t],
      active: t.id,
      search: "https://duckduckgo.com/?q={query}",
    };
  };
  try {
    const s = raw as ReturnType<typeof snapshot>;
    if (s.version !== 1 || !Array.isArray(s.tabs)) return fallback();
    const seen = new Set<string>();
    const tabs = s.tabs
      .filter(
        (t) =>
          t &&
          typeof t.title === "string" &&
          typeof t.url === "string" &&
          /^tab-[a-zA-Z0-9-]+$/.test(t.id) &&
          ["new", "web", "app", "garden"].includes(t.kind),
      )
      .filter((t) => {
        if (seen.has(t.id)) return false;
        seen.add(t.id);
        return true;
      })
      .slice(0, 50)
      .map((t) => ({
        ...t,
        url: t.kind === "web" ? safeReopen(t.url) : t.url,
        currentUrl: undefined,
        loading: false,
        error: undefined,
      }))
      .filter((t) => t.kind !== "web" || t.url);
    if (!tabs.length) return fallback();
    return {
      tabs,
      active: tabs.some((t) => t.id === s.active) ? s.active : tabs[0].id,
      search:
        s.search?.startsWith("https://") && s.search.includes("{query}")
          ? s.search
          : "https://duckduckgo.com/?q={query}",
    };
  } catch {
    return fallback();
  }
}
export function validateApplication(raw: unknown): Application {
  const a = raw as Application;
  if (
    !a ||
    !/^[-a-zA-Z0-9.]{3,100}$/.test(a.id) ||
    typeof a.name !== "string" ||
    a.name.length > 100 ||
    typeof a.icon !== "string" ||
    a.icon.length > 8 ||
    !Array.isArray(a.integrations) ||
    a.integrations.some((i) => !["tools", "navigation"].includes(i))
  )
    throw Error("Invalid application descriptor.");
  const u = new URL(a.launchTarget);
  if (!["http:", "https:"].includes(u.protocol) || u.username || u.password)
    throw Error("Application must use HTTP(S), without embedded credentials.");
  if (
    u.protocol === "http:" &&
    !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)
  )
    throw Error("Non-local applications must use HTTPS.");
  if (u.search || u.hash)
    throw Error(
      "Application launch targets must not contain query parameters or fragments.",
    );
  return a;
}
