import gardenBrowserLogo from "../assets/garden-browser-logo-source.png";
import React, { useState, useEffect, useRef } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  newTab,
  demo,
  destination,
  snapshot,
  restore,
  validateApplication,
  type Tab,
  type Application,
} from "./model";
import { runtime, storage, native, type PageEvent } from "./runtime";
import { ToolWindow, Field, Inspector } from "@garden/ui";
import { ProductExplorer } from "./garden/product-explorer";
import "@garden/ui/style.css";
import "./style.css";
export function Browser() {
  const [tabs, setTabs] = useState<Tab[]>([]);
  const [active, setActive] = useState("");
  const [apps, setApps] = useState<Application[]>([demo]);
  const [address, setAddress] = useState("");
  const [search, setSearch] = useState("https://duckduckgo.com/?q={query}");
  const [searchDraft, setSearchDraft] = useState(search);
  const [searchError, setSearchError] = useState("");
  const [ready, setReady] = useState(false);
  const [message, setMessage] = useState("");
  const [panel, setPanel] = useState<"settings" | "security" | null>(null);
  const addressRef = useRef<HTMLInputElement>(null);
  const opened = useRef(new Set<string>());
  const busy = useRef(new Set<string>());
  const current = useRef({ tabs, active, panel });
  current.current = { tabs, active, panel };
  const tab = tabs.find((t) => t.id === active);
  const report = (e: unknown) => setMessage(String(e));
  useEffect(() => {
    if (!native) {
      const t = newTab();
      setTabs([t]);
      setActive(t.id);
      setReady(true);
      return;
    }
    let cancel = false;
    Promise.all([storage.load(), storage.applications()])
      .then(([raw, registered]) => {
        if (cancel) return;
        const s = restore(raw);
        setTabs(s.tabs);
        setActive(s.active);
        setSearch(s.search);
        setApps([
          demo,
          ...registered.flatMap((a) => {
            try {
              return [validateApplication(a)];
            } catch {
              return [];
            }
          }),
        ]);
        setReady(true);
      })
      .catch((e) => {
        report(e);
        const t = newTab();
        setTabs([t]);
        setActive(t.id);
        setReady(true);
      });
    return () => {
      cancel = true;
    };
  }, []);
  useEffect(() => {
    if (!native) return;
    let unlisten: (() => void) | undefined;
    let disposed = false;
    runtime
      .subscribe((e: PageEvent) => {
        if (e.newUrl) {
          const t = {
            ...newTab(),
            kind: "web" as const,
            url: e.newUrl,
            title: new URL(e.newUrl).hostname,
          };
          setTabs((ts) => [...ts, t]);
          setActive(t.id);
          return;
        }
        if (e.download) setMessage(e.download);
        setTabs((ts) =>
          ts.map((t) =>
            t.id === e.id
              ? {
                  ...t,
                  ...(e.url
                    ? {
                        url: t.kind === "app" ? t.url : e.url,
                        currentUrl: e.url,
                      }
                    : {}),
                  ...(e.title ? { title: e.title } : {}),
                  ...(e.loading !== undefined ? { loading: e.loading } : {}),
                  ...(e.error ? { error: e.error, loading: false } : {}),
                }
              : t,
          ),
        );
      })
      .then((u) => {
        if (disposed) u();
        else unlisten = u;
      });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);
  useEffect(() => {
    if (native && ready)
      runtime.select(panel || tab?.error || tab?.kind === "garden" ? "" : active).catch(report);
  }, [active, panel, tab?.error, tab?.kind, ready]);
  useEffect(() => {
    setAddress(
      tab?.kind === "web"
        ? tab.url
        : tab?.kind === "app"
          ? apps.find((a) => a.id === tab.appId)?.launchTarget || tab.url
          : "",
    );
  }, [active, tab?.url]);
  useEffect(() => {
    if (!native || !ready) return;
    let cancelled = false;
    const sync = async () => {
      for (const t of tabs) {
        if (
          (t.kind === "new" || t.kind === "garden") ||
          opened.current.has(t.id) ||
          busy.current.has(t.id)
        )
          continue;
        busy.current.add(t.id);
        try {
          const app = apps.find((a) => a.id === t.appId);
          if (t.kind === "app" && !app)
            throw Error(
              "Application is no longer registered. Close this tab or register it again.",
            );
          await runtime.open(
            t.id,
            app?.launchTarget || t.url,
            t.kind === "app",
          );
          if (!current.current.tabs.some((x) => x.id === t.id)) {
            await runtime.close(t.id);
          } else {
            opened.current.add(t.id);
            await runtime.select(
              current.current.panel ||
                current.current.tabs.find(
                  (t) => t.id === current.current.active,
                )?.error ||
                current.current.tabs.find((t) => t.id === current.current.active)?.kind === "garden"
                ? ""
                : current.current.active,
            );
          }
        } catch (e) {
          setTabs((ts) =>
            ts.map((x) => (x.id === t.id ? { ...x, error: String(e) } : x)),
          );
        } finally {
          busy.current.delete(t.id);
        }
      }
      if (!cancelled)
        await runtime.select(
          panel || tabs.find((t) => t.id === active)?.error || tabs.find((t) => t.id === active)?.kind === "garden" ? "" : active,
        );
    };
    sync().catch(report);
    return () => {
      cancelled = true;
    };
  }, [
    tabs.map((t) => t.id + ":" + t.kind).join(","),
    active,
    ready,
    panel,
    apps,
  ]);
  useEffect(() => {
    const loading = tabs.filter((t) => t.loading);
    if (!loading.length) return;
    const timer = setTimeout(
      () =>
        setTabs((ts) =>
          ts.map((t) =>
            t.loading
              ? {
                  ...t,
                  loading: false,
                  error:
                    "Navigation did not finish. The site may be unavailable, blocked, or waiting for a response. Reload to retry.",
                }
              : t,
          ),
        ),
      30000,
    );
    return () => clearTimeout(timer);
  }, [
    tabs
      .filter((t) => t.loading)
      .map((t) => t.id)
      .join(","),
  ]);
  useEffect(() => {
    if (!native || !ready) return;
    const timer = setTimeout(
      () => storage.save(snapshot(tabs, active, search)).catch(report),
      250,
    );
    return () => clearTimeout(timer);
  }, [tabs, active, search, ready]);
  useEffect(() => {
    if (!native) return;
    const resize = () =>
      runtime.resize(window.innerWidth, window.innerHeight).catch(report);
    window.addEventListener("resize", resize);
    resize();
    return () => window.removeEventListener("resize", resize);
  }, []);
  const add = () => {
    const t = newTab();
    setTabs((ts) => [...ts, t]);
    setActive(t.id);
    setPanel(null);
  };
  const close = (id: string) => {
    if (native) runtime.close(id).catch(report);
    opened.current.delete(id);
    setTabs((ts) => {
      const i = ts.findIndex((t) => t.id === id);
      const next = ts.filter((t) => t.id !== id);
      if (!next.length) {
        const t = newTab();
        next.push(t);
      }
      if (current.current.active === id)
        setActive(next[Math.min(i, next.length - 1)].id);
      return next;
    });
  };
  const navigate = async (input: string) => {
    try {
      const url = destination(input, search);
      setMessage("");
      if (!tab) return;
      if (!native) {
        setMessage(
          "Ordinary browsing requires the desktop application. This page previews only Browser chrome.",
        );
        return;
      }
      if (tab.kind === "web" && opened.current.has(active)) {
        await runtime.navigate(active, url);
        setTabs((ts) =>
          ts.map((t) =>
            t.id === active
              ? { ...t, url, error: undefined, loading: true }
              : t,
          ),
        );
      } else {
        if (opened.current.has(active)) {
          await runtime.close(active);
          opened.current.delete(active);
        }
        setTabs((ts) =>
          ts.map((t) =>
            t.id === active
              ? {
                  ...t,
                  kind: "web",
                  appId: undefined,
                  url,
                  title: new URL(url).hostname,
                  error: undefined,
                  loading: true,
                }
              : t,
          ),
        );
      }
    } catch (e) {
      report(e);
    }
  };
  const launch = (app: Application) => {
    const t: Tab = {
      ...newTab(),
      kind: "app",
      appId: app.id,
      title: app.name,
      url: app.launchTarget,
    };
    setTabs((ts) => [...ts, t]);
    setActive(t.id);
    setPanel(null);
  };
  const launchExplorer = () => {
    const t: Tab = { ...newTab(), kind: "garden", title: "Garden Explorer", url: "garden-explorer" };
    setTabs((ts) => [...ts, t]);
    setActive(t.id);
    setPanel(null);
  };
  const action = (a: "back" | "forward" | "reload" | "stop") => {
    if (native && (tab?.kind === "web" || tab?.kind === "app")) {
      runtime.action(active, a).catch(report);
      if (a === "stop" || a === "reload")
        setTabs((ts) =>
          ts.map((t) =>
            t.id === active
              ? { ...t, error: undefined, loading: a === "reload" }
              : t,
          ),
        );
    }
  };
  const reorder = (id: string, delta: number) =>
    setTabs((ts) => {
      const next = [...ts],
        i = next.findIndex((t) => t.id === id),
        j = i + delta;
      if (j >= 0 && j < next.length) [next[i], next[j]] = [next[j], next[i]];
      return next;
    });
  const handlers = useRef({ add, close, action });
  handlers.current = { add, close, action };
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey)) return;
      if (e.key.toLowerCase() === "l") {
        e.preventDefault();
        addressRef.current?.focus();
        addressRef.current?.select();
      }
      if (e.key.toLowerCase() === "t") {
        e.preventDefault();
        handlers.current.add();
      }
      if (e.key.toLowerCase() === "w") {
        e.preventDefault();
        handlers.current.close(current.current.active);
      }
      if (e.key === "Tab") {
        e.preventDefault();
        const { tabs, active } = current.current;
        setActive(
          tabs[
            (tabs.findIndex((t) => t.id === active) +
              (e.shiftKey ? tabs.length - 1 : 1)) %
              tabs.length
          ]?.id,
        );
      }
      if (e.key.toLowerCase() === "r") {
        e.preventDefault();
        handlers.current.action("reload");
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  useEffect(() => {
    if (!native) return;
    let cleanup: (() => void) | undefined;
    Promise.resolve(
      listen<string>("browser-shortcut", (e) => {
        const { tabs, active } = current.current;
        if (e.payload === "new") handlers.current.add();
        if (e.payload === "close") handlers.current.close(active);
        if (e.payload === "address") {
          setPanel(null);
          addressRef.current?.focus();
          addressRef.current?.select();
        }
        if (e.payload === "next" || e.payload === "previous")
          setActive(
            tabs[
              (tabs.findIndex((t) => t.id === active) +
                (e.payload === "next" ? 1 : tabs.length - 1)) %
                tabs.length
            ]?.id,
          );
        if (["back", "forward", "reload", "stop"].includes(e.payload))
          handlers.current.action(e.payload as any);
      }),
    ).then((u) => (cleanup = u));
    return () => cleanup?.();
  }, []);
  return (
    <div className="browser">
      <header className="chrome">
        <div className="brand" title="Garden Browser"><img src={gardenBrowserLogo} alt="Garden Browser" /></div>
        <div role="tablist" aria-label="Browser tabs" className="tabs">
          {tabs.map((t, i) => (
            <div
              key={t.id}
              className={`tab ${active === t.id ? "active" : ""}`}
              draggable
              onDragStart={(e) => e.dataTransfer.setData("text/tab-id", t.id)}
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                const id = e.dataTransfer.getData("text/tab-id");
                setTabs((ts) => {
                  const source = ts.find((x) => x.id === id);
                  if (!source) return ts;
                  const next = ts.filter((x) => x.id !== id);
                  next.splice(i, 0, source);
                  return next;
                });
              }}
            >
              <button
                role="tab"
                aria-selected={active === t.id}
                tabIndex={active === t.id ? 0 : -1}
                onClick={() => setActive(t.id)}
                onKeyDown={(e) => {
                  if (e.altKey && ["ArrowLeft", "ArrowRight"].includes(e.key)) {
                    e.preventDefault();
                    reorder(t.id, e.key === "ArrowLeft" ? -1 : 1);
                  } else if (
                    ["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)
                  ) {
                    e.preventDefault();
                    const next =
                      tabs[
                        e.key === "Home"
                          ? 0
                          : e.key === "End"
                            ? tabs.length - 1
                            : (i +
                                (e.key === "ArrowRight"
                                  ? 1
                                  : tabs.length - 1)) %
                              tabs.length
                      ];
                    setActive(next.id);
                    document.getElementById(next.id)?.focus();
                  }
                }}
                id={t.id}
              >
                <span>
                  {t.loading
                    ? "◌"
                    : t.kind === "app"
                      ? "◈"
                      : t.kind === "new"
                        ? "✳"
                        : "◎"}
                </span>
                <span>
                  {t.kind === "app"
                    ? `${apps.find((a) => a.id === t.appId)?.name || "Application"} · ${t.title}`
                    : t.title}
                </span>
              </button>
              <button
                aria-label={`Close ${t.title}`}
                onClick={() => close(t.id)}
              >
                ×
              </button>
            </div>
          ))}
        </div>
        <button
          className="new-tab"
          aria-label="New tab"
          title="New tab (⌘T)"
          onClick={add}
        >
          ＋
        </button>
        <button
          aria-label="Browser settings"
          onClick={() => {
            setSearchDraft(search);
            setPanel("settings");
          }}
        >
          ⚙
        </button>
      </header>
      <div className="toolbar">
        <button
          aria-label="Back"
          disabled={tab?.kind === "new" || tab?.kind === "garden"}
          onClick={() => action("back")}
        >
          ←
        </button>
        <button
          aria-label="Forward"
          disabled={tab?.kind === "new" || tab?.kind === "garden"}
          onClick={() => action("forward")}
        >
          →
        </button>
        <button
          aria-label={tab?.loading ? "Stop" : "Reload"}
          disabled={tab?.kind === "new" || tab?.kind === "garden"}
          onClick={() => action(tab?.loading ? "stop" : "reload")}
        >
          {tab?.loading ? "×" : "↻"}
        </button>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            navigate(address);
          }}
        >
          <button
            type="button"
            className="origin-button"
            aria-label="Site permissions and origin"
            onClick={() => setPanel("security")}
          >
            {tab?.url.startsWith("https:") ? "▣" : "ⓘ"}
          </button>
          <input
            ref={addressRef}
            aria-label="Address or search"
            value={address}
            placeholder="Search or enter an address"
            onChange={(e) => setAddress(e.target.value)}
            onFocus={(e) => e.target.select()}
          />
        </form>
        <span className="local-label">LOCAL WORKSPACE</span>
      </div>
      <main className="content">
        {(!tab || tab.kind === "new") && (
          <div className="new-surface">
            <div className="garden-mark">✳</div>
            <p className="eyebrow">YOUR BROWSER. YOUR GARDEN.</p>
            <h1>Make room for what matters.</h1>
            <p className="subtitle">
              The open web and your workspaces, together.
            </p>
            <form
              className="search-box"
              onSubmit={(e) => {
                e.preventDefault();
                navigate(address);
              }}
            >
              <span>⌕</span>
              <input
                aria-label="New tab address or search"
                placeholder="Search the web or enter an address"
                value={address}
                onChange={(e) => setAddress(e.target.value)}
              />
              <button>Go →</button>
            </form>
            <section className="destinations">
              <header>
                <h2>Your applications</h2>
                <button
                  onClick={async () => {
                    try {
                      if (!native)
                        throw Error(
                          "Registration is available in the desktop application.",
                        );
                      const app = validateApplication(await storage.register());
                      setApps((as) => [
                        ...as.filter((a) => a.id !== app.id),
                        app,
                      ]);
                      setMessage(`Registered ${app.name}`);
                    } catch (e) {
                      report(e);
                    }
                  }}
                >
                  ＋ Register application
                </button>
              </header>
              <div className="app-cards">
                <button className="app-card" onClick={launchExplorer}>
                  <span className="app-icon">✳</span><strong>Garden Explorer</strong>
                  <small>Explore Product knowledge</small><span className="card-arrow">↗</span>
                </button>
                {apps.map((a) => (
                  <button
                    key={a.id}
                    className="app-card"
                    onClick={() => launch(a)}
                  >
                    <span className="app-icon">{a.icon}</span>
                    <strong>{a.name}</strong>
                    <small>
                      {a.id === demo.id
                        ? "Independent component demonstrator"
                        : new URL(a.launchTarget).origin}
                    </small>
                    <span className="card-arrow">↗</span>
                  </button>
                ))}
              </div>
              <p className="registry-note">
                Applications own their data and authority. Garden Studio uses
                sample data.
              </p>
            </section>
            <div className="new-footer">
              <span>⌘L Address</span>
              <span>⌘T New tab</span>
              <span>⌃Tab Switch</span>
              <span>Alt + arrows Reorder focused tab</span>
            </div>
          </div>
        )}
        {tab?.kind === "garden" && <div className="garden-product-surface"><ProductExplorer /></div>}
        {tab?.error && (
          <div className="page-error" role="alert">
            <h2>This view could not be opened</h2>
            <p>{tab.error}</p>
            <button
              onClick={() => {
                opened.current.delete(tab.id);
                setTabs((ts) =>
                  ts.map((t) =>
                    t.id === tab.id ? { ...t, error: undefined } : t,
                  ),
                );
                setActive("");
                setTimeout(() => setActive(tab.id), 0);
              }}
            >
              Try again
            </button>
          </div>
        )}
        {!native && tab?.kind === "app" && (
          <div className="preview-warning">
            Open the desktop application to use native tabs.{" "}
            <a href="/demo/index.html">Open independent component demo</a>
          </div>
        )}
      </main>
      <footer className="status-bar">
        <span role="status">
          {message || tab?.error || (tab?.loading ? "Loading…" : "Ready")}
        </span>
        <span>
          {tab?.kind === "garden" ? "Runtime required · Product context acquired on request"
            : tab?.kind === "app"
            ? "Garden application · no native privileges"
            : tab?.kind === "web"
              ? "Website · no native privileges"
              : "Local Browser workspace"}
        </span>
      </footer>
      {panel && (
        <ToolWindow
          tool={{
            id: panel,
            title: panel === "settings" ? "Browser settings" : "Site security",
            modal: true,
            context: {},
          }}
          onClose={() => setPanel(null)}
        >
          {panel === "settings" ? (
            <>
              <Field
                label="Search provider (HTTPS template with {query})"
                error={searchError}
              >
                <input
                  value={searchDraft}
                  onChange={(e) => setSearchDraft(e.target.value)}
                />
              </Field>
              <button
                onClick={() => {
                  try {
                    destination("test query", searchDraft);
                    if (
                      !searchDraft.includes("{query}") ||
                      !searchDraft.startsWith("https://")
                    )
                      throw Error("Use an HTTPS search template with {query}");
                    setSearch(searchDraft);
                    setSearchError("");
                    setMessage("Search provider saved");
                  } catch (e) {
                    setSearchError(String(e));
                  }
                }}
              >
                Save search provider
              </button>
              <p className="settings-note">
                Restoration saves tab order and safe addresses locally. Queries
                and fragments are removed; passwords, access tokens and Garden
                records are never stored by Browser.
              </p>
              <button
                onClick={async () => {
                  try {
                    await storage.save(null);
                    setMessage(
                      "Saved session cleared. The current session will be saved again when you change tabs.",
                    );
                  } catch (e) {
                    report(e);
                  }
                }}
              >
                Clear saved session
              </button>
              <p className="settings-note">
                Public browsing works independently of Garden services. Platform
                WebViews maintain website cookies. Use the operating system's
                privacy controls for its WebView data.
              </p>
            </>
          ) : (
            <Inspector
              properties={[
                {
                  label: "Active origin",
                  value: tab?.currentUrl
                    ? new URL(tab.currentUrl).origin
                    : tab?.kind === "web"
                      ? new URL(tab.url).origin
                      : tab?.kind === "app"
                        ? apps.find((a) => a.id === tab.appId)?.name
                        : "Browser local surface",
                },
                {
                  label: "Native / Garden privileges",
                  value: "None for hosted pages",
                },
                {
                  label: "Navigation",
                  value:
                    "HTTP and HTTPS only. File, script, custom-protocol and external application launches blocked.",
                },
                {
                  label: "Downloads",
                  value:
                    "Save location requires your choice. No automatic open or Garden import.",
                },
                {
                  label: "Camera, microphone and location",
                  value:
                    "No Browser-issued grants. New native permission requests are denied. OS/platform policy validation is recorded separately.",
                },
                {
                  label: "Applications",
                  value:
                    "Registration identifies a destination; it grants no Garden authority.",
                },
              ]}
            />
          )}
        </ToolWindow>
      )}
    </div>
  );
}
