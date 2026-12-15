import React, { useState, useEffect } from "react";

import {
  Panel,
  Splitter,
  ActionMenu,
  SplitView,
  Library,
  Channels,
  Timeline,
  ToolWindow,
  Field,
  ReferenceInput,
  Inspector,
  type Item,
  type ChannelData,
  type Reference,
  type ToolSurface,
  type ChannelIntent,
} from "@garden/ui";
import type { AccessState } from "@garden/ui";
import "@garden/ui/style.css";
import "./style.css";
import { clamp, loadPreferences, savePreferences } from "./preferences";
const items: Item[] = [
  {
    id: "aerial",
    title: "Aerial study",
    description: "A different perspective",
    tag: "Visual",
  },
  {
    id: "field",
    title: "Field recording",
    description: "A moment collected outside",
    tag: "Sound",
  },
  {
    id: "palette",
    title: "Colour palette",
    description: "A small set of possibilities",
    tag: "Visual",
  },
  {
    id: "notes",
    title: "Studio notes",
    description: "Ideas to return to",
    tag: "Text",
  },
  {
    id: "sketch",
    title: "Morning sketch — observations for a longer reference title",
    description: "An unfinished exploration",
    tag: "Visual",
  },
];
const initial: ChannelData[] = [
  {
    id: "explore",
    title: "Explore",
    itemIds: ["aerial", "field", "notes"],
    value: 65,
  },
  {
    id: "develop",
    title: "Develop",
    itemIds: ["aerial", "palette"],
    value: 40,
  },
  { id: "share", title: "Share", itemIds: ["field", "sketch"], value: 20 },
  { id: "collect", title: "Collect", itemIds: ["notes", "field"], value: 50 },
  { id: "shape", title: "Shape", itemIds: ["palette", "sketch"], value: 35 },
  { id: "review", title: "Review", itemIds: ["notes"], value: 75 },
  { id: "archive", title: "Archive", itemIds: ["sketch"], value: 10 },
  { id: "publish", title: "Publish", itemIds: ["palette"], value: 0 },
];
for (const [id, title] of [
  ["compare", "Compare"],
  ["organise", "Organise"],
  ["sequence", "Sequence"],
  ["refine", "Refine"],
  ["prepare", "Prepare"],
  ["assemble", "Assemble"],
  ["finish", "Finish"],
  ["keep", "Keep"],
])
  initial.push({ id, title, itemIds: [], value: 50 });
const tracks = [
  {
    id: "studio",
    title: "Studio activity",
    children: [
      {
        id: "observations",
        title: "Observations",
        events: [
          {
            id: "walk",
            title: "Field walk",
            start: 5,
            end: 30,
            state: "recorded" as const,
          },
          {
            id: "review",
            title: "Review",
            start: 38,
            end: 58,
            state: "planned" as const,
          },
        ],
      },
      {
        id: "experiments",
        title: "Experiments",
        events: [
          {
            id: "study",
            title: "Aerial study",
            start: 15,
            end: 48,
            state: "recorded" as const,
          },
          {
            id: "possibility",
            title: "Possible direction",
            start: 65,
            end: 92,
            state: "hypothetical" as const,
          },
        ],
      },
    ],
  },
];
export function Demo() {
  const [restored] = useState(() =>
    loadPreferences(
      initial,
      items.map((i) => i.id),
    ),
  );
  const [requestedLibrary, setWidth] = useState(restored.library),
    [requestedInspector, setInspectorWidth] = useState(restored.inspector),
    [requestedDetail, setDetailHeight] = useState(restored.detail);
  const [viewport, setViewport] = useState({
    width: window.innerWidth,
    height: window.innerHeight,
  });
  useEffect(() => {
    const resize = () =>
      setViewport({ width: window.innerWidth, height: window.innerHeight });
    window.addEventListener("resize", resize);
    return () => window.removeEventListener("resize", resize);
  }, []);
  const [libraryOpen, setLibraryOpen] = useState(true),
    [inspectorOpen, setInspectorOpen] = useState(false),
    [detailOpen, setDetailOpen] = useState(false);
  const libraryMax = Math.max(
    160,
    Math.min(
      360,
      viewport.width -
        (inspectorOpen ? Math.min(requestedInspector, 280) + 8 : 0) -
        328,
    ),
  );
  const width = clamp(requestedLibrary, 160, libraryMax);
  const inspectorMax = Math.max(
    180,
    Math.min(420, viewport.width - (libraryOpen ? width + 8 : 0) - 328),
  );
  const inspectorWidth = clamp(requestedInspector, 180, inspectorMax);
  const detailMax = Math.max(100, Math.min(360, viewport.height - 450));
  const detailHeight = clamp(requestedDetail, 100, detailMax);
  const [view, setView] = useState<"session" | "arrangement">(restored.view);
  const [channels, setChannels] = useState(restored.channels),
    [selected, setSelected] = useState(restored.selected),
    [channel, setChannel] = useState(restored.channel),
    [time, setTime] = useState(restored.time);
  useEffect(() => {
    savePreferences({
      library: width,
      inspector: inspectorWidth,
      detail: detailHeight,
      channels,
      selected,
      channel,
      time,
      view,
    });
  }, [
    width,
    inspectorWidth,
    detailHeight,
    channels,
    selected,
    channel,
    time,
    view,
  ]);
  const [tool, setTool] = useState<ToolSurface | null>(null),
    [draft, setDraft] = useState("Explore what connects these materials."),
    [saved, setSaved] = useState(draft);
  const [references, setReferences] = useState<Reference[]>([]),
    [access, setAccess] = useState<AccessState>("unavailable"),
    [notice, setNotice] = useState(
      "Fixture only · No Garden service is connected",
    ),
    [event, setEvent] = useState("");
  const attach = (channelId: string, itemId = selected) =>
    setChannels((cs) =>
      cs.map((c) =>
        c.id === channelId && !c.itemIds.includes(itemId)
          ? { ...c, itemIds: [...c.itemIds, itemId] }
          : c,
      ),
    );
  const launch = (modal: boolean, itemId = selected) => {
    setSelected(itemId);
    setTool({
      id: "studio-editor",
      title: "Studio editor",
      context: { itemId },
      modal,
      onLifecycle: (e) => setEvent(`Editor ${e}`),
    });
  };
  const intent = (e: ChannelIntent) => {
    if (e.type === "attach" || e.type === "add") {
      attach(e.channelId, e.itemId);
      return;
    }
    setChannels((cs) => {
      if (e.type === "remove") {
        const next = cs.filter((c) => c.id !== e.channelId);
        if (channel === e.channelId) setChannel(next[0]?.id || "");
        return next;
      }
      if (e.type === "reorder") {
        const next = [...cs],
          index = next.findIndex((c) => c.id === e.channelId);
        const [moved] = next.splice(index, 1);
        next.splice(e.index!, 0, moved);
        return next;
      }
      return cs.map((c) => {
        if (c.id !== e.channelId) return c;
        const ids = [...c.itemIds],
          old = ids.indexOf(e.itemId!);
        if (old < 0) return c;
        ids.splice(old, 1);
        if (e.type === "move") ids.splice(e.index!, 0, e.itemId!);
        return { ...c, itemIds: ids };
      });
    });
  };
  return (
    <div className="demo">
      <header className="studio-header">
        <div className="studio-identity">
          <h1>Garden Studio</h1>
          <span className="fixture-label">Component fixture</span>
        </div>
        <div
          role="tablist"
          aria-label="Studio views"
          className="view-switch"
          onKeyDown={(e) => {
            if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) {
              e.preventDefault();
              const next =
                e.key === "Home"
                  ? "session"
                  : e.key === "End"
                    ? "arrangement"
                    : view === "session"
                      ? "arrangement"
                      : "session";
              setView(next);
              document.getElementById(`view-${next}`)?.focus();
            }
          }}
        >
          {(["session", "arrangement"] as const).map((v) => (
            <button
              key={v}
              id={`view-${v}`}
              role="tab"
              aria-selected={view === v}
              aria-controls={`${v}-workspace`}
              tabIndex={view === v ? 0 : -1}
              onClick={() => setView(v)}
            >
              {v === "session" ? "Session" : "Arrangement"}
            </button>
          ))}
        </div>
        <div className="studio-actions">
          <button
            aria-pressed={libraryOpen}
            onClick={() => setLibraryOpen((o) => !o)}
          >
            Library
          </button>
          <button
            aria-expanded={inspectorOpen}
            aria-controls="studio-inspector"
            onClick={() => setInspectorOpen((o) => !o)}
          >
            Inspector
          </button>
          <button
            aria-expanded={detailOpen}
            aria-controls="studio-detail"
            onClick={() => setDetailOpen((o) => !o)}
          >
            Detail
          </button>
          <ActionMenu
            label="Studio tools"
            actions={[
              {
                id: "modal",
                title: "Open modal editor",
                onSelect: () => launch(true),
              },
            ]}
          />
          <button onClick={() => launch(false)}>Open editor</button>
        </div>
      </header>
      <div className="fixture-banner">
        Fixture · Sample items and simulated service outcomes. No connected
        Garden or stored domain records.
      </div>
      <div className="studio-content">
        <div className="studio-workspace">
          <aside
            id="studio-library"
            className="studio-library"
            hidden={!libraryOpen}
            style={{ width }}
            aria-label="Studio library"
          >
            <header>
              <h2>Library</h2>
              <ActionMenu
                label="Library actions"
                actions={[
                  {
                    id: "inspect",
                    title: "Inspect selected item",
                    onSelect: () => setInspectorOpen(true),
                  },
                  {
                    id: "attach",
                    title: "Add to selected channel",
                    onSelect: () => attach(channel),
                  },
                ]}
              />
            </header>
            <Library
              items={items}
              selected={selected}
              onSelect={setSelected}
              onAdd={(id) => attach(channel, id)}
            />
            <div className="library-bottom">
              <p className="hint">
                Drag to a slot, or use ＋ to add to the selected channel.
              </p>
            </div>
          </aside>
          {libraryOpen && (
            <Splitter
              label="Library width"
              orientation="vertical"
              value={width}
              min={160}
              max={libraryMax}
              defaultValue={220}
              onChange={setWidth}
              controls="studio-library"
            />
          )}
          <main className="studio-canvas">
            <div
              id="session-workspace"
              role="tabpanel"
              aria-labelledby="view-session"
              hidden={view !== "session"}
              className="session-workspace"
            >
              <div className="workspace-heading">
                <span>{channels.length} channels · shared references</span>
                <span>Scroll horizontally for more →</span>
                <button
                  onClick={() =>
                    setChannels((cs) => [
                      ...cs,
                      {
                        id: crypto.randomUUID(),
                        title: `Channel ${cs.length + 1}`,
                        itemIds: [],
                        value: 50,
                      },
                    ])
                  }
                >
                  ＋ Channel
                </button>
              </div>
              <Channels
                channels={channels}
                items={items}
                selected={channel}
                selectedItem={selected}
                onSelect={setChannel}
                onItemSelect={setSelected}
                onEdit={(id) => launch(false, id)}
                onIntent={intent}
                onValue={(id, value) =>
                  setChannels((cs) =>
                    cs.map((c) => (c.id === id ? { ...c, value } : c)),
                  )
                }
              />
            </div>
            <div
              id="arrangement-workspace"
              role="tabpanel"
              aria-labelledby="view-arrangement"
              hidden={view !== "arrangement"}
              className="arrangement-workspace"
            >
              <div className="workspace-heading">
                <h2>Arrangement</h2>
                <span>Generic fixture time · 0–100</span>
              </div>
              <Timeline
                tracks={tracks}
                time={time}
                onTime={setTime}
                onSelect={setSelected}
              />
            </div>
          </main>
          {inspectorOpen && (
            <Splitter
              label="Inspector width"
              orientation="vertical"
              value={inspectorWidth}
              min={180}
              max={inspectorMax}
              defaultValue={264}
              onChange={setInspectorWidth}
              reverse
              controls="studio-inspector"
            />
          )}
          <aside
            style={{ width: inspectorWidth }}
            id="studio-inspector"
            className="studio-inspector"
            hidden={!inspectorOpen}
            aria-label="Inspector"
          >
            <header>
              <h2>Inspector</h2>
              <button
                aria-label="Close inspector"
                onClick={() => setInspectorOpen(false)}
              >
                ×
              </button>
            </header>
            <Inspector
              properties={[
                {
                  label: "Selected item",
                  value:
                    items.find((i) => i.id === selected)?.title || selected,
                },
                { label: "Stable reference", value: selected },
                {
                  label: "Appearances",
                  value:
                    channels
                      .filter((c) => c.itemIds.includes(selected))
                      .map((c) => c.title)
                      .join(", ") || "None",
                },
                {
                  label: "Time position",
                  value: `${time} · supplied fixture scale`,
                },
                {
                  label: "Provenance",
                  value: "Independent demonstration data",
                },
              ]}
            />
            <button className="wide" onClick={() => launch(true)}>
              Inspect in modal editor
            </button>
            <details className="detail-section">
              <summary>References · {references.length}</summary>
              <ReferenceInput
                onIntent={(r) => setReferences((rs) => [...rs, r])}
              />
              {references.map((r) => (
                <div key={r.id} className="reference">
                  <strong>{r.title}</strong>
                  <small>
                    {r.file
                      ? `${r.file.type || "File"} · ${r.file.size} bytes · local reference only`
                      : r.url}
                  </small>
                  <button
                    aria-label={`Remove reference ${r.title}`}
                    onClick={() =>
                      setReferences((rs) => rs.filter((x) => x.id !== r.id))
                    }
                  >
                    ×
                  </button>
                </div>
              ))}
            </details>
            <details className="detail-section">
              <summary>Simulated Garden contract</summary>
              <Field label="Simulated service response">
                <select
                  value={access}
                  onChange={(e) => {
                    setAccess(e.target.value as AccessState);
                    setNotice(
                      "Simulated response selected; no operation performed",
                    );
                  }}
                >
                  {[
                    "unavailable",
                    "not-authenticated",
                    "allowed",
                    "needs-decision",
                    "denied",
                    "revoked",
                  ].map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
              </Field>
              <p className="access">Simulated · {access}</p>
              <button
                onClick={() =>
                  setNotice(
                    access === "allowed"
                      ? "SIMULATED allow · Fixture response only. No record changed."
                      : `SIMULATED ${access} · Protected operation did not run.`,
                  )
                }
              >
                Exercise contract
              </button>
              <p role="status" className="hint">
                {notice}
              </p>
            </details>
          </aside>
        </div>
        {detailOpen && (
          <>
            <Splitter
              label="Detail height"
              orientation="horizontal"
              value={detailHeight}
              min={100}
              max={detailMax}
              defaultValue={180}
              onChange={setDetailHeight}
              reverse
              controls="studio-detail"
            />
            <section
              id="studio-detail"
              className="studio-detail"
              style={{ height: detailHeight }}
              aria-label="Lower detail editor"
            >
              <header>
                <h2>
                  {items.find((i) => i.id === selected)?.title || selected} ·
                  Detail
                </h2>
                <button
                  aria-label="Close detail"
                  onClick={() => setDetailOpen(false)}
                >
                  ×
                </button>
              </header>
              <Field label="Detail note" dirty={draft !== saved}>
                <textarea
                  rows={3}
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                />
              </Field>
            </section>
          </>
        )}
      </div>
      <footer className="studio-status">
        <button
          onClick={() => setInspectorOpen((o) => !o)}
          title="Inspect the selected item"
        >
          ◇ {items.find((i) => i.id === selected)?.title || selected} · Inspect
        </button>
        <span role="status">
          {event || "Local fixture · No Garden connection"}
        </span>
      </footer>
      {tool && (
        <ToolWindow tool={tool} onClose={() => setTool(null)}>
          <p className="hint">
            Opaque context: {tool.context.itemId}. Opening a tool grants no data
            authority.
          </p>
          <Field label="Studio note" dirty={draft !== saved}>
            <textarea
              rows={6}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
          </Field>
          <button
            onClick={() => {
              setSaved(draft);
              setTool(null);
            }}
          >
            Keep local draft and close
          </button>
          <p className="hint">Draft remains in this fixture tab’s memory.</p>
        </ToolWindow>
      )}
    </div>
  );
}
