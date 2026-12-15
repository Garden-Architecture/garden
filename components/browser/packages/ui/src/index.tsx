import { createPortal } from "react-dom";
import React, { useState, useRef, useEffect } from "react";
import { Splitter } from "./Splitter";
import { useContextMenu, copyReference, type ContextAction } from "./ContextMenu";
import { beginGardenDrag, type GardenDrag } from "./pointer-drag";
export { useContextMenu, type ContextAction } from "./ContextMenu";
export { beginGardenDrag, type GardenDrag } from "./pointer-drag";
export interface Item {
  id: string;
  title: string;
  description?: string;
  tag?: string;
  color?: string;
  categories?: { name: string; color: string }[];
}
export function Panel({
  title,
  children,
  actions,
}: {
  title: string;
  children: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <section className="panel">
      <header>
        <h2>{title}</h2>
        {actions}
      </header>
      {children}
    </section>
  );
}
export function SplitView({
  left,
  children,
  right,
  leftWidth,
}: {
  left: React.ReactNode;
  children: React.ReactNode;
  right?: React.ReactNode;
  leftWidth?: number;
}) {
  return (
    <div className="split">
      <aside
        className="resizable"
        style={leftWidth ? { width: leftWidth } : undefined}
      >
        {left}
      </aside>
      <main>{children}</main>
      {right && <aside className="inspector">{right}</aside>}
    </div>
  );
}
export function Field({
  label,
  error,
  dirty,
  children,
}: {
  label: string;
  error?: string;
  dirty?: boolean;
  children: React.ReactNode;
}) {
  const errorId = React.useId();
  const control = React.isValidElement<React.InputHTMLAttributes<HTMLElement>>(
    children,
  )
    ? React.cloneElement(children, {
        "aria-label": children.props["aria-label"] || label,
        "aria-invalid": error ? true : undefined,
        "aria-describedby": error
          ? errorId
          : children.props["aria-describedby"],
      })
    : children;
  return (
    <label className="field">
      <span>
        {label}
        {dirty && <small> · Unsaved draft</small>}
      </span>
      {control}
      {error && (
        <span id={errorId} role="alert" className="error">
          {error}
        </span>
      )}
    </label>
  );
}
export function Library({
  items,
  selected,
  onSelect,
  onAdd,
  addLabel,
  canAdd,
}: {
  items: Item[];
  selected?: string;
  onSelect: (id: string) => void;
  onAdd?: (id: string) => void;
  addLabel?: (item: Item) => string;
  canAdd?: (id: string) => boolean;
}) {
  const [query, setQuery] = useState("");
  const [tag, setTag] = useState("");
  const context = useContextMenu();
  const itemActions = (i: Item): ContextAction[] => [{id:"inspect",label:"Inspect",run:()=>onSelect(i.id)}, ...(onAdd ? [{id:"add",label:"Add to Session",disabled:canAdd ? !canAdd(i.id) : false,run:()=>onAdd(i.id)}] : []), {id:"copy",label:"Copy reference",separator:true,run:()=>copyReference(i.id)}];
  const visible = items.filter(
    (i) =>
      (i.title + " " + i.description)
        .toLowerCase()
        .includes(query.toLowerCase()) &&
      (!tag || i.tag === tag || i.categories?.some(c => c.name === tag)),
  );
  return (
    <div>
      {context.menu}
      <Field label="Search library">
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Find an item…"
        />
      </Field>
      {items.some(i => i.color) ? <div className="library-categories" role="group" aria-label="Filter category">
        <button aria-pressed={!tag} onClick={() => setTag("")}>All categories</button>
        {[...new Set(items.flatMap(i => [i.tag, ...(i.categories || []).map(c=>c.name)]).filter((t): t is string => !!t))].sort().map(t => <button key={t} aria-pressed={tag===t} onClick={() => setTag(tag===t ? "" : t)}><span className="category-label" style={{background:items.find(i=>i.tag===t)?.color || items.flatMap(i=>i.categories || []).find(c=>c.name===t)?.color, color:(items.find(i=>i.tag===t)?.color || items.flatMap(i=>i.categories || []).find(c=>c.name===t)?.color)?.toUpperCase()==="#5E748E" ? "#FAFAFA" : "#181818"}}>{t}</span></button>)}
      </div> : <Field label="Filter category"><select value={tag} onChange={(e) => setTag(e.target.value)}><option value="">All categories</option>{[...new Set(items.map(i => i.tag).filter(Boolean))].map(t => <option key={t}>{t}</option>)}</select></Field>}
      <div
        role="listbox"
        aria-label="Library"
        onKeyDown={(e) => {
          const index = visible.findIndex((i) => i.id === selected);
          if (["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) {
            e.preventDefault();
            const next =
              e.key === "Home"
                ? 0
                : e.key === "End"
                  ? visible.length - 1
                  : Math.min(
                      visible.length - 1,
                      Math.max(0, index + (e.key === "ArrowDown" ? 1 : -1)),
                    );
            const id = visible[next]?.id;
            if (id) {
              onSelect(id);
              Array.from(
                e.currentTarget.querySelectorAll<HTMLElement>("[data-item]"),
              )
                .find((el) => el.dataset.item === id)
                ?.focus();
            }
          }
        }}
      >
        {visible.map((i) => (
          <div
            key={i.id}
            className={`item ${selected === i.id ? "selected" : ""}`}
          >
            <button
              title={`${i.title} · ${i.description || i.tag || i.id}`}
              data-item={i.id}
              role="option"
              aria-selected={selected === i.id}
              draggable={!onAdd}
              onPointerDown={e=>{if(onAdd) beginGardenDrag(e,"item",i.id,i.title);}}
              onContextMenu={e=>context.show(e,itemActions(i),()=>onSelect(i.id))}
              onKeyDown={e=>context.key(e,itemActions(i),()=>onSelect(i.id))}
              onDragStart={(e) =>
                e.dataTransfer.setData("application/garden-item", i.id)
              }
              onClick={() => onSelect(i.id)}
            >
              <span className="item-icon" aria-hidden="true" style={i.color ? { background: i.color } : undefined}>{i.color ? "" : "◇"}</span>
              <span>
                <strong>{i.title}</strong>
                <small>{i.description}</small>
              </span>
            </button>
            {onAdd && (
              <button
                aria-label={addLabel?.(i) || `Add ${i.title} to selected channel`}
                disabled={canAdd ? !canAdd(i.id) : false}
                onClick={() => onAdd(i.id)}
              >
                ＋
              </button>
            )}
          </div>
        ))}
      </div>
      {!visible.length && <p className="muted">No matching items</p>}
    </div>
  );
}
export interface ChannelData {
  id: string;
  title: string;
  itemIds: string[];
  value: number;
}
export function Fader({
  label,
  value,
  min = 0,
  max = 100,
  step = 1,
  orientation = "horizontal",
  onDraft,
  onCommit,
}: {
  label: string;
  value: number;
  min?: number;
  max?: number;
  step?: number;
  orientation?: "horizontal" | "vertical";
  onDraft?: (n: number) => void;
  onCommit: (n: number) => void;
}) {
  const [draft, setDraft] = useState(value);
  const latest = useRef(value),
    submitted = useRef(value);
  useEffect(() => {
    setDraft(value);
    latest.current = value;
    submitted.current = value;
  }, [value]);
  const update = (n: number) => {
    const bounded = Math.min(
      max,
      Math.max(min, min + Math.round((n - min) / step) * step),
    );
    latest.current = bounded;
    setDraft(bounded);
    onDraft?.(bounded);
  };
  const commit = () => {
    if (latest.current !== submitted.current) {
      submitted.current = latest.current;
      onCommit(latest.current);
    }
  };
  const keys = [
    "ArrowLeft",
    "ArrowRight",
    "ArrowUp",
    "ArrowDown",
    "Home",
    "End",
    "PageUp",
    "PageDown",
  ];
  return (
    <div className={`fader ${orientation}`}>
      <div className="fader-track">
        <input
          aria-label={label}
          aria-orientation={orientation}
          type="range"
          min={min}
          max={max}
          step={step}
          value={draft}
          onChange={(e) => update(+e.target.value)}
          onPointerUp={commit}
          onBlur={commit}
          onKeyDown={(e) => {
            if (!keys.includes(e.key)) return;
            e.preventDefault();
            update(
              e.key === "Home"
                ? min
                : e.key === "End"
                  ? max
                  : latest.current +
                    (e.key === "ArrowUp" || e.key === "ArrowRight"
                      ? step
                      : e.key === "PageUp"
                        ? 10 * step
                        : e.key === "PageDown"
                          ? -10 * step
                          : -step),
            );
          }}
          onKeyUp={(e) => {
            if (keys.includes(e.key)) commit();
          }}
        />
      </div>
      <output
        className="fader-readout"
        aria-label={`${label} readout`}
        title={`${draft}${draft !== value ? " · draft" : ""}`}
      >
        {draft}
      </output>
    </div>
  );
}
export type ChannelIntent = {
  type: "attach" | "detach" | "move" | "remove" | "add" | "reorder";
  channelId: string;
  itemId?: string;
  index?: number;
};
export function Channels({
  channels,
  items,
  selected,
  selectedItem,
  onSelect,
  onItemSelect,
  onEdit,
  onIntent,
  onValue,
}: {
  channels: ChannelData[];
  items: Item[];
  selected: string;
  selectedItem?: string;
  onSelect: (id: string) => void;
  onItemSelect?: (id: string) => void;
  onEdit?: (id: string) => void;
  onIntent: (e: ChannelIntent) => void;
  onValue: (id: string, n: number) => void;
}) {
  const rowCount = Math.max(12, ...channels.map((c) => c.itemIds.length + 1));
  return (
    <div
      className="channels"
      role="region"
      aria-label="Channel strips — scroll horizontally for more"
      tabIndex={0}
    >
      {channels.map((c, channelIndex) => (
        <section
          key={c.id}
          className={`channel ${selected === c.id ? "active" : ""}`}
          aria-label={`${c.title} channel`}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const id = e.dataTransfer.getData("application/garden-item");
            if (items.some((i) => i.id === id))
              onIntent({ type: "attach", channelId: c.id, itemId: id });
          }}
        >
          <header>
            <button
              title={c.title}
              aria-pressed={selected === c.id}
              onClick={() => onSelect(c.id)}
            >
              {c.title}
            </button>
            <ActionMenu
              label={`${c.title} channel actions`}
              actions={[
                {
                  id: "earlier",
                  title: `Move ${c.title} channel earlier`,
                  disabled: !channelIndex,
                  onSelect: () =>
                    onIntent({
                      type: "reorder",
                      channelId: c.id,
                      index: channelIndex - 1,
                    }),
                },
                {
                  id: "later",
                  title: `Move ${c.title} channel later`,
                  disabled: channelIndex === channels.length - 1,
                  onSelect: () =>
                    onIntent({
                      type: "reorder",
                      channelId: c.id,
                      index: channelIndex + 1,
                    }),
                },
                {
                  id: "remove",
                  title: `Remove ${c.title}`,
                  onSelect: () => onIntent({ type: "remove", channelId: c.id }),
                },
              ]}
            />
          </header>
          <div
            className="slots"
            onScroll={(e) => {
              const top = e.currentTarget.scrollTop;
              e.currentTarget
                .closest(".channels")
                ?.querySelectorAll(".slots")
                .forEach((other) => {
                  if (Math.abs(other.scrollTop - top) > 1)
                    other.scrollTop = top;
                });
            }}
          >
            {c.itemIds.map((id, index) => {
              const item = items.find((i) => i.id === id);
              return (
                <div
                  key={id}
                  className={`slot ${selectedItem === id ? "selected" : ""}`}
                >
                  <button
                    className="slot-select"
                    title={item?.title || id}
                    aria-label={`Select ${item?.title || id} in ${c.title}`}
                    aria-pressed={selectedItem === id}
                    onClick={() => {
                      onSelect(c.id);
                      onItemSelect?.(id);
                    }}
                    onDoubleClick={() => onEdit?.(id)}
                  >
                    <span aria-hidden="true">▪</span>
                    {item?.title || id}
                  </button>
                  <ActionMenu
                    label={`${id} in ${c.title} slot actions`}
                    actions={[
                      ...(onEdit
                        ? [
                            {
                              id: "edit",
                              title: `Edit ${item?.title || id}`,
                              onSelect: () => onEdit(id),
                            },
                          ]
                        : []),
                      {
                        id: "up",
                        title: `Move ${id} earlier`,
                        disabled: !index,
                        onSelect: () =>
                          onIntent({
                            type: "move",
                            channelId: c.id,
                            itemId: id,
                            index: index - 1,
                          }),
                      },
                      {
                        id: "down",
                        title: `Move ${id} later`,
                        disabled: index === c.itemIds.length - 1,
                        onSelect: () =>
                          onIntent({
                            type: "move",
                            channelId: c.id,
                            itemId: id,
                            index: index + 1,
                          }),
                      },
                      {
                        id: "remove",
                        title: `Remove ${id} from ${c.title}`,
                        onSelect: () =>
                          onIntent({
                            type: "detach",
                            channelId: c.id,
                            itemId: id,
                          }),
                      },
                    ]}
                  />
                </div>
              );
            })}
            {Array.from({ length: rowCount - c.itemIds.length }, (_, index) => (
              <button
                key={`empty-${index}`}
                className="empty-slot"
                aria-label={`Add selected library item to ${c.title}, empty slot ${index + 1}`}
                onClick={() => {
                  onSelect(c.id);
                  onIntent({ type: "add", channelId: c.id });
                }}
              >
                <span aria-hidden="true">＋</span>
              </button>
            ))}
          </div>
          <div className="channel-mixer">
            <Fader
              orientation="vertical"
              label={`${c.title} level`}
              value={c.value}
              onCommit={(n) => onValue(c.id, n)}
            />
          </div>
        </section>
      ))}
    </div>
  );
}
/** Reusable Session tracks. Expanded entries become adjacent child tracks;
 * all identities, ordering and changes remain controlled by the host. */
export interface SessionEntry { id: string; title: string; color?: string; hasChildren?: boolean; expanded?: boolean; state?: string; children?: { id: string; title: string; color?: string }[] }
export interface SessionTrack { id: string; title: string; state?: string; entries: SessionEntry[] }
export function SessionTracks({tracks, selected, onSelect, onExpand, onAdd, onRemove, onReorder, storageKey, onOpenDetail, emptyActions=[]}: {
  tracks: SessionTrack[]; selected?: string; storageKey?: string; onSelect: (id: string) => void;
  onExpand: (trackId: string, entryId: string) => void; onAdd: (id: string, index?: number) => void;
  onRemove: (id: string) => void; onReorder: (id: string, index: number) => void;
  onOpenDetail?: (id:string)=>void; emptyActions?: ContextAction[];
}) {
  const context=useContextMenu(); const root=useRef<HTMLDivElement>(null);
  const [marker,setMarker]=useState<{x:number;top:number;height:number}|null>(null);
  const [widths, setWidths] = useState<Record<string, number>>(() => {
    try { const value = JSON.parse(storageKey ? localStorage.getItem(storageKey) || "{}" : "{}"); return value && typeof value === "object" ? value : {}; } catch { return {}; }
  });
  const trackWidth = (id: string) => Math.max(120,Math.min(320,widths[id] ?? 180));
  const resize = (id: string, value: number) => setWidths(current => { const next = {...current, [id]: value}; try { if(storageKey) localStorage.setItem(storageKey, JSON.stringify(next)); } catch { /* local preference only */ } return next; });
  const size = (id: string) => ({width: trackWidth(id), flexBasis: trackWidth(id)});
  const resizeHandle = (id: string, title: string) => <Splitter label={`${title} track width`} orientation="vertical" value={trackWidth(id)} min={120} max={320} defaultValue={180} onChange={n=>resize(id,n)} />;
  useEffect(()=>{
    const handler=(event:Event)=>{
      const d=(event as CustomEvent<GardenDrag>).detail, el=root.current;if(!el)return;
      if(d.phase==='cancel'){setMarker(null);return;}
      const bounds=el.getBoundingClientRect(); if(d.x<bounds.left || d.x>bounds.right || d.y<bounds.top || d.y>bounds.bottom){setMarker(null);return;}
      const goals=Array.from(el.querySelectorAll<HTMLElement>(':scope > .session-goal'));
      let index=goals.findIndex(g=>d.x<g.getBoundingClientRect().left+g.getBoundingClientRect().width/2);if(index<0)index=goals.length;
      const sections=Array.from(el.querySelectorAll<HTMLElement>(':scope > .channel')); const last=sections.at(-1); const x=index<goals.length?goals[index].getBoundingClientRect().left:last?Math.min(bounds.right-2,last.getBoundingClientRect().right+2):bounds.left+2;
      if(d.phase==='move'){setMarker({x,top:bounds.top,height:bounds.height});return;}
      setMarker(null);
      if(d.type==='item')onAdd(d.id,index);
      else {const from=tracks.findIndex(t=>t.id===d.id); if(from>=0){const target=Math.max(0,Math.min(tracks.length-1,index>(from)?index-1:index));if(target!==from)onReorder(d.id,target);}}
    };
    window.addEventListener('garden-ui-drag',handler);return()=>window.removeEventListener('garden-ui-drag',handler);
  },[tracks,onAdd,onReorder]);
  const detailAction=(id:string):ContextAction=>({id:'detail',label:'Open Detail',run:()=>onOpenDetail?.(id)});
  const jobActions=(track:SessionTrack,entry:SessionEntry):ContextAction[]=>[
    {id:'inspect',label:'Inspect',run:()=>onSelect(entry.id)},
    {id:'expand',label:entry.expanded?'Collapse Job':'Expand Job',shortcut:'↵',run:()=>onExpand(track.id,entry.id)},
    ...(onOpenDetail?[detailAction(entry.id)]:[]),{id:'copy',label:'Copy reference',separator:true,run:()=>copyReference(entry.id)}];
  const slot=(id:string,title:string,color:string|undefined,actions:ContextAction[],expanded=false,expand?:()=>void)=><div className={`slot session-slot ${selected===id?'selected':''} ${expanded?'expanded':''}`} style={{background:color||'#8E877E'}}>
    <button className="slot-select" title={title} aria-label={title} aria-pressed={selected===id} aria-expanded={expand?expanded:undefined} onClick={()=>onSelect(id)} onDoubleClick={expand} onContextMenu={e=>context.show(e,actions,()=>onSelect(id))} onKeyDown={e=>{context.key(e,actions,()=>onSelect(id));if(expand && e.key==='Enter' && !e.shiftKey){e.preventDefault();expand();}}} />
  </div>;
  return <div ref={root} className="channels session-tracks" role="region" aria-label="Session tracks" tabIndex={0} onContextMenu={e=>context.show(e,emptyActions)} onKeyDown={e=>context.key(e,emptyActions)}
    onDragOver={e=>{if(Array.from(e.dataTransfer.types).includes('application/garden-item'))e.preventDefault();}}
    onDrop={e=>{const id=e.dataTransfer.getData('application/garden-item');if(id){e.preventDefault();onAdd(id);}}}>
    {context.menu}{marker && createPortal(<div className="garden-drop-marker" style={{left:marker.x,top:marker.top,height:marker.height}}/>,document.body)}
    {tracks.map((track,index)=>{
      const actions:ContextAction[]=[{id:'inspect',label:'Inspect',run:()=>onSelect(track.id)}, {id:'left',label:'Move left',disabled:index===0,run:()=>onReorder(track.id,index-1)}, {id:'right',label:'Move right',disabled:index===tracks.length-1,run:()=>onReorder(track.id,index+1)}, {id:'width',label:'Reset width',run:()=>resize(track.id,180)}, {id:'remove',label:'Remove from Session',separator:true,run:()=>onRemove(track.id)}];
      return <React.Fragment key={track.id}>
        <section style={size(track.id)} className={`channel session-goal ${selected===track.id?'active':''}`} aria-label={`${track.title} track`}>
          <header tabIndex={0} onPointerDown={e=>beginGardenDrag(e,'track',track.id,track.title)} onContextMenu={e=>context.show(e,actions,()=>onSelect(track.id))} onKeyDown={e=>context.key(e,actions,()=>onSelect(track.id))}>
            <button title={track.title} aria-pressed={selected===track.id} onClick={()=>onSelect(track.id)}>{track.title}</button>
          </header>
          {track.state && track.state!=='fresh' && <span className="session-status" role="status">{track.state}</span>}
          <div className="slots">{track.entries.map(entry=><React.Fragment key={entry.id}>{slot(entry.id,entry.title,entry.color,jobActions(track,entry),!!entry.expanded,entry.hasChildren?()=>onExpand(track.id,entry.id):undefined)}</React.Fragment>)}</div>
        </section>{resizeHandle(track.id,track.title)}
        {track.entries.filter(entry=>entry.expanded).map(entry=>{
          const childActions:ContextAction[]=[{id:'inspect',label:'Inspect',run:()=>onSelect(entry.id)}, {id:'width',label:'Reset width',run:()=>resize(`child:${entry.id}`,180)}, {id:'collapse',label:'Collapse channel',separator:true,run:()=>onExpand(track.id,entry.id)}];
          return <React.Fragment key={entry.id}><section style={size(`child:${entry.id}`)} className="channel session-child-track" aria-label={`${entry.title} Work Items track`}>
            <header tabIndex={0} onContextMenu={e=>context.show(e,childActions,()=>onSelect(entry.id))} onKeyDown={e=>context.key(e,childActions,()=>onSelect(entry.id))}><button title={entry.title} aria-pressed={selected===entry.id} onClick={()=>onSelect(entry.id)}>{entry.title}</button></header>
            {entry.state && entry.state!=='fresh' && <span className="session-status" role="status">{entry.state}</span>}
            <div className="slots">{entry.children?.map(child=>{const acts:ContextAction[]=[{id:'inspect',label:'Inspect',run:()=>onSelect(child.id)},...(onOpenDetail?[detailAction(child.id)]:[]),{id:'copy',label:'Copy reference',separator:true,run:()=>copyReference(child.id)}];return <React.Fragment key={child.id}>{slot(child.id,child.title,child.color,acts)}</React.Fragment>})}</div>
          </section>{resizeHandle(`child:${entry.id}`,`${entry.title} Work Items`)}</React.Fragment>;
        })}
      </React.Fragment>;
    })}
    {!tracks.length && <div className="session-empty">Add a Goal from the Library, or drag it here.</div>}
  </div>;
}

export interface TimelineTrack {
  id: string;
  title: string;
  children?: TimelineTrack[];
  events?: {
    id: string;
    title: string;
    start: number;
    end: number;
    state: "recorded" | "planned" | "hypothetical";
  }[];
}
export function Timeline({
  tracks,
  time,
  onTime,
  onSelect,
}: {
  tracks: TimelineTrack[];
  time: number;
  onTime: (n: number) => void;
  onSelect: (id: string) => void;
}) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState(0);
  const [hidden, setHidden] = useState<string[]>([]);
  const [collapsed, setCollapsed] = useState<string[]>([]);
  const render = (track: TimelineTrack, depth = 0): React.ReactNode => (
    <div key={track.id} className="track">
      <div className="track-label" style={{ paddingLeft: depth * 12 }}>
        {track.children && (
          <button
            aria-label={`Expand ${track.title}`}
            aria-expanded={!collapsed.includes(track.id)}
            onClick={() =>
              setCollapsed((c) =>
                c.includes(track.id)
                  ? c.filter((x) => x !== track.id)
                  : [...c, track.id],
              )
            }
          >
            {collapsed.includes(track.id) ? "▸" : "▾"}
          </button>
        )}
        <span>{track.title}</span>
        <button
          aria-label={`Toggle ${track.title} events`}
          aria-pressed={!hidden.includes(track.id)}
          onClick={() =>
            setHidden((h) =>
              h.includes(track.id)
                ? h.filter((x) => x !== track.id)
                : [...h, track.id],
            )
          }
        >
          {hidden.includes(track.id) ? "Show" : "Hide"}
        </button>
      </div>
      {!hidden.includes(track.id) && (
        <div className="track-lane">
          {track.events?.map((e) => (
            <button
              key={e.id}
              className={`clip ${e.state}`}
              style={{
                left: `${(e.start - pan) * zoom}%`,
                width: `${(e.end - e.start) * zoom}%`,
              }}
              onClick={() => onSelect(e.id)}
              aria-label={`${e.title}, ${e.state}, ${e.start} to ${e.end}`}
            >
              {e.title}
            </button>
          ))}
          <div
            className="playhead"
            style={{ left: `${(time - pan) * zoom}%` }}
          />
        </div>
      )}
      {!collapsed.includes(track.id) &&
        track.children?.map((t) => render(t, depth + 1))}
    </div>
  );
  return (
    <div className="timeline">
      <div className="timeline-controls">
        <Field label="Playhead">
          <input
            type="range"
            min="0"
            max="100"
            value={time}
            onChange={(e) => onTime(+e.target.value)}
          />
        </Field>
        <output>Time {time}</output>
        <Field label="Timeline zoom">
          <input
            type="range"
            min="1"
            max="4"
            step=".25"
            value={zoom}
            onChange={(e) => setZoom(+e.target.value)}
          />
        </Field>
        <Field label="Timeline pan">
          <input
            type="range"
            min="0"
            max="75"
            value={pan}
            onChange={(e) => setPan(+e.target.value)}
          />
        </Field>
      </div>
      <div className="time-axis">
        <span>{pan}</span>
        <span>{Math.round(pan + 25 / zoom)}</span>
        <span>{Math.round(pan + 50 / zoom)}</span>
        <span>{Math.round(pan + 75 / zoom)}</span>
        <span>{Math.round(pan + 100 / zoom)}</span>
      </div>
      {tracks.map((t) => render(t))}
      <p className="legend">
        <span className="recorded">Recorded</span>
        <span className="planned">Planned</span>
        <span className="hypothetical">Hypothetical</span> · Supplied by the
        application
      </p>
    </div>
  );
}
export interface ToolSurface {
  id: string;
  title: string;
  context: Readonly<Record<string, string>>;
  modal: boolean;
  actions?: { id: string; title: string; run: () => void }[];
  onLifecycle?: (event: "open" | "focus" | "close") => void;
}
export function ToolWindow({
  tool,
  children,
  onClose,
}: {
  tool: ToolSurface;
  children: React.ReactNode;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const previous = useRef<HTMLElement | null>(null);
  useEffect(() => {
    previous.current = document.activeElement as HTMLElement;
    ref.current?.focus();
    tool.onLifecycle?.("open");
    return () => {
      previous.current?.focus();
      tool.onLifecycle?.("close");
    };
  }, [tool.id]);
  return (
    <div className={tool.modal ? "tool-backdrop" : "tool-layer"}>
      <div
        ref={ref}
        role="dialog"
        aria-modal={tool.modal || undefined}
        aria-label={tool.title}
        tabIndex={-1}
        className="tool-window"
        onFocus={() => tool.onLifecycle?.("focus")}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.stopPropagation();
            onClose();
          }
          if (tool.modal && e.key === "Tab") {
            const controls = Array.from(
              ref.current?.querySelectorAll<HTMLElement>(
                'button,input,textarea,select,[tabindex="0"]',
              ) || [],
            ).filter((e) => !e.hasAttribute("disabled"));
            const first = controls[0],
              last = controls.at(-1);
            if (
              e.shiftKey &&
              (document.activeElement === first ||
                document.activeElement === ref.current)
            ) {
              e.preventDefault();
              last?.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
              e.preventDefault();
              first?.focus();
            }
          }
        }}
      >
        <header>
          <h2>{tool.title}</h2>
          <button aria-label="Close tool" onClick={onClose}>
            ×
          </button>
        </header>
        {children}
        <footer>
          {tool.actions?.map((a) => (
            <button key={a.id} onClick={a.run}>
              {a.title}
            </button>
          ))}
        </footer>
      </div>
    </div>
  );
}
export interface Reference {
  id: string;
  title: string;
  url?: string;
  file?: File;
}
export function ReferenceInput({
  onIntent,
}: {
  onIntent: (r: Reference) => void;
}) {
  const [title, setTitle] = useState("");
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");
  return (
    <div>
      <Field label="Select a file reference">
        <input
          type="file"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file)
              onIntent({ id: crypto.randomUUID(), title: file.name, file });
          }}
        />
      </Field>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          try {
            const u = new URL(url);
            if (
              !["https:", "http:"].includes(u.protocol) ||
              u.username ||
              u.password
            )
              throw Error();
            onIntent({
              id: crypto.randomUUID(),
              title: title || u.hostname,
              url: u.href,
            });
            setTitle("");
            setUrl("");
            setError("");
          } catch {
            setError("Enter a valid HTTP(S) reference.");
          }
        }}
      >
        <Field label="Reference title">
          <input value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Reference URL" error={error}>
          <input
            type="url"
            required
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </Field>
        <button>Add reference</button>
      </form>
      <small>
        Selection emits an intent. Storage belongs to the application.
      </small>
    </div>
  );
}
/** Labelled semantic content without assuming a domain schema. */
export function SemanticSection({ label, children }: { label: string; children: React.ReactNode }) {
  return <section className="semantic-section"><h3>{label}</h3><div>{children}</div></section>;
}

export function Inspector({
  properties,
}: {
  properties: { label: string; value: React.ReactNode }[];
}) {
  return (
    <dl className="properties">
      {properties.map((p) => (
        <React.Fragment key={p.label}>
          <dt>{p.label}</dt>
          <dd>{p.value}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

export * from "./contracts";

export function Launcher({
  destinations,
}: {
  destinations: import("./contracts").LauncherDestination[];
}) {
  return (
    <nav aria-label="Application destinations" className="launcher">
      {destinations.map((d) => (
        <button key={d.id} onClick={d.onOpen}>
          <strong>{d.title}</strong>
          {d.description && <small>{d.description}</small>}
        </button>
      ))}
    </nav>
  );
}
export function ActionMenu({
  label,
  actions,
}: {
  label: string;
  actions: {
    id: string;
    title: string;
    onSelect: () => void;
    disabled?: boolean;
  }[];
}) {
  const ref = useRef<HTMLDetailsElement>(null),
    popup = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false),
    [position, setPosition] = useState({ left: 0, top: 0 });
  const close = (focus = false) => {
    ref.current?.removeAttribute("open");
    setOpen(false);
    if (focus) ref.current?.querySelector("summary")?.focus();
  };
  useEffect(() => {
    if (!open) return;
    popup.current
      ?.querySelector<HTMLButtonElement>("button:not(:disabled)")
      ?.focus();
    const outside = (e: PointerEvent) => {
      if (
        !ref.current?.contains(e.target as Node) &&
        !popup.current?.contains(e.target as Node)
      )
        close();
    };
    const moved = () => close();
    document.addEventListener("pointerdown", outside);
    window.addEventListener("resize", moved);
    return () => {
      document.removeEventListener("pointerdown", outside);
      window.removeEventListener("resize", moved);
    };
  }, [open]);
  return (
    <details
      ref={ref}
      className="action-menu"
      onToggle={(e) => {
        const isOpen = e.currentTarget.open;
        if (isOpen) {
          const r = e.currentTarget
            .querySelector("summary")!
            .getBoundingClientRect();
          setPosition({
            left: Math.max(2, Math.min(window.innerWidth - 166, r.right - 164)),
            top: Math.max(
              2,
              Math.min(r.bottom, window.innerHeight - actions.length * 30 - 8),
            ),
          });
        }
        setOpen(isOpen);
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          close(true);
        }
      }}
    >
      <summary aria-label={label} title={label}>
        <span aria-hidden="true">⋯</span>
      </summary>
      {open &&
        createPortal(
          <div
            ref={popup}
            className="action-popup"
            role="group"
            aria-label={label}
            style={position}
          >
            {actions.map((a) => (
              <button
                key={a.id}
                disabled={a.disabled}
                onClick={() => {
                  a.onSelect();
                  close(true);
                }}
              >
                {a.title}
              </button>
            ))}
          </div>,
          document.body,
        )}
    </details>
  );
}

export { Splitter, type SplitterProps } from "./Splitter";
export { RelationshipGraph, relationshipLayers, relationshipEmphasis, type RelationshipNode, type RelationshipEdge } from './RelationshipGraph';
