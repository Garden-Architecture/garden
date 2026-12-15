import React, { useEffect, useRef, useState } from "react";
import { categoryFor } from "./categories";
import { Inspector, Library, SemanticSection, SessionTracks, Splitter, RelationshipGraph, relationshipEmphasis, useContextMenu, type ContextAction, type SessionTrack, type RelationshipNode, type RelationshipEdge } from "@garden/ui";
import type { GardenReference, GardenRuntimeReader, NavigationItem, RecordDetail, OrganisationContext } from "./explorer";

function readSize(key: string, fallback: number, min: number, max: number): number {
  try { const n = Number(localStorage.getItem(`garden-explorer-size:${key}`)); return n >= min && n <= max ? n : fallback; } catch { return fallback; }
}
function saveSize(key: string, value: number, set: (n:number)=>void) { set(value); try { localStorage.setItem(`garden-explorer-size:${key}`, String(value)); } catch { /* local preference only */ } }

/** Product-specific composition of generic Session controls. All layout changes
 * remain local; Runtime requests below are read-only interests and reads. */
export function ProductSession({ tenant, runtime }: { tenant: string; runtime: GardenRuntimeReader }) {
  const panelMenu = useContextMenu();
  const [layoutRevision, setLayoutRevision] = useState(0);
  const [product, setProduct] = useState<string>("");
  const [goals, setGoals] = useState<NavigationItem[]>([]);
  const [libraryState, setLibraryState] = useState("loading");
  const [tracks, setTracks] = useState<SessionTrack[]>([]);
  const [selected, setSelected] = useState<string>();
  const [detail, setDetail] = useState<RecordDetail>();
  const [detailState, setDetailState] = useState("Select a Goal, Job or Work Item");
  const [organisationOpen, setOrganisationOpen] = useState(()=>{try{return localStorage.getItem("garden-explorer-organisation-open")!=="false";}catch{return true;}});
  const [organisationHeight, setOrganisationHeight] = useState(()=>readSize("organisation",112,48,320));
  const [organisation, setOrganisation] = useState<OrganisationContext>();
  const [organisationState, setOrganisationState] = useState("unavailable");
  const [productRecords, setProductRecords] = useState<RecordDetail[]>([]);
  const [productStates, setProductStates] = useState<string[]>([]);
  const [graphSelected, setGraphSelected] = useState<string>();
  const pendingProduct = useRef<GardenReference | undefined>(undefined);
  const [libraryOpen, setLibraryOpen] = useState(true);
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [detailOpen, setDetailOpen] = useState(true);
  const [libraryWidth, setLibraryWidth] = useState(() => readSize("library", 248, 220, 340));
  const [inspectorWidth, setInspectorWidth] = useState(() => readSize("inspector", 272, 248, 360));
  const [detailHeight, setDetailHeight] = useState(() => readSize("detail", 188, 152, 320));
  const generation = useRef(0);
  const selectionSequence = useRef(0);
  const reference = (id: string): GardenReference => ({ tenant, ledger: "product", id });
  const layoutKey = `garden-explorer-session-v1:${tenant}:${product}`;
  function saveLayout(items: SessionTrack[]) {
    try { localStorage.setItem(layoutKey, JSON.stringify(items.map(item => item.id))); } catch { /* Local preferences can be unavailable. */ }
  }
  function readLayout(available: NavigationItem[]): NavigationItem[] {
    try {
      const saved: unknown = JSON.parse(localStorage.getItem(layoutKey) || "[]");
      if (!Array.isArray(saved)) return [];
      const found = new Set<string>();
      return saved.slice(0, 50).flatMap(id => {
        if (typeof id !== "string" || found.has(id)) return [];
        const goal = available.find(item => item.reference.id === id);
        if (!goal) return [];
        found.add(id); return [goal];
      });
    } catch { return []; }
  }
  function expandedIds(): string[] {
    try { const value: unknown = JSON.parse(localStorage.getItem(`${layoutKey}:expanded`) || "[]"); return Array.isArray(value) ? value.filter((x): x is string => typeof x === "string").slice(0, 50) : []; } catch { return []; }
  }
  function rememberExpansion(id: string, expanded: boolean) {
    try { const current = expandedIds().filter(x=>x!==id); if (expanded) current.push(id); localStorage.setItem(`${layoutKey}:expanded`, JSON.stringify(current)); } catch { /* local preference only */ }
  }
  function loadTrack(goal: NavigationItem, version: number) {
    const id = goal.reference.id;
    runtime.children(goal.reference).then(result => {
      if (generation.current !== version) return;
      if (result.state === "fresh" || result.state === "stale") {
        const restored = new Set(expandedIds());
        const entries = result.value.children.map(item => ({ id: item.reference.id, title: item.title, color: categoryFor(item.title, categoryFor(goal.title)).color, hasChildren: item.hasChildren, expanded: item.hasChildren && restored.has(item.reference.id), state: item.hasChildren && restored.has(item.reference.id) ? "loading" : undefined }));
        setTracks(current => current.map(track => track.id !== id ? track : { ...track, state: result.value.complete ? result.state : "incomplete", entries }));
        for (const entry of entries.filter(e=>e.expanded)) runtime.children(reference(entry.id)).then(children => {
          if (generation.current !== version) return;
          setTracks(current=>current.map(t=>t.id!==id?t:{...t, entries:t.entries.map(e=>e.id!==entry.id?e:children.state === "fresh" || children.state === "stale" ? {...e, state:children.value.complete?children.state:"incomplete", children:children.value.children.map(child=>({id:child.reference.id,title:child.title,color:categoryFor(child.title,categoryFor(entry.title,categoryFor(goal.title))).color}))} : {...e,state:children.state})}));
        }).catch(()=>{ if(generation.current===version) setTracks(current=>current.map(t=>t.id!==id?t:{...t,entries:t.entries.map(e=>e.id===entry.id?{...e,state:"unavailable"}:e)})); });
      } else setTracks(current => current.map(track => track.id !== id ? track : {...track,state:result.state}));
    }).catch(() => { if (generation.current === version) setTracks(current => current.map(t => t.id === id ? { ...t, state: "unavailable" } : t)); });
  }

  useEffect(()=>{
    let active=true; setProductRecords([]);setProductStates([]);setOrganisation(undefined);
    if(runtime.organisation)runtime.organisation().then(r=>{
      if(!active)return;
      if(r.state==="fresh"||r.state==="stale") {
        setOrganisation(r.value); setOrganisationState(r.value.sources?.organisation.state ?? r.state);
        const products=(r.value.products??[]).map(p=>({...p,kind:'product' as const}));
        setProductRecords(products); setProductStates([r.value.sources?.product.state ?? r.state]);
        setProduct(current=>products.some(p=>p.reference.id===current)?current:(products[0]?.reference.id??""));
      } else {setOrganisationState(r.state);setProduct("");}
    }).catch(()=>{if(active){setOrganisationState("unavailable");setProduct("");}});
    else setOrganisationState("not configured");
    return()=>{active=false;};
  },[tenant,runtime]);

  useEffect(() => {
    const version = ++generation.current;
    ++selectionSequence.current;
    setGoals([]); setTracks([]); setSelected(undefined); setDetail(undefined);
    setLibraryState("loading"); setDetailState("Select a Goal, Job or Work Item");
    if(!product){setLibraryState('Select an available Product');return;}
    const pending=pendingProduct.current; if(pending && pending.id===product){pendingProduct.current=undefined;selectReference(pending);}
    runtime.children(reference(product)).then(result => {
      if (generation.current !== version) return;
      if (result.state === "fresh" || result.state === "stale") {
        setGoals(result.value.children); setLibraryState(result.value.complete ? result.state : "incomplete");
        const restored = readLayout(result.value.children);
        setTracks(restored.map(goal => ({ id: goal.reference.id, title: goal.title, state: "loading", entries: [] })));
        restored.forEach(goal => loadTrack(goal, version));
      } else setLibraryState(result.state);
    }).catch(() => { if (generation.current === version) setLibraryState("unavailable"); });
    return () => { ++generation.current; };
  }, [tenant, product, runtime]);

  function select(id: string) { setGraphSelected(undefined); selectReference(reference(id)); }
  function selectReference(ref: GardenReference) {
    const id=ref.id;
    const version = generation.current, sequence = ++selectionSequence.current;
    setSelected(id); setDetail(undefined); setDetailState("loading");
    runtime.detail(ref).then(result => {
      if (generation.current !== version || selectionSequence.current !== sequence) return;
      if (result.state === "fresh" || result.state === "stale") { setDetail(result.value); setDetailState(result.state); }
      else setDetailState(result.state);
    }).catch(() => { if (generation.current === version && selectionSequence.current === sequence) setDetailState("unavailable"); });
  }
  function addGoal(id: string, index?: number) {
    const goal = goals.find(item => item.reference.id === id);
    if (!goal || tracks.some(track => track.id === id)) return;
    const version = generation.current;
    setTracks(current => {
      if (current.some(t => t.id === id)) return current;
      const next = [...current]; next.splice(Math.max(0,Math.min(index ?? next.length,next.length)),0,{ id, title: goal.title, state: "loading", entries: [] });
      saveLayout(next); return next;
    });
    loadTrack(goal, version);
  }
  function expandJob(trackId: string, id: string) {
    const job = tracks.find(t => t.id === trackId)?.entries.find(e => e.id === id);
    if (!job) return;
    if (job.expanded) { rememberExpansion(id, false); setTracks(current => current.map(t => t.id !== trackId ? t : { ...t, entries: t.entries.map(e => e.id === id ? { ...e, expanded: false } : e) })); return; }
    const version = generation.current;
    rememberExpansion(id, true);
    setTracks(current => current.map(t => t.id !== trackId ? t : { ...t, entries: t.entries.map(e => e.id === id ? { ...e, expanded: true, state: "loading" } : e) }));
    runtime.children(reference(id)).then(result => {
      if (generation.current !== version) return;
      setTracks(current => current.map(t => t.id !== trackId ? t : { ...t, entries: t.entries.map(e => e.id !== id ? e : result.state === "fresh" || result.state === "stale"
        ? { ...e, state: result.value.complete ? result.state : "incomplete", children: result.value.children.map(item => ({ id: item.reference.id, title: item.title, color: categoryFor(item.title, categoryFor(job.title, categoryFor(tracks.find(t=>t.id===trackId)?.title || ""))).color })) }
        : { ...e, state: result.state }) }));
    }).catch(() => { if (generation.current === version) setTracks(current => current.map(t => t.id !== trackId ? t : { ...t, entries: t.entries.map(e => e.id === id ? { ...e, state: "unavailable" } : e) })); });
  }
  function reorder(id: string, index: number) {
    setTracks(current => { const from = current.findIndex(t => t.id === id); if (from < 0 || index < 0 || index >= current.length) return current; const next = [...current]; const [item] = next.splice(from, 1); next.splice(index, 0, item); saveLayout(next); return next; });
  }
  const panelActions = (name:"library"|"inspector"|"detail"): ContextAction[] => [
    {id:"hide",label:"Hide panel",run:()=>{ if(name==="library")setLibraryOpen(false);else if(name==="inspector")setInspectorOpen(false);else setDetailOpen(false); }},
    {id:"size",label:"Reset size",run:()=>{ if(name==="library")saveSize("library",248,setLibraryWidth);else if(name==="inspector")saveSize("inspector",272,setInspectorWidth);else saveSize("detail",188,setDetailHeight); }},
  ];
  const resetLayout = () => { saveSize("library",248,setLibraryWidth);saveSize("inspector",272,setInspectorWidth);saveSize("detail",188,setDetailHeight);try {localStorage.removeItem(`${layoutKey}:widths-v2`);} catch {} setLayoutRevision(x=>x+1); };
  const emptyActions: ContextAction[] = [
    {id:"library",label:"Show Library",disabled:libraryOpen,run:()=>setLibraryOpen(true)},
    {id:"inspector",label:"Show Inspector",disabled:inspectorOpen,run:()=>setInspectorOpen(true)},
    {id:"detail",label:"Show Detail",disabled:detailOpen,run:()=>setDetailOpen(true)},
    {id:"reset",label:"Reset layout",separator:true,run:resetLayout},
  ];
  const properties = detail ? [
    { label: "Identity", value: detail.reference.id },
    { label: "Authority", value: `${detail.reference.tenant} / ${detail.reference.ledger}` },
    { label: "Recorded position", value: String(detail.position) },
  ] : [];
  const immediateTitle = goals.find(g=>g.reference.id===selected)?.title || tracks.flatMap(t=>[t,...t.entries.flatMap(e=>[e,...(e.children || [])])]).find(x=>x.id===selected)?.title;
  const graphKey=(ref:GardenReference)=>JSON.stringify([ref.tenant,ref.ledger,ref.id]);
  const graphReferences=[...productRecords.map(d=>d.reference),...(organisation?.nodes.map(n=>n.reference)||[])];
  const graphNodes:RelationshipNode[]=[...productRecords.map(d=>({id:graphKey(d.reference),title:d.title,layer:"terminal" as const})),...(organisation?.nodes.map(n=>({id:graphKey(n.reference),title:n.title,layer:"primary" as const,visualLevel:n.visualLevel}))||[])];
  const graphEdges:RelationshipEdge[]=(organisation?.relationships||[]).filter(r=>r.type==="contributes-to").map(r=>({id:graphKey(r.reference),from:graphKey(r.from),to:graphKey(r.to)}));
  const graphRelations=relationshipEmphasis(graphNodes,graphEdges,graphSelected);
  const relatedDirect=graphNodes.filter(n=>graphRelations.get(n.id)==="direct");
  const relatedIndirect=graphNodes.filter(n=>graphRelations.get(n.id)==="indirect");
  function selectGraph(key:string){const ref=graphReferences.find(r=>graphKey(r)===key);if(!ref)return;setGraphSelected(key);if(ref.ledger==="product" && ref.id!==product){pendingProduct.current=ref;setProduct(ref.id);}else selectReference(ref);}
  function toggleOrganisation(){setOrganisationOpen(v=>{const next=!v;try{localStorage.setItem("garden-explorer-organisation-open",String(next));}catch{}return next;});}
  const kindLabel = detail?.kind === "organisation-goal" ? "Organisational Goal" : detail?.kind === "work-item" ? "Work Item" : detail?.kind ? detail.kind[0].toUpperCase() + detail.kind.slice(1) : "Item";
  return <div className="product-session">{panelMenu.menu}
    <header className="product-session-header"><div className="product-identity"><h1>Garden Explorer</h1><span>Session</span></div>
      <label className="product-choice">Product <select aria-label="Product" value={product} onChange={e => setProduct(e.target.value)}>{!productRecords.length&&<option value="">No Product available</option>}{productRecords.map(p=><option key={p.reference.id} value={p.reference.id}>{p.title}</option>)}</select></label>
      <div className="product-actions"><button aria-pressed={organisationOpen} onClick={toggleOrganisation}>Organisation</button><button disabled={!product} onClick={()=>select(product)}>Inspect Product</button><button aria-pressed={libraryOpen} onClick={()=>setLibraryOpen(v=>!v)}>Library</button><button aria-pressed={inspectorOpen} onClick={()=>setInspectorOpen(v=>!v)}>Inspector</button><button aria-pressed={detailOpen} onClick={()=>setDetailOpen(v=>!v)}>Detail</button></div>
    </header>
    <div className="product-workspace"><div className="product-left-workspace">
      <section className="organisation-panel" style={{height:organisationOpen?organisationHeight:24}} aria-label="Organisation Explorer">
        <header><h2>Organisation</h2><button aria-label={organisationOpen?"Collapse Organisation Explorer":"Expand Organisation Explorer"} aria-expanded={organisationOpen} onClick={toggleOrganisation}>{organisationOpen?"−":"+"}</button></header>
        {organisationOpen && <div className="organisation-content"><RelationshipGraph nodes={graphNodes} edges={graphEdges} selected={graphSelected} onSelect={selectGraph}/><p className="organisation-state" role="status">{organisationState==="not configured"?"Organisational context is not configured.":organisationState!=="fresh"?`Organisational context: ${organisationState}`:""}{productStates.some(x=>x!=="fresh")?" Some Product information is unavailable, restricted or incomplete.":""}</p></div>}
      </section>
      {organisationOpen && <Splitter label="Organisation height" orientation="horizontal" value={organisationHeight} min={48} max={320} defaultValue={112} onChange={n=>saveSize("organisation",n,setOrganisationHeight)}/>}
      <div className="product-session-row">
      {libraryOpen && <><aside className="product-library" id="product-library" style={{width:libraryWidth}} aria-label="Goal Library"><header tabIndex={0} onContextMenu={e=>panelMenu.show(e,panelActions("library"))} onKeyDown={e=>panelMenu.key(e,panelActions("library"))}><h2>Library · Goals</h2></header>
        {libraryState !== "fresh" && <p className="product-state" role="status">{libraryState === "loading" ? "Loading Goals…" : `Goals: ${libraryState}`}</p>}
        <Library items={goals.map(g=>{const primary=categoryFor(g.title), track=tracks.find(t=>t.id===g.reference.id); const categories=(track?.entries || []).flatMap(e=>{const parent=categoryFor(e.title, primary);return [parent,...(e.children || []).map(c=>categoryFor(c.title,parent))]});return {id:g.reference.id,title:g.title,tag:primary.name,color:primary.color,categories};})} selected={selected} onSelect={select} onAdd={addGoal} canAdd={id=>!tracks.some(t=>t.id===id)} addLabel={item=>`Add ${item.title} track`}/>
        <p className="product-hint">Drag a Goal onto the Session or use + to add a track.</p></aside>
        <Splitter label="Library width" orientation="vertical" value={libraryWidth} min={220} max={340} defaultValue={248} onChange={n=>saveSize("library",n,setLibraryWidth)} controls="product-library"/></>}
      <main className="product-canvas"><div className="product-session-heading"><strong>Session</strong><span>{tracks.length} {tracks.length===1 ? "Goal track" : "Goal tracks"} · Jobs in slots</span></div>
        <SessionTracks key={`${layoutKey}:${layoutRevision}`} storageKey={`${layoutKey}:widths-v2`} emptyActions={emptyActions} onOpenDetail={id=>{setDetailOpen(true);select(id);}} tracks={tracks} selected={selected} onSelect={select} onExpand={expandJob} onAdd={addGoal} onRemove={id=>setTracks(current=>{const next=current.filter(t=>t.id!==id);saveLayout(next);return next;})} onReorder={reorder}/>
      </main></div></div>
      {inspectorOpen && <><Splitter label="Inspector width" orientation="vertical" value={inspectorWidth} min={248} max={360} defaultValue={272} onChange={n=>saveSize("inspector",n,setInspectorWidth)} reverse controls="product-inspector"/><aside className="product-inspector" id="product-inspector" style={{width:inspectorWidth}} aria-label="Inspector"><header tabIndex={0} onContextMenu={e=>panelMenu.show(e,panelActions("inspector"))} onKeyDown={e=>panelMenu.key(e,panelActions("inspector"))}><h2>Inspector</h2></header><p className="product-state">{detailState === "fresh" ? "CURRENT CONTEXT" : detailState}</p>{!detail && immediateTitle && <h2>{immediateTitle}</h2>}{detail && <><span className="semantic-kind">{kindLabel}</span><h2>{detail.title}</h2><p className="inspector-identity">{detail.reference.id}</p>{(detail.purpose || detail.outcome || detail.jobToBeDone || (detail.kind === "work-item" && detail.description)) && <SemanticSection label={detail.kind === "product" ? "Purpose" : (detail.kind === "goal" || detail.kind === "organisation-goal") ? "Intended outcome" : detail.kind === "job" ? "Job to be done" : "Intended change"}><p>{detail.purpose || detail.outcome || detail.jobToBeDone?.statement || (detail.kind === "work-item" ? detail.description : "")}</p></SemanticSection>}{detail.status && <SemanticSection label={detail.statusLabel || "Recorded status"}><p>{detail.status}</p></SemanticSection>}{detail.historicalStatus && <SemanticSection label="Historical status"><p>{detail.historicalStatus}</p></SemanticSection>}<details className="semantic-provenance"><summary>Identity &amp; provenance</summary><Inspector properties={properties}/></details></>}</aside></>}
    </div>
    {detailOpen && <><Splitter label="Detail height" orientation="horizontal" value={detailHeight} min={152} max={320} defaultValue={188} onChange={n=>saveSize("detail",n,setDetailHeight)} reverse controls="product-detail"/><section className="product-detail" id="product-detail" style={{height:detailHeight}} aria-label="Detail"><header tabIndex={0} onContextMenu={e=>panelMenu.show(e,panelActions("detail"))} onKeyDown={e=>panelMenu.key(e,panelActions("detail"))}><h2>Detail {detail ? `· ${detail.title}` : ""}</h2></header>{detail ? <div className="product-detail-content"><div className="detail-primary">{detail.kind === "product" && detail.purpose && <SemanticSection label="Purpose"><p>{detail.purpose}</p></SemanticSection>}{(detail.kind === "goal" || detail.kind === "organisation-goal") && detail.outcome && <SemanticSection label="Intended outcome"><p>{detail.outcome}</p></SemanticSection>}{detail.kind === "job" && detail.jobToBeDone && <SemanticSection label="Job to be done">{detail.jobToBeDone.statement ? <p>{detail.jobToBeDone.statement}</p> : Object.entries(detail.jobToBeDone).map(([key,value])=><p key={key}><strong>{key === "expectedOutcome" ? "Expected outcome" : key}:</strong> {value}</p>)}</SemanticSection>}{detail.description && <SemanticSection label={detail.kind === "work-item" ? "Intended change" : "Description"}><p>{detail.description}</p></SemanticSection>}{detail.measures?.length ? <SemanticSection label="Measures"><ul>{detail.measures.map((m,i)=><li key={`${i}-${m}`}>{m}</li>)}</ul></SemanticSection> : null}{detail.acceptance && <SemanticSection label="Outcome check"><p>{detail.acceptance}</p></SemanticSection>}{detail.kind === "work-item" && <SemanticSection label="Acceptance criteria">{detail.acceptanceState === "conflict" ? <p>Recorded criteria conflict; review the source before relying on either version.</p> : detail.acceptanceCriteria?.length ? <ul>{detail.acceptanceCriteria.map((criterion,index)=><li key={`${index}-${criterion}`}>{criterion}</li>)}</ul> : <p>Not recorded in the current Product record.</p>}</SemanticSection>}</div><div className="detail-relations">{graphSelected && (detail.kind === "product" || detail.kind === "organisation-goal") && <SemanticSection label="Organisation relationships">{organisationState !== "fresh" ? <p>Organisational relationship source: {organisationState}.</p> : <>{relatedDirect.length>0 && <p>Direct: {relatedDirect.map(n=>n.title).join(", ")}</p>}{relatedIndirect.length>0 && <p>Indirect: {relatedIndirect.map(n=>n.title).join(", ")}</p>}{relatedDirect.length===0 && relatedIndirect.length===0 && <p>No relationships in the acquired context.</p>}</>}</SemanticSection>}{detail.dependencies?.length ? <SemanticSection label="Source-listed dependencies"><ul>{detail.dependencies.map(id=><li key={id}>{id}</li>)}</ul></SemanticSection> : null}{detail.relationships?.length ? <SemanticSection label="Recorded relationships"><ul>{detail.relationships.map(rel=><li key={rel.id}>{rel.type} · {rel.target}</li>)}</ul></SemanticSection> : null}</div><div className="detail-evidence">{detail.materials?.length ? <SemanticSection label="Material references"><ul>{detail.materials.map(material=><li key={material.id}><strong>{material.title}</strong><br/><small>{material.reference} · content availability not checked</small></li>)}</ul></SemanticSection> : null}{detail.associationsState && detail.associationsState !== "fresh" && <SemanticSection label="Relationships and Materials"><p>{detail.associationsState}</p></SemanticSection>}{detail.evidence && <SemanticSection label={detail.evidenceLabel || "Evidence or acceptance note"}><p>{detail.evidence}</p></SemanticSection>}</div>{!detail.description && !detail.purpose && !detail.outcome && !detail.jobToBeDone && !detail.acceptance && !detail.evidence && <p>No additional detail is available.</p>}</div> : <p className="product-state">{detailState}</p>}</section></>}
  </div>;
}
