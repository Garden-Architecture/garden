import React, { useRef, useState } from "react";

// Supplied by an independently authenticated participant Runtime, not Browser
// chrome. This interface carries no credentials and grants no authority.
export interface GardenReference { tenant: string; ledger: string; id: string }
export interface NavigationItem { reference: GardenReference; title: string; hasChildren: boolean }
export interface NavigationPage { root: GardenReference; position: number; complete: boolean; children: NavigationItem[] }
export interface JobStatement { actor?: string; situation?: string; motivation?: string; expectedOutcome?: string; statement?: string }
export interface RecordDetail { reference: GardenReference; position: number; title: string; kind?: "product" | "goal" | "job" | "work-item" | "organisation-goal"; description?: string; purpose?: string; outcome?: string; measures?: string[]; jobToBeDone?: JobStatement; status?: string; statusLabel?: string; historicalStatus?: string; acceptance?: string; acceptanceCriteria?: string[]; acceptanceState?: "available" | "conflict"; evidence?: string; evidenceLabel?: string; dependencies?: string[]; associationsState?: "fresh" | "restricted" | "unavailable"; relationships?: {id:string;type:string;target:string}[]; materials?: {id:string;title:string;reference:string}[] }
export type RuntimeResult<T> = { state: "fresh" | "stale"; value: T } | { state: "restricted" | "unavailable" | "incomplete" };
export interface OrganisationContext {
  products?: { reference:GardenReference; title:string; position:number }[];
  nodes: { reference:GardenReference; title:string; kind:"organisation-goal"; position:number; visualLevel?:number }[];
  relationships: { reference:GardenReference; position:number; from:GardenReference; to:GardenReference; type:"contributes-to" }[];
  sources?: Record<'product'|'organisation',{state:'fresh'|'incomplete'|'restricted'|'unavailable';position?:number}>;
}
export interface GardenRuntimeReader {
  organisation?(): Promise<RuntimeResult<OrganisationContext>>;
  children(reference: GardenReference): Promise<RuntimeResult<NavigationPage>>;
  detail(reference: GardenReference): Promise<RuntimeResult<RecordDetail>>;
}
function same(a: GardenReference, b: GardenReference): boolean { return a.tenant === b.tenant && a.ledger === b.ledger && a.id === b.id; }

function Branch({ item, runtime, select }: { item: NavigationItem; runtime: GardenRuntimeReader; select: (ref: GardenReference) => void }) {
  const [page, setPage] = useState<NavigationPage>();
  const [state, setState] = useState("not loaded");
  const sequence = useRef(0);
  async function expand() {
    const request = ++sequence.current;
    setPage(undefined); setState("loading");
    try {
      const response = await runtime.children(item.reference);
      if (request !== sequence.current) return;
      if (response.state !== "fresh" && response.state !== "stale") { setState(response.state); return; }
      if (!same(response.value.root, item.reference) || !Number.isSafeInteger(response.value.position) || response.value.position < 0 || response.value.children.some((child) => child.reference.tenant !== item.reference.tenant || child.reference.ledger !== item.reference.ledger)) { setState("unavailable"); return; }
      setPage(response.value); setState(response.state);
    } catch { if (request === sequence.current) setState("unavailable"); }
  }
  return <li>
    <button type="button" onClick={() => select(item.reference)}>{item.title}</button>
    {item.hasChildren && <button type="button" aria-label={`Expand ${item.title}`} onClick={expand}>Expand</button>}
    {state !== "not loaded" && <small> {state}</small>}
    {page && <><ul>{page.children.map((child) => <Branch key={`${child.reference.tenant}/${child.reference.ledger}/${child.reference.id}`} item={child} runtime={runtime} select={select}/>)}</ul>{!page.complete && <p>More items are available; this view is incomplete.</p>}</>}
  </li>;
}

// A Tool surface prepared for a Runtime reader. It is not connected to an
// operational Garden, and is separate from the reusable domain-neutral UI.
export function GardenExplorer({ root, runtime }: { root: NavigationItem; runtime: GardenRuntimeReader }) {
  const [detail, setDetail] = useState<RecordDetail>();
  const [state, setState] = useState("Select an item");
  const sequence = useRef(0);
  async function select(reference: GardenReference) {
    const request = ++sequence.current;
    setDetail(undefined); setState("loading");
    try {
      const response = await runtime.detail(reference);
      if (request !== sequence.current) return;
      if (response.state !== "fresh" && response.state !== "stale") { setState(response.state); return; }
      if (!same(response.value.reference, reference) || !Number.isSafeInteger(response.value.position) || response.value.position < 0) { setState("unavailable"); return; }
      setDetail(response.value); setState(response.state);
    } catch { if (request === sequence.current) setState("unavailable"); }
  }
  return <section aria-label="Garden Explorer" className="garden-explorer">
    <div className="garden-tree"><ul><Branch key={`${root.reference.tenant}/${root.reference.ledger}/${root.reference.id}`} item={root} runtime={runtime} select={select}/></ul></div>
    <article aria-label="Selected item" className="garden-detail"><p>{state}</p>{detail && <><h2>{detail.title}</h2>{detail.status && <p>Status: {detail.status}</p>}{detail.historicalStatus && <p>Historical status: {detail.historicalStatus}</p>}{detail.description && <p>{detail.description}</p>}{detail.acceptance && <p>Outcome check: {detail.acceptance}</p>}{detail.evidence && <p>Historical evidence and remaining work: {detail.evidence}</p>}<small>Recorded position: {detail.position}</small></>}</article>
  </section>;
}
