import type { GardenReference, GardenRuntimeReader, NavigationPage, OrganisationContext, RecordDetail, RuntimeResult } from "./explorer";

// The application supplies an authenticated Runtime transport. Browser chrome
// never receives or manufactures the participant's credentials or authority.
export interface RuntimeTransport {
  request(action: "navigation" | "record" | "organisation", input: { reference: GardenReference; purpose: string }): Promise<RuntimeResult<unknown>>;
}
const object = (v: unknown): Record<string, unknown> | undefined => v !== null && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : undefined;
const str = (v: unknown): string | undefined => typeof v === "string" && v.length > 0 ? v : undefined;
const position = (v: unknown): number | undefined => typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined;
function qualified(value: Record<string, unknown>, ref: GardenReference): boolean { return value.tenant === ref.tenant && value.ledger === ref.ledger; }

// Adapts the current experimental Runtime response shape to Tool semantics.
// It does not establish a live connection or make the endpoint a standard.
export function createRuntimeReader(transport: RuntimeTransport, purpose: string, tenant?: string): GardenRuntimeReader {
  if (!purpose) throw new Error("Purpose is required");
  const reader: GardenRuntimeReader = {
    async children(reference): Promise<RuntimeResult<NavigationPage>> {
      const response = await transport.request("navigation", { reference, purpose });
      if (response.state === "restricted") return { state: "restricted" };
      if (response.state === "unavailable") return { state: "unavailable" };
      if (response.state === "incomplete") return { state: "incomplete" };
      if (!("value" in response)) return { state: "unavailable" };
      const body = object(response.value), view = object(body?.view), root = object(view?.root);
      const seq = position(view?.position);
      if (!body || !view || !root || !qualified(body, reference) || root.id !== reference.id || seq === undefined || typeof view.complete !== "boolean" || !Array.isArray(view.children)) return { state: "unavailable" };
      const children: NavigationPage["children"] = [];
      for (const candidate of view.children) {
        const child = object(candidate), id = str(child?.id), title = str(child?.title);
        if (!child || !id || !title || typeof child.has_children !== "boolean") return { state: "unavailable" };
        children.push({ reference: { tenant: reference.tenant, ledger: reference.ledger, id }, title, hasChildren: child.has_children });
      }
      return { state: response.state, value: { root: reference, position: seq, complete: view.complete, children } };
    },
    async detail(reference): Promise<RuntimeResult<RecordDetail>> {
      const response = await transport.request("record", { reference, purpose:reference.ledger === 'organisation' ? 'organisation-navigation' : purpose });
      if (response.state === "restricted") return { state: "restricted" };
      if (response.state === "unavailable") return { state: "unavailable" };
      if (response.state === "incomplete") return { state: "incomplete" };
      if (!("value" in response)) return { state: "unavailable" };
      const body = object(response.value), authority = object(body?.authority), node = object(body?.node), meta = object(node?.meta), data = object(meta?.data);
      const seq = position(body?.position), title = str(node?.title), snapshot = object(data?.snapshotMetadata);
      if (!body || !authority || !node || !qualified(authority, reference) || node.node_id !== reference.id || seq === undefined || !title) return { state: "unavailable" };
      const kind = str(meta?.resource_type);
      const description = str(data?.description);
      const productPurpose = str(data?.purpose), outcome = str(data?.outcome);
      const job = object(data?.jobToBeDone);
      const jobToBeDone = str(data?.jobToBeDone) ? { statement: str(data?.jobToBeDone) } : job ? {
        ...(str(job.actor) ? {actor: str(job.actor)} : {}), ...(str(job.situation) ? {situation: str(job.situation)} : {}),
        ...(str(job.motivation) ? {motivation: str(job.motivation)} : {}), ...(str(job.expectedOutcome) ? {expectedOutcome: str(job.expectedOutcome)} : {}),
      } : undefined;
      const status = str(data?.status) ?? str(snapshot?.status);
      const statusLabel = str(data?.status) ? "Recorded status" : str(snapshot?.status) ? "Recorded source status" : undefined;
      const historicalStatus = str(snapshot?.historicalStatus);
      const asCriteria = (value: unknown): string[] | undefined => Array.isArray(value) && value.every(x => typeof x === "string" && x.trim()) ? value : undefined;
      const directCriteria = asCriteria(data?.acceptanceCriteria), snapshotCriteria = asCriteria(snapshot?.acceptanceCriteria);
      const acceptanceState = directCriteria && snapshotCriteria && JSON.stringify(directCriteria) !== JSON.stringify(snapshotCriteria) ? "conflict" : undefined;
      const acceptanceCriteria = acceptanceState ? undefined : directCriteria ?? snapshotCriteria;
      const acceptance = str(snapshot?.sourceOutcomeCheck);
      const evidence = str(snapshot?.historicalEvidenceAndRemainingWork) ?? str(snapshot?.acceptanceEvidence);
      const evidenceLabel = str(snapshot?.historicalEvidenceAndRemainingWork) ? "Historical evidence and remaining work" : str(snapshot?.acceptanceEvidence) ? "Recorded acceptance or evidence note" : undefined;
      const dependencies = Array.isArray(snapshot?.dependencyReferences) ? snapshot.dependencyReferences.filter((x): x is string => typeof x === "string" && !!x) : undefined;
      let associationsState: "fresh" | "restricted" | "unavailable" = body.associationsState === "fresh" || body.associationsState === "restricted" || body.associationsState === "unavailable" ? body.associationsState : "unavailable";
      let relationships: {id:string;type:string;target:string}[] | undefined;
      let materials: {id:string;title:string;reference:string}[] | undefined;
      if (associationsState === "fresh") {
        if (!Array.isArray(body.relationships) || !Array.isArray(body.materials)) associationsState = "unavailable";
        else {
          relationships = body.relationships.flatMap((item: unknown) => { const x=object(item), id=str(x?.id), type=str(x?.type), target=str(x?.target); return id && type && target ? [{id,type,target}] : []; });
          materials = body.materials.flatMap((item: unknown) => { const x=object(item), id=str(x?.id), title=str(x?.title), reference=str(x?.reference); return id && title && reference ? [{id,title,reference}] : []; });
          if (relationships.length !== body.relationships.length || materials.length !== body.materials.length) { associationsState = "unavailable"; relationships = undefined; materials = undefined; }
        }
      }
      const validKind = kind === "product" || kind === "goal" || kind === "job" || kind === "work-item" || kind === "organisation-goal" ? kind : undefined;
      const measures = Array.isArray(data?.measures) && data.measures.every(x=>typeof x==='string'&&x.trim()) ? data.measures as string[] : undefined;
      return { state: response.state, value: { reference, position: seq, title, ...(validKind ? {kind: validKind} : {}), ...(description ? { description } : {}), ...(productPurpose ? {purpose: productPurpose} : {}), ...(outcome ? {outcome} : {}), ...(measures ? {measures} : {}), ...(jobToBeDone ? {jobToBeDone} : {}), ...(status ? { status } : {}), ...(statusLabel ? {statusLabel} : {}), ...(historicalStatus ? { historicalStatus } : {}), ...(acceptance ? { acceptance } : {}), ...(acceptanceCriteria ? {acceptanceCriteria} : {}), ...(acceptanceState ? {acceptanceState} : {}), ...(evidence ? { evidence } : {}), ...(evidenceLabel ? {evidenceLabel} : {}), ...(dependencies?.length ? {dependencies} : {}), ...(associationsState ? {associationsState} : {}), ...(relationships ? {relationships} : {}), ...(materials ? {materials} : {}) } };
    },
  };
  if (tenant) reader.organisation = async (): Promise<RuntimeResult<OrganisationContext>> => {
    const response=await transport.request('organisation',{reference:{tenant,ledger:'product',id:'organisation-perspective'},purpose:'organisation-navigation'});
    if(response.state!=='fresh'&&response.state!=='stale') return {state:response.state};
    const body=object(response.value), sources=object(body?.sources), ps=object(sources?.product), os=object(sources?.organisation);
    const state=(x:unknown):x is 'fresh'|'incomplete'|'restricted'|'unavailable'=>x==='fresh'||x==='incomplete'||x==='restricted'||x==='unavailable';
    if(!body || !ps || !os || !state(ps.state) || !state(os.state) || !Array.isArray(body.products) || !Array.isArray(body.goals) || !Array.isArray(body.assertions)) return {state:'unavailable'};
    const ref=(x:unknown):GardenReference|undefined=>{const r=object(x);return r&&str(r.tenant)&&str(r.ledger)&&str(r.id)?{tenant:r.tenant as string,ledger:r.ledger as string,id:r.id as string}:undefined;};
    const items=(xs:unknown[],ledger:string)=>xs.flatMap(x=>{const n=object(x),r=ref(n?.reference),title=str(n?.title),p=position(n?.position);return r&&r.tenant===tenant&&r.ledger===ledger&&title&&p!==undefined?[{reference:r,title,position:p}]:[];});
    const products=items(body.products,'product'), goals=items(body.goals,'organisation');
    const relationships=body.assertions.flatMap(x=>{const n=object(x),r=ref(n?.reference),from=ref(n?.from),to=ref(n?.to),p=position(n?.position);return r&&r.tenant===tenant&&from&&to&&p!==undefined&&n?.type==='contributes-to'?[{reference:r,from,to,position:p,type:'contributes-to' as const}]:[];});
    if(products.length!==body.products.length||goals.length!==body.goals.length||relationships.length!==body.assertions.length) return {state:'unavailable'};
    return {state:response.state,value:{products,nodes:goals.map(x=>({...x,kind:'organisation-goal' as const})),relationships,sources:{product:{state:ps.state,position:position(ps.position)},organisation:{state:os.state,position:position(os.position)}}}};
  };
  return reader;
}
