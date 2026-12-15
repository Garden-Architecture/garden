import { z } from 'zod';
import type { DomainLedgerRegistry } from '../ledgers/registry.js';
import type { LedgerOperationContext } from '../ledgers/contract.js';

// An exchange view, not a required Runtime storage schema. Source positions
// are independent and do not constitute an atomic multi-Ledger snapshot.
const text = z.string().min(1).max(512);
const reference = z.object({tenant:text,ledger:text,id:text}).strict();
const page = z.object({version:z.literal('1'),tenant:text,ledger:text,position:z.number().int().nonnegative().safe(),nodes:z.array(z.object({node_id:text,title:text,meta:z.record(z.string(),z.unknown())})),next:text.optional()});
type Ref = z.infer<typeof reference>;
export interface OrganisationPerspective {
  products: {reference:Ref;title:string;position:number}[];
  goals: {reference:Ref;title:string;position:number}[];
  assertions: {reference:Ref;position:number;from:Ref;to:Ref;type:'contributes-to'}[];
  sources: Record<'product'|'organisation',{state:'fresh'|'incomplete'|'restricted'|'unavailable';position?:number}>;
}

// The caller requests one bounded page per kind; no entire Ledger or Product
// Tree is acquired. A next page is explicitly incomplete, never silently
// treated as an exhaustive set. No cached bytes are returned after denial.
export async function acquireOrganisationPerspective(registry:DomainLedgerRegistry, context:LedgerOperationContext, authorities:{product:string;organisation:string}, limit=100):Promise<OrganisationPerspective> {
  if (!Number.isInteger(limit) || limit<1 || limit>500) throw new Error('Invalid context limit');
  const out:OrganisationPerspective={products:[],goals:[],assertions:[],sources:{product:{state:'unavailable'},organisation:{state:'unavailable'}}};
  await Promise.all((['product','organisation'] as const).map(async ledger=>{
    const kinds=ledger==='product'?['product','product-contribution']:['organisation-goal','relationship'];
    let sourcePosition:number|undefined;
    let incomplete=false;
    const acquire=async(kind:string, endpoint?:Ref):Promise<z.infer<typeof page>|undefined>=>{
      const result=await registry.route(ledger,'read',{records:{kind,authority:authorities[ledger],purpose:'organisation-navigation',limit,...(!endpoint?{summary:true}:{direction:'from',endpoint}),...(sourcePosition===undefined?{}:{position:sourcePosition})}},context);
      if(!result.ok) {out.sources[ledger]={state:result.error.code==='restricted'||result.error.code==='policy-denied'?'restricted':'unavailable'};return;}
      const parsed=page.safeParse(result.value);
      if(!parsed.success || parsed.data.tenant!==context.tenantId || parsed.data.ledger!==ledger || (sourcePosition!==undefined&&parsed.data.position!==sourcePosition)) {out.sources[ledger]={state:'unavailable'};return;}
      sourcePosition=parsed.data.position; if(parsed.data.next) incomplete=true; return parsed.data;
    };
    const entities=await acquire(kinds[0]!); if(!entities) return;
    if(entities.nodes.some(n=>n.meta.ledger_id!==ledger||n.meta.resource_type!==kinds[0])) {out.sources[ledger]={state:'unavailable'};return;}
    const selected=entities.nodes.map(n=>({reference:{tenant:context.tenantId,ledger,id:n.node_id},title:n.title,position:entities.position}));
    // Publish a source's selected nodes only after all of its pages validate.
    const local:OrganisationPerspective['assertions']=[];
    for(const item of selected) {
      if(local.length>=500) {incomplete=true;break;}
      const relations=await acquire(kinds[1]!,item.reference); if(!relations) return;
      for(const n of relations.nodes) {
        const data=z.object({type:text,from:reference,to:reference}).passthrough().safeParse(n.meta.data);
        if(!data.success || n.meta.ledger_id!==ledger || n.meta.resource_type!==kinds[1] || data.data.from.tenant!==item.reference.tenant || data.data.from.ledger!==item.reference.ledger || data.data.from.id!==item.reference.id) {out.sources[ledger]={state:'unavailable'};return;}
        if(data.data.type==='contributes-to') {
          if(local.length>=500) {incomplete=true;break;}
          local.push({reference:{tenant:context.tenantId,ledger,id:n.node_id},position:relations.position,from:data.data.from,to:data.data.to,type:'contributes-to'});
        }
      }
    }
    if(ledger==='product') out.products=selected; else out.goals=selected;
    out.assertions.push(...local);
    out.sources[ledger]={state:incomplete?'incomplete':'fresh',position:sourcePosition};
  }));
  return out;
}
