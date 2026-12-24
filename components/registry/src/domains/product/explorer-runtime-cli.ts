// Local participant Runtime entry point for the Browser's bounded read-only
// Explorer. The Browser supplies neither Ledger credentials nor authority.
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { z } from 'zod';
import { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../../core/ledgers/http-postgres-adapter.js';
import { LocalInterests } from '../../core/runtime-store/interests.js';
import { ComposedWork } from '../../core/runtime-store/composed-work.js';
import { LocalJsonStore } from '../../core/runtime-store/local-json-store.js';
import { productLedgerManifest } from './manifest.js';
import { credentialProvider } from './credential.js';
import { organisationLedgerManifest } from '../organisation/manifest.js';
import { acquireOrganisationPerspective } from '../../core/runtime-store/organisation-context.js';
import { navigationStatus } from './navigation-status.js';
import { ScopedObservationRuntime } from './scoped-observation-runtime.js';

const text = z.string().min(1).max(512);
const requestSchema = z.object({ action: z.enum(['navigation', 'record','organisation']), reference: z.object({tenant:text,ledger:z.enum(['product','organisation']),id:text}).strict(), purpose: z.enum(['product-tree-navigation','organisation-navigation']) }).strict().superRefine((r,c)=>{
 if(r.action==='navigation'&&(r.reference.ledger!=='product'||r.purpose!=='product-tree-navigation') || r.action==='record'&&r.purpose!==(r.reference.ledger==='product'?'product-tree-navigation':'organisation-navigation') || r.action==='organisation'&&(r.reference.ledger!=='product'||r.reference.id!=='organisation-perspective'||r.purpose!=='organisation-navigation')) c.addIssue({code:'custom',message:'Invalid context purpose'});
});
const nodeView = z.object({authority:z.object({tenant:text,ledger:text}),position:z.number().int().nonnegative().safe(),node:z.object({node_id:text,title:text,meta:z.record(z.string(),z.unknown())}).passthrough()}).passthrough();
const linksView = z.object({authority:z.object({tenant:text,ledger:text}),position:z.number().int().nonnegative().safe(),relationships:z.array(z.object({link_id:text,from_node_id:text,to_node_id:text,type:text}).passthrough())}).passthrough();

async function main(): Promise<void> {
 let input=''; for await (const chunk of process.stdin) { input += String(chunk); if (Buffer.byteLength(input)>8192) throw new Error('Request too large'); }
 const request=requestSchema.parse(JSON.parse(input));
 const tenant=process.env.GARDEN_TENANT, base=process.env.GARDEN_PRODUCT_API, directory=process.env.GARDEN_EXPLORER_STATE_DIR;
 if (!tenant || !base || !directory || tenant!==request.reference.tenant) throw new Error('Runtime configuration unavailable');
 const accessMode=process.env.GARDEN_EXPLORER_ACCESS_MODE;
 if(accessMode!=='scoped' && accessMode!=='ledger-wide-legacy')throw new Error('Explicit Explorer access mode required');
 const proof=credentialProvider(process.env,base);
 const authenticatedProof=async()=>{const start=performance.now();try{return await proof();}finally{if(process.env.GARDEN_RUNTIME_TIMING==='1')console.error(JSON.stringify({kind:'authentication',ms:Math.round(performance.now()-start)}));}};
 if(accessMode==='scoped') {
  if(request.action==='organisation'||request.reference.ledger!=='product'){console.log(JSON.stringify({state:'unavailable'}));return;}
  const product=process.env.GARDEN_SCOPED_PRODUCT, participant=process.env.GARDEN_SCOPED_PARTICIPANT, authority=process.env.GARDEN_SCOPED_AUTHORITY, expectedPolicy=process.env.GARDEN_SCOPED_POLICY, connection=process.env.GARDEN_SCOPED_CONNECTION;
  if(!product||!participant||!authority||!expectedPolicy||!connection)throw new Error('Scoped observation configuration required');
  const scope=join(directory,createHash('sha256').update(JSON.stringify([tenant,participant,product,authority,expectedPolicy,connection,request.reference.id,request.purpose])).digest('hex'));
  const runtime=new ScopedObservationRuntime({tenant,product,participant,purpose:request.purpose,authority,expectedPolicy,connection,origin:base},new LocalInterests(scope,participant),async(url,init)=>{
   const headers=new Headers(init.headers);headers.set('Authorization','Bearer '+await authenticatedProof());return fetch(url,{...init,headers});
  });
  const result=await runtime.acquire(request.reference.id,new Date(Date.now()+60*60*1000));
  if(result.state!=='fresh'){console.log(JSON.stringify({state:result.state==='restricted'?'restricted':'unavailable'}));return;}
  const {node,children,position,complete,disclosure}=result.value;
  const provenance={accessMode:'scoped',expectedPolicy,disclosure};
  if(request.action==='record') {
   console.log(JSON.stringify({state:'fresh',value:{...provenance,authority:{tenant,ledger:'product'},position,node:{node_id:node.id,title:node.name,meta:{resource_type:node.type,data:node.attributes??{}}},associationsState:'unavailable'}}));return;
  }
  const view={root:{id:request.reference.id},position,complete,children:children.map(child=>({id:child.id,title:child.name,has_children:child.type!=='work-item'}))};
  console.log(JSON.stringify({state:'fresh',value:{...provenance,tenant,ledger:'product',view}}));return;
 }
 const registry=new DomainLedgerRegistry();registry.install(new HttpPostgresLedgerAdapter(productLedgerManifest,base,authenticatedProof));
 const context={actorId:'software:development-participant',tenantId:tenant,namespaceId:'product',correlationId:'browser-explorer',capabilities:[]};
 if(request.action==='organisation'||request.reference.ledger==='organisation') {
  const origin=process.env.GARDEN_ORGANISATION_API;
  if(!origin){console.log(JSON.stringify({state:'unavailable'}));return;}
  const env={...process.env,GARDEN_PARTICIPANT_TOKEN:process.env.GARDEN_ORGANISATION_TOKEN,GARDEN_PARTICIPANT_PROOF_COMMAND:process.env.GARDEN_ORGANISATION_PROOF_COMMAND,GARDEN_PARTICIPANT_KEY:process.env.GARDEN_ORGANISATION_KEY,GARDEN_PARTICIPANT_BINDING:process.env.GARDEN_ORGANISATION_BINDING};
  registry.install(new HttpPostgresLedgerAdapter(organisationLedgerManifest,origin,credentialProvider(env,origin)));
  if(request.action==='organisation') {
   const p=process.env.GARDEN_PRODUCT_OBSERVE_GRANT,o=process.env.GARDEN_ORGANISATION_OBSERVE_GRANT;
   if(!p||!o){console.log(JSON.stringify({state:'unavailable'}));return;}
   const value=await acquireOrganisationPerspective(registry,context,{product:p,organisation:o});
   console.log(JSON.stringify({state:'fresh',value}));return;
  }
  const result=await registry.route('organisation','read',{id:request.reference.id},context);
  if(!result.ok){console.log(JSON.stringify({state:result.error.code==='restricted'?'restricted':'unavailable'}));return;}
  const node=nodeView.parse(result.value);
  if(node.authority.tenant!==tenant||node.authority.ledger!=='organisation'||node.node.node_id!==request.reference.id)throw new Error('Organisation source identity mismatch');
  console.log(JSON.stringify({state:'fresh',value:{authority:node.authority,position:node.position,node:node.node,associationsState:'unavailable'}}));return;
 }
 // Per-interest partitions avoid concurrent Explorer requests sharing a writer.
 const scope=join(directory,createHash('sha256').update(JSON.stringify([tenant,request.reference.id,request.purpose])).digest('hex'));
 const interests=new LocalInterests(scope,context.actorId);
 await interests.put({id:'explorer',tenant,ledger:'product',root:request.reference.id,relationship:'contains',purpose:request.purpose,reason:'current-work',expiresAt:new Date(Date.now()+60*60*1000).toISOString()});
 if(request.action==='record') {
  const work=new ComposedWork(scope,context.actorId,registry,context,interests);
  const current=await work.refresh(new Date());
  const selected=current.views[JSON.stringify(['product',request.reference.id])];
  if (!selected || selected.state!=='fresh' || !selected.source) { console.log(JSON.stringify({state:selected?.state==='restricted'?'restricted':'unavailable'})); return; }
  const position=selected.source.position;
  const [rel,mats]=await Promise.all([
   registry.route('product','read',{from:request.reference.id,position:String(position)},context),
   registry.route('product','read',{materialsFor:request.reference.id,position:String(position)},context),
  ]);
  let associationsState='fresh'; let relationships:unknown[]=[]; let materials:unknown[]=[];
  if(!rel.ok || !mats.ok) associationsState=(!rel.ok && rel.error.code==='restricted') || (!mats.ok && mats.error.code==='restricted') ? 'restricted' : 'unavailable';
  else {
   const links=linksView.parse(rel.value);
   const materialView=z.object({authority:z.object({tenant:text,ledger:text}),position:z.number().int().nonnegative().safe(),materials:z.array(z.object({material_id:text,node_id:text,content_ref:text,meta:z.object({title:text}).passthrough()}).passthrough())}).passthrough().parse(mats.value);
   if(links.authority.tenant!==tenant||links.authority.ledger!=='product'||links.position!==position||links.relationships.some(x=>x.from_node_id!==request.reference.id)||materialView.authority.tenant!==tenant||materialView.authority.ledger!=='product'||materialView.position!==position||materialView.materials.some(x=>x.node_id!==request.reference.id)) throw new Error('Association authority mismatch');
   relationships=links.relationships.filter(x=>x.type!=='contains').map(x=>({id:x.link_id,type:x.type,target:x.to_node_id}));
   materials=materialView.materials.map(x=>({id:x.material_id,title:x.meta.title,reference:x.content_ref}));
  }
  console.log(JSON.stringify({state:'fresh',value:{authority:{tenant,ledger:'product'},position,node:selected.source.node,associationsState,relationships,materials}})); return;
 }
 // Navigation starts from the authoritative relationship position. Fetching the
 // parent record would transfer its full metadata, which can include a large
 // source document unrelated to browsing its immediate children.
 const links=await registry.route('product','read',{from:request.reference.id},context);
 if(!links.ok) {console.log(JSON.stringify({state:links.error.code==='restricted'?'restricted':'unavailable'}));return;}
 const list=linksView.parse(links.value);
 if(list.authority.tenant!==tenant||list.authority.ledger!=='product'||!Number.isSafeInteger(list.position))throw new Error('Navigation authority mismatch');
 // An empty relationship result alone cannot establish that the root exists.
 if(list.relationships.length===0) {
  const root=await registry.route('product','read',{id:request.reference.id,position:String(list.position)},context);
  if(!root.ok) {console.log(JSON.stringify({state:root.error.code==='restricted'?'restricted':'unavailable'}));return;}
  const existing=nodeView.parse(root.value);
  if(existing.authority.tenant!==tenant||existing.authority.ledger!=='product'||existing.position!==list.position||existing.node.node_id!==request.reference.id)throw new Error('Navigation root mismatch');
 }
 const children=[];
 for(const link of list.relationships.filter(x=>x.type==='contains')) {
  if(link.from_node_id!==request.reference.id)throw new Error('Navigation relationship mismatch');
  const result=await registry.route('product','read',{id:link.to_node_id,position:String(list.position)},context);
  if(!result.ok) {console.log(JSON.stringify({state:result.error.code==='restricted'?'restricted':'unavailable'}));return;}
  const child=nodeView.parse(result.value);if(child.authority.tenant!==tenant||child.authority.ledger!=='product'||child.position!==list.position||child.node.node_id!==link.to_node_id)throw new Error('Navigation child mismatch');
  const status=navigationStatus(child.node.meta.resource_type, child.node.meta.data);
  children.push({id:child.node.node_id,title:child.node.title,has_children:child.node.meta.resource_type!=='work-item',...(child.node.meta.resource_type==='work-item'&&status?{status}: {})});
 }
 const view={root:{id:request.reference.id},position:list.position,complete:true,children};
 await new LocalJsonStore(scope).write('explorer-navigation',view);
 console.log(JSON.stringify({state:'fresh',value:{tenant,ledger:'product',view}}));
}
main().catch(()=>{console.log(JSON.stringify({state:'unavailable'}));process.exitCode=1;});
