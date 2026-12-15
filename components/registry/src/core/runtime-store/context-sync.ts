import { z } from 'zod';
import type { LedgerResult } from '../ledgers/contract.js';
import { LocalJsonStore } from './local-json-store.js';

const id = z.string().min(1);
const cursorSchema = z.object({version:z.literal('1'),tenant:id,ledger:id,root:id,relationship:id,generation:id,position:z.number().int().nonnegative().safe(),anchor:id,operation_id:id}).strict();
const nodeSchema = z.object({node_id:id,title:z.string(),meta:z.record(z.string(),z.unknown()).optional()}).strict();
const linkSchema = z.object({link_id:id,from_node_id:id,to_node_id:id,type:id,namespace_id:z.string().optional(),meta:z.record(z.string(),z.unknown()).optional()}).strict();
const materialSchema = z.object({material_id:id,node_id:id,content_ref:id,media_type:z.string().optional(),byte_size:z.number().optional(),hash:z.string().optional(),meta:z.record(z.string(),z.unknown()).optional()}).strict();
const snapshotSchema = z.object({position:z.number().int().nonnegative().safe(),root:id,nodes:z.array(nodeSchema),relationships:z.array(linkSchema),materials:z.array(materialSchema)}).strict();
const patchSchema = z.object({nodes:z.array(nodeSchema),relationships:z.array(linkSchema),materials:z.array(materialSchema),removed_nodes:z.array(id),removed_relationships:z.array(id),removed_materials:z.array(id)}).strict();
const replySchema = z.object({version:z.literal('1'),cursor:cursorSchema,snapshot:snapshotSchema.optional(),patch:patchSchema.optional()}).strict();
const storedSchema = z.object({cursor:cursorSchema,graph:snapshotSchema,state:z.enum(['fresh','stale','restricted','continuity-unknown'])}).strict();
type Stored = z.infer<typeof storedSchema>;
function merge<T>(old:T[], updates:T[], removed:string[], key:(x:T)=>string):T[] {
  const result=new Map(old.map((x)=>[key(x),x])); for (const id of removed) result.delete(id); for(const x of updates) result.set(key(x),x);return [...result.values()].sort((a,b)=>key(a).localeCompare(key(b)));
}
function validateGraph(graph:z.infer<typeof snapshotSchema>, root:string, relationship:string):void {
  const nodes=new Set(graph.nodes.map((x)=>x.node_id)); const links=new Set(graph.relationships.map((x)=>x.link_id)); const materials=new Set(graph.materials.map((x)=>x.material_id));
  if(nodes.size!==graph.nodes.length||links.size!==graph.relationships.length||materials.size!==graph.materials.length||!nodes.has(root)||graph.root!==root) throw new Error('Invalid graph identities');
  if(graph.relationships.some((x)=>x.type!==relationship||!nodes.has(x.from_node_id)||!nodes.has(x.to_node_id))||graph.materials.some((x)=>!nodes.has(x.node_id)))throw new Error('Invalid graph references');
  const reached=new Set([root]); let changed=true; while(changed){changed=false;for(const link of graph.relationships)if(reached.has(link.from_node_id)&&!reached.has(link.to_node_id)){reached.add(link.to_node_id);changed=true;}}
  if(reached.size!==nodes.size)throw new Error('Context contains unreachable nodes');
}
// A Tool can consume `read()` without reconstructing graph state. The caller
// supplies a trusted authenticated transport. One writer per key is required.
export class LocalContextSync {
 private readonly store:LocalJsonStore; private readonly key:string;
 constructor(directory:string,private readonly target:{tenant:string;ledger:string;root:string;relationship:string;authority:string;purpose:string},private readonly request:(input:unknown)=>Promise<LedgerResult<unknown>>) {
  if(Object.values(target).some((v)=>!v))throw new Error('Qualified context required');this.store=new LocalJsonStore(directory);this.key=JSON.stringify(['context-sync-v1',target.tenant,target.ledger,target.root,target.relationship,target.authority,target.purpose]);
 }
 private async load():Promise<Stored|undefined>{const x=await this.store.read(this.key);return x===undefined||x===null?undefined:storedSchema.parse(x);}
 async release():Promise<void>{await this.store.write(this.key,null);}
 async read():Promise<{state:Stored['state'];graph?:Stored['graph']}|undefined>{const x=await this.load();if(!x)return undefined;if(x.state==='restricted')return {state:'restricted'};return {state:x.state==='fresh'?'stale':x.state,graph:x.graph};}
 async sync(reestablish=false):Promise<{state:Stored['state'];graph?:Stored['graph']}|undefined>{
  const current=await this.load();const input={root:this.target.root,relationship:this.target.relationship,authority:this.target.authority,purpose:this.target.purpose,...(!reestablish&&current?{cursor:current.cursor}:{})};
  const response=await this.request(input);
  if(!response.ok){if(!current)return undefined;const state=response.error.code==='restricted'?'restricted':response.error.code==='conflict'?'continuity-unknown':'stale';await this.store.write(this.key,{...current,state});return state==='restricted'?{state}:{state,graph:current.graph};}
  const result=replySchema.parse(response.value), c=result.cursor;
  if(c.tenant!==this.target.tenant||c.ledger!==this.target.ledger||c.root!==this.target.root||c.relationship!==this.target.relationship)throw new Error('Unqualified context');
  let graph:z.infer<typeof snapshotSchema>;
  if(!current||reestablish){if(!result.snapshot||result.patch)throw new Error('Missing snapshot');graph=result.snapshot;}
  else {if(!result.patch||result.snapshot||c.generation!==current.cursor.generation||c.position<current.cursor.position||(c.position===current.cursor.position&&(c.anchor!==current.cursor.anchor||c.operation_id!==current.cursor.operation_id)))throw new Error('Invalid context continuation');const p=result.patch;graph={root:c.root,position:c.position,nodes:merge(current.graph.nodes,p.nodes,p.removed_nodes,x=>x.node_id),relationships:merge(current.graph.relationships,p.relationships,p.removed_relationships,x=>x.link_id),materials:merge(current.graph.materials,p.materials,p.removed_materials,x=>x.material_id)};}
  if(graph.position!==c.position)throw new Error('Mismatched context position');validateGraph(graph,c.root,c.relationship);
  const next:Stored={cursor:c,graph,state:'fresh'};await this.store.write(this.key,next);return {state:'fresh',graph};
 }
}
