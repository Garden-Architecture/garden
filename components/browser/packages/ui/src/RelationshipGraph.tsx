import React from 'react';
import { useContextMenu, type ContextAction } from './ContextMenu';

/** Ids are opaque, source-qualified keys supplied by the host. Edges must
 * already be filtered to the directional relationship meaningful to the host. */
export interface RelationshipNode { id:string; title:string; layer:'primary'|'terminal'; visualLevel?:number }
export interface RelationshipEdge { id:string; from:string; to:string }
export type RelationshipEmphasis = 'selected'|'direct'|'indirect'|'unrelated'|'normal';
export function relationshipEmphasis(nodes:RelationshipNode[], edges:RelationshipEdge[], selected?:string):Map<string,RelationshipEmphasis> {
 const ids=new Set(nodes.map(n=>n.id)), valid=edges.filter(e=>ids.has(e.from)&&ids.has(e.to));
 const result=new Map(nodes.map(n=>[n.id,selected?'unrelated':'normal'] as [string,RelationshipEmphasis]));
 if(!selected||!ids.has(selected))return result;
 const visit=(direction:'from'|'to')=>{const seen=new Set([selected]),queue=[selected];while(queue.length){const id=queue.shift()!;for(const e of valid){const next=direction==='from'&&e.from===id?e.to:direction==='to'&&e.to===id?e.from:undefined;if(next&&!seen.has(next)){seen.add(next);queue.push(next);}}}return seen;};
 // Follow each direction independently; do not walk out through a common
 // neighbour into unrelated siblings or infer a relationship from proximity.
 const reached=new Set([...visit('from'),...visit('to')]); const direct=new Set(valid.flatMap(e=>e.from===selected?[e.to]:e.to===selected?[e.from]:[]));
 for(const id of reached)result.set(id,id===selected?'selected':direct.has(id)?'direct':'indirect');
 return result;
}
export function relationshipLayers(nodes:RelationshipNode[],edges:RelationshipEdge[]):RelationshipNode[][] {
 const goals=nodes.filter(n=>n.layer==='primary'), ids=new Set(goals.map(n=>n.id)); const adj=new Map(goals.map(n=>[n.id,[] as string[]]));
 for(const e of edges)if(ids.has(e.from)&&ids.has(e.to))adj.get(e.from)!.push(e.to);
 // Strongly connected components give cycles a single visual level. Levels
 // are local presentation only; they do not create or rewrite relationships.
 let serial=0;const index=new Map<string,number>(),low=new Map<string,number>(),stack:string[]=[],onStack=new Set<string>(),component=new Map<string,number>();let count=0;
 function walk(v:string){index.set(v,serial);low.set(v,serial++);stack.push(v);onStack.add(v);for(const w of adj.get(v)??[]){if(!index.has(w)){walk(w);low.set(v,Math.min(low.get(v)!,low.get(w)!));}else if(onStack.has(w))low.set(v,Math.min(low.get(v)!,index.get(w)!));}if(low.get(v)===index.get(v)){let w:string;do{w=stack.pop()!;onStack.delete(w);component.set(w,count);}while(w!==v);count++;}}
 for(const n of goals)if(!index.has(n.id))walk(n.id);
 const levels=new Map<number,number>();function level(c:number):number {if(levels.has(c))return levels.get(c)!;let v=0;for(const [from,targets] of adj)if(component.get(from)===c)for(const to of targets){const next=component.get(to)!;if(next!==c)v=Math.max(v,level(next)+1);}levels.set(c,v);return v;}
 const buckets=new Map<number,RelationshipNode[]>();for(const n of goals){const l=n.visualLevel??level(component.get(n.id)!);buckets.set(l,[...(buckets.get(l)||[]),n]);}
 return [...buckets.entries()].sort((a,b)=>a[0]-b[0]).map(([,items])=>items).concat([nodes.filter(n=>n.layer==='terminal')]);
}
export function RelationshipGraph({nodes,edges,selected,onSelect}:{nodes:RelationshipNode[];edges:RelationshipEdge[];selected?:string;onSelect:(id:string)=>void}) {
 const menu=useContextMenu(),emphasis=relationshipEmphasis(nodes,edges,selected),layers=relationshipLayers(nodes,edges);
 const actions=(n:RelationshipNode):ContextAction[]=>[{id:'inspect',label:'Inspect',run:()=>onSelect(n.id)}];
 return <div className="relationship-graph" role="region" aria-label="Organisation relationships">{menu.menu}{layers.map((layer,i)=><div className="relationship-layer" key={i}>{layer.map(n=><button key={n.id} className={`relationship-node ${n.layer} ${emphasis.get(n.id)}`} title={n.title} aria-pressed={selected===n.id} onClick={()=>onSelect(n.id)} onContextMenu={e=>menu.show(e,actions(n),()=>onSelect(n.id))} onKeyDown={e=>menu.key(e,actions(n),()=>onSelect(n.id))}>{n.title}</button>)}</div>)}</div>;
}
