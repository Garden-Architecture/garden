import { describe, expect, it } from 'vitest';
import type { DomainLedgerRegistry } from '../ledgers/registry.js';
import { acquireOrganisationPerspective } from './organisation-context.js';

const context={actorId:'participant',tenantId:'tenant',namespaceId:'work',correlationId:'test',capabilities:[]};
const meta=(ledger:string,kind:string,data:Record<string,unknown>={})=>({ledger_id:ledger,resource_type:kind,data});
const from={tenant:'tenant',ledger:'product',id:'product:a'},to={tenant:'tenant',ledger:'organisation',id:'goal:a'};
function registry(restricted=false):DomainLedgerRegistry {
  return {route:async (ledger:string,_op:string,input:unknown)=>{
    if(ledger==='organisation'&&restricted) return {ok:false,error:{code:'restricted',message:'denied',retryable:false}};
    const q=(input as {records:{kind:string}}).records;
    const rows:Record<string,unknown[]>={product:[{node_id:'product:a',title:'Product',meta:meta('product','product')}], 'product-contribution':[{node_id:'relation:a',title:'Contributes',meta:meta('product','product-contribution',{type:'contributes-to',from,to})}], 'organisation-goal':[{node_id:'goal:a',title:'Goal',meta:meta('organisation','organisation-goal')}], relationship:[]};
    return {ok:true,value:{version:'1',tenant:'tenant',ledger,position:ledger==='product'?3:7,nodes:rows[q.kind]}};
  }} as unknown as DomainLedgerRegistry;
}
describe('bounded organisational working context',()=>{
  it('composes independent source positions and source-qualified assertions',async()=>{
    const result=await acquireOrganisationPerspective(registry(),context,{product:'p',organisation:'o'});
    expect(result.sources).toEqual({product:{state:'fresh',position:3},organisation:{state:'fresh',position:7}});
    expect(result.assertions).toMatchObject([{reference:{tenant:'tenant',ledger:'product',id:'relation:a'},from,to}]);
  });
  it('does not infer empty organisational knowledge when access is restricted',async()=>{
    const result=await acquireOrganisationPerspective(registry(true),context,{product:'p',organisation:'o'});
    expect(result.sources.organisation.state).toBe('restricted'); expect(result.goals).toEqual([]); expect(result.assertions).toHaveLength(1);
  });
});
