import { describe, expect, it } from 'vitest';
import { ScopedOrganisationObservationRuntime } from './scoped-observation-runtime.js';

describe('scoped Organisation observation Runtime', () => {
 const config={tenant:'tenant',participant:'software:one',purpose:'review',authority:'grant:goal',expectedPolicy:'garden.organisation.entity-observe.v1',connection:'connection:one',origin:'http://127.0.0.1:12345'};
 it('keeps interest separate from the authority result and checks source identity', async () => {
  const interests: unknown[]=[]; const removed:string[]=[];
  const ledger={put:async (x:unknown)=>{interests.push(x);},release:async (x:string)=>{removed.push(x);}};
  const request:typeof fetch=async()=>new Response(JSON.stringify({tenant:'tenant',ledger:'organisation',participant:'software:one',position:4,node:{id:'goal:one',name:'One',type:'organisation-goal',attributes:{outcome:'Outcome'}},disclosure:{authority_ledger:'people',grant:'grant:goal',policy:'garden.organisation.entity-observe.v1',purpose:'review',initial_position:3,final_position:3}}),{status:200,headers:{'Content-Type':'application/json'}});
  const runtime=new ScopedOrganisationObservationRuntime(config,ledger,request);
  expect((await runtime.acquire('goal:one',new Date(Date.now()+60000))).state).toBe('fresh');
  expect(interests).toHaveLength(1); await runtime.release('goal:one');expect(removed).toHaveLength(1);
  expect((await runtime.acquire('goal:other',new Date(Date.now()+60000))).state).toBe('unavailable');
  const wrong=new ScopedOrganisationObservationRuntime({...config,expectedPolicy:'wrong'},ledger,request);
  expect((await wrong.acquire('goal:one',new Date(Date.now()+60000))).state).toBe('unavailable');
 });
 it('treats a denied observation as restricted even when an interest is recorded',async()=>{
  let count=0;const runtime=new ScopedOrganisationObservationRuntime(config,{put:async()=>{count++;},release:async()=>{}},async()=>new Response('',{status:403}));
  expect((await runtime.acquire('goal:one',new Date(Date.now()+60000))).state).toBe('restricted');expect(count).toBe(1);
 });
 it('does not send a qualified reference to a different tenant or Ledger',async()=>{
  let requests=0;const runtime=new ScopedOrganisationObservationRuntime(config,{put:async()=>{},release:async()=>{}},async()=>{requests++;return new Response('',{status:403});});
  expect((await runtime.acquireQualified({tenant:'other',ledger:'organisation',id:'goal:one'},new Date(Date.now()+60000))).state).toBe('unavailable');
  expect((await runtime.acquireQualified({tenant:'tenant',ledger:'product',id:'goal:one'},new Date(Date.now()+60000))).state).toBe('unavailable');
  expect(requests).toBe(0);
 });
 it('keeps independent owners of the same target interest separate',async()=>{
  const added: {id:string}[]=[];const removed:string[]=[];
  const runtime=new ScopedOrganisationObservationRuntime(config,{put:async(x)=>{added.push(x as {id:string});},release:async(x)=>{removed.push(x);}},async()=>new Response('',{status:403}));
  await runtime.acquire('goal:one',new Date(Date.now()+60000),'relation:a');
  await runtime.acquire('goal:one',new Date(Date.now()+60000),'relation:b');
  expect(added[0]!.id).not.toBe(added[1]!.id);
  await runtime.release('goal:one','relation:a');
  expect(removed).toEqual([added[0]!.id]);
 });
});
