import { expect, it, vi } from "vitest";
import { createRuntimeReader } from "../src/garden/runtime-adapter";
const ref = { tenant: "synthetic", ledger: "product", id: "root" };
it("adapts a bounded navigation response and preserves incomplete status", async () => {
  const request = vi.fn().mockResolvedValue({ state: "fresh", value: { tenant: "synthetic", ledger: "product", view: { position: 3, complete: false, root: { id: "root" }, children: [{ id: "job", title: "Job", has_children: true }] } } });
  const reader = createRuntimeReader({ request }, "development");
  expect(await reader.children(ref)).toMatchObject({ state: "fresh", value: { complete: false, position: 3, children: [{ reference: { ...ref, id: "job" } }] } });
  expect(request).toHaveBeenCalledWith("navigation", { reference: ref, purpose: "development" });
});
it("rejects a mismatched authority and propagates restriction", async () => {
  const request = vi.fn().mockResolvedValueOnce({ state: "fresh", value: { authority: { tenant: "other", ledger: "product" }, position: 1, node: { node_id: "root", title: "Secret" } } }).mockResolvedValueOnce({ state: "restricted" });
  const reader = createRuntimeReader({ request }, "development");
  expect(await reader.detail(ref)).toEqual({ state: "unavailable" });
  expect(await reader.detail(ref)).toEqual({ state: "restricted" });
});
it("distinguishes portable historical claims from current status", async () => {
  const request = vi.fn().mockResolvedValue({ state: "fresh", value: { authority: { tenant: "synthetic", ledger: "product" }, position: 4, node: { node_id: "root", title: "Job", meta: { data: { jobToBeDone: "Understand work", snapshotMetadata: { status: "planned", historicalStatus: "Complete at first scope", sourceOutcomeCheck: "Review outcome", historicalEvidenceAndRemainingWork: "Old evidence; further work remains" } } } } } });
  expect(await createRuntimeReader({ request }, "development").detail(ref)).toMatchObject({ state: "fresh", value: { jobToBeDone: { statement: "Understand work" }, status: "planned", historicalStatus: "Complete at first scope", acceptance: "Review outcome", evidence: "Old evidence; further work remains" } });
});

it("retains Product meaning and structured Jobs separately from generic descriptions", async () => {
 const request=vi.fn().mockResolvedValueOnce({state:"fresh",value:{authority:{tenant:"synthetic",ledger:"product"},position:4,node:{node_id:"root",title:"Product",meta:{resource_type:"product",data:{description:"What it is",purpose:"Why it exists"}}}}}).mockResolvedValueOnce({state:"fresh",value:{authority:{tenant:"synthetic",ledger:"product"},position:4,node:{node_id:"root",title:"Job",meta:{resource_type:"job",data:{jobToBeDone:{actor:"Maintainer",situation:"When revising",motivation:"I want clarity",expectedOutcome:"So I can act"}}}}}});
 const reader=createRuntimeReader({request},"development");
 expect(await reader.detail(ref)).toMatchObject({state:"fresh",value:{kind:"product",description:"What it is",purpose:"Why it exists"}});
 expect(await reader.detail(ref)).toMatchObject({state:"fresh",value:{kind:"job",jobToBeDone:{actor:"Maintainer",situation:"When revising",motivation:"I want clarity",expectedOutcome:"So I can act"}}});
});
it("preserves same-position relationships and Material references, including unavailable association state", async () => {
  const authority={tenant:"synthetic",ledger:"product"};
  const node={node_id:"root",title:"Work",meta:{resource_type:"work-item",data:{description:"Change",snapshotMetadata:{dependencyReferences:["other"]}}}};
  const request=vi.fn().mockResolvedValueOnce({state:"fresh",value:{authority,position:3,node,associationsState:"fresh",relationships:[{id:"link",type:"depends-on",target:"other"}],materials:[{id:"material",title:"Test report",reference:"garden-material://report"}]}}).mockResolvedValueOnce({state:"fresh",value:{authority,position:3,node,associationsState:"restricted"}});
  const reader=createRuntimeReader({request},"development");
  expect(await reader.detail(ref)).toMatchObject({state:"fresh",value:{kind:"work-item",dependencies:["other"],relationships:[{id:"link",type:"depends-on",target:"other"}],materials:[{id:"material",title:"Test report"}]}});
  expect(await reader.detail(ref)).toMatchObject({state:"fresh",value:{associationsState:"restricted"}});
});
it("does not treat malformed relationship data as a complete empty association set", async () => {
  const request=vi.fn().mockResolvedValue({state:"fresh",value:{authority:{tenant:"synthetic",ledger:"product"},position:3,node:{node_id:"root",title:"Work",meta:{resource_type:"work-item",data:{description:"Change"}}},associationsState:"fresh",relationships:[{id:"broken"}],materials:[]}});
  const result=await createRuntimeReader({request},"development").detail(ref);
  expect(result).toMatchObject({state:"fresh",value:{associationsState:"unavailable"}});
  if (result.state === "fresh") expect(result.value.relationships).toBeUndefined();
});
it("keeps acceptance criteria separate from evidence and exposes conflicting versions", async () => {
 const authority={tenant:"synthetic",ledger:"product"};
 const view=(data:unknown)=>({state:"fresh",value:{authority,position:4,node:{node_id:"root",title:"Work",meta:{resource_type:"work-item",data}},associationsState:"fresh",relationships:[],materials:[]}});
 const request=vi.fn().mockResolvedValueOnce(view({description:"Change",acceptanceCriteria:["Verify the outcome"],snapshotMetadata:{acceptanceEvidence:"Prior test output"}})).mockResolvedValueOnce(view({description:"Change",acceptanceCriteria:["One"],snapshotMetadata:{acceptanceCriteria:["Different"]}}));
 const reader=createRuntimeReader({request},"development");
 expect(await reader.detail(ref)).toMatchObject({state:"fresh",value:{acceptanceCriteria:["Verify the outcome"],evidence:"Prior test output",evidenceLabel:"Recorded acceptance or evidence note"}});
 const conflict=await reader.detail(ref);expect(conflict).toMatchObject({state:"fresh",value:{acceptanceState:"conflict"}});if(conflict.state==="fresh")expect(conflict.value.acceptanceCriteria).toBeUndefined();
});
it('maps independently positioned discovered Products and Goals without a fixed Product list',async()=>{
 const goal={tenant:'synthetic',ledger:'organisation',id:'goal:trust'}, product={tenant:'synthetic',ledger:'product',id:'product:new'};
 const request=vi.fn().mockResolvedValue({state:'fresh',value:{products:[{reference:product,title:'New Product',position:5}],goals:[{reference:goal,title:'Trust',position:9}],assertions:[{reference:{tenant:'synthetic',ledger:'product',id:'assertion:1'},position:5,from:product,to:goal,type:'contributes-to'}],sources:{product:{state:'fresh',position:5},organisation:{state:'fresh',position:9}}}});
 const reader=createRuntimeReader({request},'product-tree-navigation','synthetic');
 expect(await reader.organisation!()).toMatchObject({state:'fresh',value:{products:[{reference:product}],nodes:[{reference:goal,kind:'organisation-goal'}],relationships:[{from:product,to:goal}],sources:{product:{position:5},organisation:{position:9}}}});
});
