import React from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, render, screen, within, waitFor, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ProductSession } from "../src/garden/product-session";
import type { GardenReference, GardenRuntimeReader } from "../src/garden/explorer";

beforeEach(() => {
 const values = new Map<string,string>();
 vi.stubGlobal("localStorage", { getItem: (key:string)=>values.get(key) ?? null, setItem: (key:string,value:string)=>values.set(key,value), removeItem:(key:string)=>values.delete(key), clear:()=>values.clear() });
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const ref = (id: string): GardenReference => ({ tenant: "candidate", ledger: "product", id });
const nodes: Record<string, {id:string;title:string;hasChildren:boolean}[]> = {
  "product:garden-architecture": [{id:"g1",title:"Goal one",hasChildren:true},{id:"g2",title:"Goal two",hasChildren:true}],
  "product:garden-browser": [{id:"g3",title:"Browser Goal",hasChildren:true}],
  g1:[{id:"j1",title:"A Job",hasChildren:true}], g2:[{id:"j2",title:"Other Job",hasChildren:true}],
  j1:[{id:"w1",title:"A Work Item",hasChildren:false}],
};
function makeRuntime() {
 const children=vi.fn(async (root:GardenReference)=>({state:"fresh" as const,value:{root,position:2,complete:true,children:(nodes[root.id]||[]).map(n=>({reference:ref(n.id),title:n.title,hasChildren:n.hasChildren}))}}));
 const detail=vi.fn(async (reference:GardenReference)=>({state:"fresh" as const,value:{reference,position:2,title:reference.id,status:"planned",description:"Description for "+reference.id,evidence:"Historical evidence"}}));
 const organisation=vi.fn(async()=>({state:'fresh' as const,value:{products:[{reference:ref('product:garden-architecture'),title:'Garden Architecture',position:2},{reference:ref('product:garden-browser'),title:'Garden Browser',position:2}],nodes:[],relationships:[],sources:{product:{state:'fresh' as const,position:2},organisation:{state:'unavailable' as const}}}}));
 return { children, detail, organisation } satisfies GardenRuntimeReader;
}
it("loads only interests requested by Session actions and keeps track changes local", async () => {
 const runtime=makeRuntime(), user=userEvent.setup(); render(<ProductSession tenant="candidate" runtime={runtime}/>);
 await screen.findByRole("option",{name:/Goal one/});
 expect(runtime.children.mock.calls.map(([r])=>r.id)).toEqual(["product:garden-architecture"]);
 await user.click(screen.getByRole("button",{name:"Add Goal one track"}));
 expect(await screen.findByRole("button",{name:"A Job"})).toBeTruthy();
 expect(runtime.children.mock.calls.map(([r])=>r.id)).toEqual(["product:garden-architecture","g1"]);
 await user.click(screen.getByRole("button",{name:"Add Goal two track"}));
 await screen.findByRole("button",{name:"Other Job"});
 expect(screen.getByLabelText("Goal one track")).toBeTruthy();
 expect(screen.getByLabelText("Goal two track")).toBeTruthy();
 fireEvent.doubleClick(screen.getByRole("button",{name:"A Job"}));
 const workTrack = await screen.findByLabelText("A Job Work Items track");
 expect(within(screen.getByLabelText("Goal one track")).getByRole("button",{name:"A Job"}).textContent).toBe("");
 expect(within(workTrack).getByRole("button",{name:"A Work Item"}).textContent).toBe("");
 expect(screen.getByLabelText("Goal one track").contains(workTrack)).toBe(false);
 expect([...screen.getByRole("region",{name:"Session tracks"}).querySelectorAll(".channel")].map(x=>x.getAttribute("aria-label"))).toEqual(["Goal one track", "A Job Work Items track", "Goal two track"]);
 const width=screen.getByRole("separator",{name:"A Job Work Items track width"});
 fireEvent.keyDown(width,{key:"ArrowRight"}); expect(width.getAttribute("aria-valuenow")).toBe("190");
 await user.click(within(workTrack).getByRole("button",{name:"A Work Item"}));
 expect(await within(screen.getByLabelText("Detail")).findByText("Description for w1")).toBeTruthy();
 expect(screen.getByText("Historical evidence")).toBeTruthy();
 expect(runtime.detail.mock.calls.map(([r])=>r.id)).toContain("w1");
 expect(runtime.children.mock.calls.map(([r])=>r.id)).toEqual(["product:garden-architecture","g1","g2","j1"]);
 fireEvent.contextMenu(within(screen.getByLabelText("Goal one track")).getByRole("button",{name:"Goal one"}));
 await user.click(await screen.findByRole("menuitem",{name:"Remove from Session"}));
 expect(screen.queryByRole("button",{name:"A Job"})).toBeNull();
 expect(runtime.children).toHaveBeenCalledTimes(4);
 await user.selectOptions(screen.getByLabelText("Product"),"product:garden-browser");
 expect(await screen.findByRole("option",{name:/Browser Goal/})).toBeTruthy();
 expect(screen.queryByRole("button",{name:"Other Job"})).toBeNull();
 expect(runtime.children.mock.calls.at(-1)?.[0].id).toBe("product:garden-browser");
});
it("hides previously disclosed detail when the next selection is restricted", async () => {
 const runtime=makeRuntime(); runtime.detail.mockImplementation(async (r:GardenReference)=>r.id==="g1" ? {state:"restricted"} as never : {state:"fresh",value:{reference:r,position:2,title:r.id}} as never);
 const user=userEvent.setup(); render(<ProductSession tenant="candidate" runtime={runtime}/>);
 const option=await screen.findByRole("option",{name:/Goal one/}); await user.click(option);
 await waitFor(()=>expect(within(screen.getByLabelText("Inspector")).getByText("restricted")).toBeTruthy());
 expect(screen.queryByText("Description for g1")).toBeNull();
});

it("accepts identity-based Goal drops and reorders tracks without writing to the Runtime", async () => {
 const runtime=makeRuntime(), user=userEvent.setup(); render(<ProductSession tenant="candidate" runtime={runtime}/>);
 const goal=await screen.findByRole("option",{name:/Goal one/});
 const data:Record<string,string>={}; const transfer={types:["application/garden-item"],setData:(type:string,value:string)=>{data[type]=value;},getData:(type:string)=>data[type]||""};
 fireEvent.dragStart(goal,{dataTransfer:transfer});
 fireEvent.drop(screen.getByRole("region",{name:"Session tracks"}),{dataTransfer:transfer});
 await screen.findByRole("button",{name:"A Job"});
 await user.click(screen.getByRole("button",{name:"Add Goal two track"}));
 await screen.findByRole("button",{name:"Other Job"});
 fireEvent.contextMenu(within(screen.getByLabelText("Goal two track")).getByRole("button",{name:"Goal two"}));
 await user.click(await screen.findByRole("menuitem",{name:"Move left"}));
 const surface=screen.getByRole("region",{name:"Session tracks"});
 expect(surface.querySelectorAll(".channel")[0]?.getAttribute("aria-label")).toBe("Goal two track");
 expect(runtime.children.mock.calls.map(([r])=>r.id)).toEqual(["product:garden-architecture","g1","g2"]);
 expect(runtime.detail).toHaveBeenCalledWith(ref("g2"));
});

it("restores only previously arranged Goals from the authorised Product Library", async () => {
 const runtime=makeRuntime(), user=userEvent.setup();
 const view=render(<ProductSession tenant="candidate" runtime={runtime}/>);
 await screen.findByRole("option",{name:/Goal one/});
 await user.click(screen.getByRole("button",{name:"Add Goal one track"}));
 await screen.findByRole("button",{name:"A Job"});
 view.unmount();
 render(<ProductSession tenant="candidate" runtime={runtime}/>);
 expect(await screen.findByRole("button",{name:"A Job"})).toBeTruthy();
 expect(screen.queryByRole("button",{name:"Other Job"})).toBeNull();
 expect(runtime.children.mock.calls.map(([r])=>r.id)).toEqual(["product:garden-architecture","g1","product:garden-architecture","g1"]);
});
it("presents Product, Goal, Job and Work Item semantics distinctly", async () => {
 const base=makeRuntime();
 const detail=vi.fn(async (reference:GardenReference) => {
   const common={reference,position:2,title:reference.id};
   if(reference.id==="product:garden-architecture") return {state:"fresh" as const,value:{...common,kind:"product" as const,purpose:"Why it exists",description:"What it is"}};
   if(reference.id==="g1") return {state:"fresh" as const,value:{...common,kind:"goal" as const,outcome:"Desired change"}};
   if(reference.id==="j1") return {state:"fresh" as const,value:{...common,kind:"job" as const,jobToBeDone:{actor:"Maintainer",situation:"When reviewing",motivation:"Understand context",expectedOutcome:"Make progress"}}};
   return {state:"fresh" as const,value:{...common,kind:"work-item" as const,description:"Change to deliver",dependencies:["other"],associationsState:"unavailable" as const}};
 });
 const runtime:GardenRuntimeReader={...base,detail}; const user=userEvent.setup();
 render(<ProductSession tenant="candidate" runtime={runtime}/>);
 await screen.findByRole("option",{name:/Goal one/});
 await user.click(screen.getByRole("button",{name:"Inspect Product"}));
 expect(await within(screen.getByLabelText("Detail")).findByText("Why it exists")).toBeTruthy();
 expect(within(screen.getByLabelText("Detail")).getByText("What it is")).toBeTruthy();
 await user.click(screen.getByRole("option",{name:/Goal one/}));
 expect(await within(screen.getByLabelText("Detail")).findByText("Desired change")).toBeTruthy();
 await user.click(screen.getByRole("button",{name:"Add Goal one track"}));
 await user.click(await screen.findByRole("button",{name:"A Job"}));
 expect(await within(screen.getByLabelText("Detail")).findByText(/Understand context/)).toBeTruthy();
 fireEvent.doubleClick(screen.getByRole("button",{name:"A Job"}));
 await user.click(await screen.findByRole("button",{name:"A Work Item"}));
 const panel=within(screen.getByLabelText("Detail"));
 expect(await panel.findByText("Change to deliver")).toBeTruthy();
 expect(panel.getByText("other")).toBeTruthy();
 expect(panel.getByText("unavailable")).toBeTruthy();
});

it("restores expanded channels and their local widths without changing Product knowledge", async () => {
 const runtime=makeRuntime(), user=userEvent.setup();
 const view=render(<ProductSession tenant="candidate" runtime={runtime}/>);
 await screen.findByRole("option",{name:/Goal one/});
 await user.click(screen.getByRole("button",{name:"Add Goal one track"}));
 await screen.findByRole("button",{name:"A Job"});
 fireEvent.doubleClick(screen.getByRole("button",{name:"A Job"}));
 await screen.findByRole("button",{name:"A Work Item"});
 const width=screen.getByRole("separator",{name:"A Job Work Items track width"});
 fireEvent.keyDown(width,{key:"ArrowRight"});
 expect(width.getAttribute("aria-valuenow")).toBe("190");
 view.unmount();
 render(<ProductSession tenant="candidate" runtime={runtime}/>);
 expect(await screen.findByRole("button",{name:"A Work Item"})).toBeTruthy();
 expect(screen.getByRole("separator",{name:"A Job Work Items track width"}).getAttribute("aria-valuenow")).toBe("190");
 expect(runtime.detail.mock.calls.every(([r])=>r.id.startsWith("product:"))).toBe(true);
});

it("selects a Job on context menu and exposes contextual expand and dismiss", async () => {
 const runtime=makeRuntime(),user=userEvent.setup();render(<ProductSession tenant="candidate" runtime={runtime}/>);
 await screen.findByRole("option",{name:/Goal one/});await user.click(screen.getByRole("button",{name:"Add Goal one track"}));
 const job=await screen.findByRole("button",{name:"A Job"});fireEvent.contextMenu(job);
 expect(await screen.findByRole("menuitem",{name:/Expand Job/})).toBeTruthy();
 expect(runtime.detail).toHaveBeenCalledWith(ref("j1"));
 await user.click(screen.getByRole("menuitem",{name:/Expand Job/}));
 expect(await screen.findByLabelText("A Job Work Items track")).toBeTruthy();
 fireEvent.keyDown(job,{key:"F10",shiftKey:true});
 expect(await screen.findByRole("menuitem",{name:/Collapse Job/})).toBeTruthy();
 fireEvent.keyDown(screen.getByRole("menu"),{key:"Escape"});
 expect(screen.queryByRole("menu")).toBeNull();
});

it('switches authenticated Product contexts from the Organisation view and preserves a selected Goal', async () => {
 const base=makeRuntime(),user=userEvent.setup();
 const productDetail=vi.fn(async (r:GardenReference)=>({state:'fresh' as const,value:{reference:r,position:3,title:r.id==='product:garden-architecture'?'Architecture':r.id==='product:garden-browser'?'Browser':'Organisation outcome',kind:r.ledger==='organisation'?'organisation-goal' as const:'product' as const,purpose:'A product purpose',outcome:'An intended outcome'}}));
 const orgRef={tenant:'candidate',ledger:'organisation',id:'org:goal'};
 const runtime:GardenRuntimeReader={children:base.children,detail:productDetail,organisation:async()=>({state:'fresh',value:{products:[{reference:ref('product:garden-architecture'),title:'Architecture',position:3},{reference:ref('product:garden-browser'),title:'Browser',position:3}],nodes:[{reference:orgRef,title:'Organisation outcome',kind:'organisation-goal',position:4}],relationships:[{reference:{tenant:'candidate',ledger:'organisation',id:'link:a'},position:4,from:ref('product:garden-architecture'),to:orgRef,type:'contributes-to'}]}})};
 render(<ProductSession tenant="candidate" runtime={runtime}/>);
 await screen.findByRole('button',{name:'Architecture'});await user.click(screen.getByRole('button',{name:'Organisation outcome'}));
 expect(await within(screen.getByLabelText('Inspector')).findByText('Organisation outcome')).toBeTruthy();
 expect((screen.getByLabelText('Product') as HTMLSelectElement).value).toBe('product:garden-architecture');
 await user.click(screen.getByRole('button',{name:'Browser'}));
 expect((screen.getByLabelText('Product') as HTMLSelectElement).value).toBe('product:garden-browser');
 expect(await screen.findByRole('option',{name:/Browser Goal/})).toBeTruthy();
 expect(await within(screen.getByLabelText('Inspector')).findByText('Browser')).toBeTruthy();
});

it('reports an unconfigured Organisation source and restores the panel preference', async () => {
 const runtime=makeRuntime(),user=userEvent.setup();const view=render(<ProductSession tenant="candidate" runtime={runtime}/>);
 expect(await screen.findByText(/Organisational context: unavailable/)).toBeTruthy();
 const height=screen.getByRole('separator',{name:'Organisation height'});fireEvent.keyDown(height,{key:'ArrowDown'});expect(height.getAttribute('aria-valuenow')).toBe('122');
 await user.click(screen.getByRole('button',{name:'Collapse Organisation Explorer'}));
 expect(screen.queryByRole('region',{name:'Organisation relationships'})).toBeNull();
 view.unmount();render(<ProductSession tenant="candidate" runtime={runtime}/>);
 expect(screen.getByRole('button',{name:'Expand Organisation Explorer'})).toBeTruthy();
 await user.click(screen.getByRole('button',{name:'Expand Organisation Explorer'}));
 expect(screen.getByRole('separator',{name:'Organisation height'}).getAttribute('aria-valuenow')).toBe('122');
});
