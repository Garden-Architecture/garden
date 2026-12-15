// Synthetic acceptance client; all credentials are supplied by its test parent.
import { DomainLedgerRegistry } from '../../../components/registry/dist/core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../../../components/registry/dist/core/ledgers/http-postgres-adapter.js';
import { productLedgerManifest } from '../../../components/registry/dist/domains/product/manifest.js';
import { LocalInterests } from '../../../components/registry/dist/core/runtime-store/interests.js';
import { ComposedWork } from '../../../components/registry/dist/core/runtime-store/composed-work.js';
import { nodeTitleMapping } from '../../../components/registry/dist/core/runtime-store/semantic-mapping.js';
import { productDescriptionMapping } from '../../../components/registry/dist/domains/product/description-mapping.js';
const [directory,base,mode]=process.argv.slice(2), token=process.env.FIXTURE_TOKEN;
const input=JSON.parse(process.env.FIXTURE_INPUT||'{}'),registry=new DomainLedgerRegistry();
for(const ledgerId of ['product','work']) registry.install(new HttpPostgresLedgerAdapter({...productLedgerManifest,ledgerId},base,async()=>ledgerId==='work'?process.env.FIXTURE_WORK_TOKEN:token));
const context={actorId:'software:reader',tenantId:'tenant',namespaceId:'product',correlationId:'synthetic-composition',capabilities:[]};
const interests=new LocalInterests(directory,context.actorId),runtime=new ComposedWork(directory,context.actorId,registry,context,interests,[nodeTitleMapping,productDescriptionMapping]);
let out;const measures={};const timed=async(name,fn)=>{const start=performance.now();const value=await fn();measures[name]=performance.now()-start;return value;};
if(mode==='capture') {
 for(const [id,ledger,root] of [['a','product','product:recovery'],['b','product','product:recovery'],['c','work','work:representation']]) await interests.put({id,tenant:'tenant',ledger,root,relationship:'contains',purpose:'development',reason:'current-work',expiresAt:'2099-01-01T00:00:00.000Z'});
 const initial=await timed('acquireComposeMs',()=>runtime.refresh(new Date()));const product=await timed('productProposeMs',()=>runtime.propose('product','product:recovery','title','Product revised'));const work=await timed('workProposeMs',()=>runtime.propose('work','work:representation','title','Work revised'));const derived=await runtime.propose('product','product:recovery','summary','unmapped edit');
 await interests.release('a');const retained=await timed('refreshTwoSourcesMs',()=>runtime.refresh(new Date()));await interests.release('b');const released=await timed('refreshOneSourceMs',()=>runtime.refresh(new Date()));await interests.put({id:'b',tenant:'tenant',ledger:'product',root:'product:recovery',relationship:'contains',purpose:'development',reason:'current-work',expiresAt:'2099-01-01T00:00:00.000Z'});await runtime.refresh(new Date());
 out={initial,product,work,derived,retained,released};
} else if(mode==='plan') out={product:await timed('productPlanMs',()=>runtime.plan(input.product)),work:await timed('workPlanMs',()=>runtime.plan(input.work))};
else if(mode==='replan') {await runtime.refresh(new Date());const draft=await runtime.propose('work','work:representation','title','Work revised');out={draft,plan:await runtime.plan(draft.id)};}
else if(mode==='description') {await runtime.refresh(new Date());const draft=await runtime.propose('product','product:recovery','description','Updated purpose evidence');out={draft,plan:await runtime.plan(draft.id)};}
else if(mode==='execute') out=await runtime.execute(input.id,input.approval);
else if(mode==='reconcile') out={product:await timed('productReconcileMs',()=>runtime.reconcile(input.product)),work:await timed('workReconcileMs',()=>runtime.reconcile(input.work)),context:await timed('recalculateMs',()=>runtime.refresh(new Date()))};
else if(mode==='progress') out=await runtime.progress();
else if(mode==='refresh') out={context:await runtime.refresh(new Date())};
else throw Error('unknown mode');
process.stdout.write(JSON.stringify({...out,measures}));
