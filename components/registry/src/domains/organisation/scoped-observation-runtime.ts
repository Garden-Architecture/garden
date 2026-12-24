import { createHash } from 'node:crypto';
import { z } from 'zod';

const text = z.string().min(1).max(512);
const disclosure = z.object({authority_ledger:z.literal('people'),grant:text,policy:z.literal('garden.organisation.entity-observe.v1'),purpose:text,initial_position:z.number().int().nonnegative().safe(),final_position:z.number().int().nonnegative().safe()}).strict();
const response = z.object({ tenant: text, ledger: z.literal('organisation'), participant: text, position: z.number().int().nonnegative().safe(), node: z.object({ id: text, name: text, type: z.literal('organisation-goal'), attributes: z.record(z.string(), z.unknown()) }).strict(), disclosure }).strict();
export type OrganisationObservation = z.infer<typeof response>;
export type OrganisationObservationResult = {state:'fresh';value:OrganisationObservation}|{state:'unauthenticated'|'restricted'|'unavailable'};
export interface OrganisationInterests { put(input:unknown):Promise<void>; release(id:string):Promise<void> }
export interface OrganisationObservationConfig {tenant:string;participant:string;purpose:string;authority:string;expectedPolicy:string;connection:string;origin:string;allowRemote?:boolean}

// Interests describe demand only; this Runtime cannot grant or infer access.
// The supplied authenticated transport contacts the independent authority.
export class ScopedOrganisationObservationRuntime {
 private readonly origin:string;
 constructor(private readonly config:OrganisationObservationConfig,private readonly interests:OrganisationInterests,private readonly request:typeof fetch=fetch) {
  for (const value of [config.tenant,config.participant,config.purpose,config.authority,config.expectedPolicy,config.connection]) text.parse(value);
  const u=new URL(config.origin);const local=u.hostname==='127.0.0.1'||u.hostname==='localhost'||u.hostname==='[::1]';
  if ((u.protocol!=='https:' && !(local && u.protocol==='http:')) || (!local && config.allowRemote!==true) || u.username || u.password || u.pathname!=='/' || u.search || u.hash) throw new Error('Unsupported observation origin');
  this.origin=u.origin;
 }
 private interestID(node:string,owner=''):string {return 'organisation-observation:'+createHash('sha256').update(JSON.stringify([this.config.tenant,this.config.participant,this.config.purpose,this.config.authority,this.config.expectedPolicy,this.config.connection,node,owner])).digest('hex');}
 async acquire(node:string,expiresAt:Date,interestOwner=''):Promise<OrganisationObservationResult> {
  text.parse(node);if(!Number.isFinite(expiresAt.getTime())||expiresAt.getTime()<=Date.now())throw new Error('Interest expiry required');
  if(interestOwner.length>512)throw new Error('Interest owner too long');
  await this.interests.put({id:this.interestID(node,interestOwner),tenant:this.config.tenant,ledger:'organisation',root:node,relationship:'self',purpose:this.config.purpose,reason:'software',expiresAt:expiresAt.toISOString()});
  const params=new URLSearchParams({node,authority:this.config.authority,purpose:this.config.purpose});
  try {
   const r=await this.request(`${this.origin}/v1/organisation-observation?${params}`,{method:'GET',redirect:'error',headers:{'Garden-Connection':this.config.connection},signal:AbortSignal.timeout(10000)});
   if(r.status===401)return {state:'unauthenticated'};if(r.status===403)return {state:'restricted'};if(!r.ok)return {state:'unavailable'};
   const value=response.parse(await r.json());
   if(value.tenant!==this.config.tenant||value.participant!==this.config.participant||value.node.id!==node||value.disclosure.grant!==this.config.authority||value.disclosure.policy!==this.config.expectedPolicy||value.disclosure.purpose!==this.config.purpose||value.disclosure.final_position<value.disclosure.initial_position)return {state:'unavailable'};
   return {state:'fresh',value};
  } catch {return {state:'unavailable'};}
 }
 async acquireQualified(reference:{tenant:string;ledger:string;id:string},expiresAt:Date,interestOwner=''):Promise<OrganisationObservationResult> {
  text.parse(reference.tenant);text.parse(reference.ledger);text.parse(reference.id);
  if(reference.tenant!==this.config.tenant||reference.ledger!=='organisation')return {state:'unavailable'};
  return this.acquire(reference.id,expiresAt,interestOwner);
 }
 async release(node:string,interestOwner=''):Promise<void>{text.parse(node);if(interestOwner.length>512)throw new Error('Interest owner too long');await this.interests.release(this.interestID(node,interestOwner));}
}
