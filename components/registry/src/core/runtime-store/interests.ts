import { z } from 'zod';
import { LocalJsonStore } from './local-json-store.js';
const id=z.string().min(1).max(512);
const interestSchema=z.object({id,tenant:id,ledger:id,root:id,relationship:id,purpose:id,reason:z.enum(['current-work','responsibility','explicit','software']),expiresAt:z.string().datetime()}).strict();
type Interest=z.infer<typeof interestSchema>;
const listSchema=z.array(interestSchema).max(1000);
// Participant-local intent about context, never a disclosure grant. This store
// expects one writer per partition; authoritative access is checked separately.
export class LocalInterests {
 private readonly store:LocalJsonStore;private readonly key:string;
 constructor(directory:string,participant:string){if(!participant)throw new Error('Participant required');this.store=new LocalJsonStore(directory);this.key=JSON.stringify(['interests-v1',participant]);}
 private async all():Promise<Interest[]>{const raw=await this.store.read(this.key);return raw===undefined?[]:listSchema.parse(raw);}
 async put(input:unknown):Promise<void>{const value=interestSchema.parse(input);const entries=await this.all();const old=entries.find((x)=>x.id===value.id);if(old && (old.tenant!==value.tenant||old.ledger!==value.ledger||old.root!==value.root||old.relationship!==value.relationship))throw new Error('Interest identity reused for another scope');await this.store.write(this.key,listSchema.parse([...entries.filter((x)=>x.id!==value.id),value]));}
 async release(interestId:string):Promise<void>{const entries=await this.all();await this.store.write(this.key,entries.filter((x)=>x.id!==interestId));}
 async active(at:Date):Promise<Interest[]>{if(!Number.isFinite(at.getTime()))throw new Error('Invalid evaluation time');return (await this.all()).filter((x)=>Date.parse(x.expiresAt)>at.getTime());}
}
