import type React from 'react';
export type GardenDrag = { type:'item'|'track'; id:string; x:number; y:number; phase:'move'|'drop'|'cancel' };
/** Shared pointer transport: a local UI gesture, never a domain mutation. */
export function beginGardenDrag(e:React.PointerEvent, type:GardenDrag['type'], id:string, label:string) {
 if(e.button!==0 || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey)return;
 const startX=e.clientX,startY=e.clientY,pointer=e.pointerId; let active=false,preview:HTMLDivElement|undefined;
 const emit=(phase:GardenDrag['phase'],p:PointerEvent)=>window.dispatchEvent(new CustomEvent<GardenDrag>('garden-ui-drag',{detail:{type,id,x:p.clientX,y:p.clientY,phase}}));
 const move=(p:PointerEvent)=>{
  if(p.pointerId!==pointer)return;
  if(!active && Math.hypot(p.clientX-startX,p.clientY-startY)>5){active=true;preview=document.createElement('div');preview.className='garden-drag-preview';preview.textContent=label;document.body.appendChild(preview);}
  if(active){p.preventDefault();if(preview){preview.style.left=`${p.clientX+10}px`;preview.style.top=`${p.clientY+10}px`;}emit('move',p);}
 };
 const end=(p:PointerEvent)=>{if(p.pointerId!==pointer)return;cleanup();if(active){p.preventDefault();emit(p.type==='pointercancel'?'cancel':'drop',p);}};
 const cleanup=()=>{document.removeEventListener('pointermove',move,true);document.removeEventListener('pointerup',end,true);document.removeEventListener('pointercancel',end,true);preview?.remove();};
 document.addEventListener('pointermove',move,true);document.addEventListener('pointerup',end,true);document.addEventListener('pointercancel',end,true);
}
