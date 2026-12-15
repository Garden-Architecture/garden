import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

export interface ContextAction { id: string; label: string; run: () => void; disabled?: boolean; shortcut?: string; separator?: boolean }
interface MenuState { x: number; y: number; actions: ContextAction[]; returnFocus: HTMLElement | null }
export function useContextMenu() {
  const [state, setState] = useState<MenuState | null>(null);
  const show = (event: React.MouseEvent | React.KeyboardEvent, actions: ContextAction[], select?: () => void) => {
    event.preventDefault(); event.stopPropagation(); select?.();
    const target = event.currentTarget as HTMLElement;
    const rect = target.getBoundingClientRect();
    const mouse = "clientX" in event ? event as React.MouseEvent : null;
    setState({x:mouse?.clientX || rect.left, y:mouse?.clientY || rect.bottom, actions, returnFocus:target});
  };
  const key = (event: React.KeyboardEvent, actions: ContextAction[], select?: () => void) => {
    if(event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) show(event, actions, select);
  };
  const dismiss = () => { const focus=state?.returnFocus; setState(null); requestAnimationFrame(()=>focus?.focus()); };
  return {show, key, menu: state && <ContextMenu state={state} dismiss={dismiss}/>};
}
function ContextMenu({state,dismiss}:{state:MenuState;dismiss:()=>void}) {
  const ref=useRef<HTMLDivElement>(null);
  useLayoutEffect(()=>{ const el=ref.current; if(!el)return; const r=el.getBoundingClientRect(); el.style.left=`${Math.max(4,Math.min(state.x,window.innerWidth-r.width-4))}px`; el.style.top=`${Math.max(4,Math.min(state.y,window.innerHeight-r.height-4))}px`; el.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus(); },[state]);
  useEffect(()=>{ const outside=(e:PointerEvent)=>{if(!ref.current?.contains(e.target as Node))dismiss();}; document.addEventListener('pointerdown',outside,true);return()=>document.removeEventListener('pointerdown',outside,true); },[state]);
  return createPortal(<div ref={ref} role="menu" className="garden-context-menu" style={{left:state.x,top:state.y}} onContextMenu={e=>e.preventDefault()} onKeyDown={e=>{
    if(e.key==='Escape'){e.preventDefault();dismiss();return;}
    if(!['ArrowDown','ArrowUp','Home','End'].includes(e.key))return;
    e.preventDefault(); const buttons=Array.from(ref.current?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)')||[]); if(!buttons.length)return; const i=buttons.indexOf(document.activeElement as HTMLButtonElement); const n=e.key==='Home'?0:e.key==='End'?buttons.length-1:(i+(e.key==='ArrowDown'?1:-1)+buttons.length)%buttons.length;buttons[n]?.focus();
  }}>{state.actions.map(a=><React.Fragment key={a.id}>{a.separator && <div role="separator" className="context-separator"/>}<button role="menuitem" disabled={a.disabled} onClick={()=>{dismiss();a.run();}}><span>{a.label}</span>{a.shortcut && <kbd>{a.shortcut}</kbd>}</button></React.Fragment>)}</div>,document.body);
}
export function copyReference(value: string) {
 const fallback=()=>{const input=document.createElement("textarea");input.value=value;input.style.position="fixed";input.style.left="-10000px";document.body.appendChild(input);input.select();document.execCommand("copy");input.remove();};
 if(navigator.clipboard?.writeText) void navigator.clipboard.writeText(value).catch(fallback); else fallback();
}
