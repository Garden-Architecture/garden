import React, { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ProductSession } from "./product-session";
import { createRuntimeReader } from "./runtime-adapter";

const transport = {
  request: async (action, input) => invoke("garden_runtime_request", { request: { action, ...input } }),
} satisfies import('./runtime-adapter').RuntimeTransport;

export function ProductExplorer() {
  const [tenant, setTenant] = useState<string>();
  const [unavailable, setUnavailable] = useState(false);
  const runtime = useMemo(()=>createRuntimeReader(transport,"product-tree-navigation",tenant),[tenant]);
  useEffect(() => {
    let active = true;
    invoke<{tenant:string}>("garden_runtime_info").then(info => {
      if (active && info.tenant) setTenant(info.tenant);
    }).catch(() => { if (active) setUnavailable(true); });
    return () => { active = false; };
  }, []);
  if (unavailable) return <p>Participant Runtime unavailable.</p>;
  if (!tenant) return <p>Connecting to the participant Runtime…</p>;
  return <ProductSession tenant={tenant} runtime={runtime}/>;
}
