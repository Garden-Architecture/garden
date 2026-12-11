export interface ResourceAddress {
  scheme: 'fm';
  tenant: string;
  ledger: string;
  domain: string;
  resourceType: string;
  identity: string;
  version?: number;
  at?: string;
}

const segment = /^[a-z][a-z0-9.-]{0,63}$/;

export function formatResourceAddress(address: ResourceAddress): string {
  for (const [name, value] of Object.entries({ tenant: address.tenant, ledger: address.ledger, domain: address.domain, resourceType: address.resourceType })) {
    if (!segment.test(value)) throw new Error(`Invalid resource address ${name}`);
  }
  if (!address.identity || address.identity.length > 512) throw new Error('Invalid resource identity');
  if (address.version !== undefined && (!Number.isInteger(address.version) || address.version < 1)) throw new Error('Invalid resource version');
  if (address.version !== undefined && address.at !== undefined) throw new Error('Resource address cannot select both version and time');
  if (address.at !== undefined && Number.isNaN(Date.parse(address.at))) throw new Error('Invalid temporal selector');
  const url = new URL(`fm://${address.tenant}/${address.ledger}/${address.domain}/${address.resourceType}/${encodeURIComponent(address.identity)}`);
  if (address.version !== undefined) url.searchParams.set('v', String(address.version));
  if (address.at !== undefined) url.searchParams.set('at', new Date(address.at).toISOString());
  return url.toString();
}

export function parseResourceAddress(input: string): ResourceAddress {
  if (!input.startsWith('fm://')) throw new Error('Resource address must use fm://');
  let url: URL;
  try { url = new URL(input); } catch { throw new Error('Invalid resource address URI'); }
  if (url.protocol !== 'fm:' || url.username || url.password || url.port || url.hash) throw new Error('Invalid resource address URI components');
  if (url.hostname !== url.hostname.toLowerCase()) throw new Error('Resource address tenant must be lower-case');
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length !== 4) throw new Error('Resource address requires ledger/domain/type/identity');
  const unknownQuery = [...url.searchParams.keys()].filter((key) => key !== 'v' && key !== 'at');
  if (unknownQuery.length) throw new Error(`Unknown resource selector: ${unknownQuery[0]}`);
  const versionRaw = url.searchParams.get('v');
  const atRaw = url.searchParams.get('at');
  const parsed: ResourceAddress = {
    scheme: 'fm', tenant: url.hostname, ledger: parts[0]!, domain: parts[1]!, resourceType: parts[2]!, identity: decodeURIComponent(parts[3]!),
    version: versionRaw === null ? undefined : Number(versionRaw),
    at: atRaw === null ? undefined : atRaw,
  };
  const normalized = formatResourceAddress(parsed);
  if (normalized !== input) throw new Error(`Resource address is not canonical; use ${normalized}`);
  return parsed;
}

export function normalizeResourceAddress(input: string): string {
  const url = new URL(input);
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length !== 4) throw new Error('Resource address requires ledger/domain/type/identity');
  return formatResourceAddress({
    scheme: 'fm', tenant: url.hostname.toLowerCase(), ledger: parts[0]!.toLowerCase(), domain: parts[1]!.toLowerCase(), resourceType: parts[2]!.toLowerCase(), identity: decodeURIComponent(parts[3]!),
    version: url.searchParams.has('v') ? Number(url.searchParams.get('v')) : undefined,
    at: url.searchParams.get('at') ?? undefined,
  });
}

export function sameResourceAddress(a: string, b: string): boolean {
  return normalizeResourceAddress(a) === normalizeResourceAddress(b);
}

export function withoutTemporalSelector(input: string): string {
  const parsed = parseResourceAddress(input);
  return formatResourceAddress({ ...parsed, version: undefined, at: undefined });
}
