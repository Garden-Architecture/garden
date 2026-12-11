import { StringDecoder } from 'node:string_decoder';
import type { Readable } from 'node:stream';

// Decode across byte boundaries while enforcing the limit on the original bytes.
export async function readSnapshotInput(stream: Readable): Promise<string> {
  const decoder = new StringDecoder('utf8');
  let input = '';
  let bytes = 0;
  for await (const chunk of stream) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += data.length;
    if (bytes > 8 * 1024 * 1024) throw new Error('Snapshot input too large');
    input += decoder.write(data);
  }
  return input + decoder.end();
}
