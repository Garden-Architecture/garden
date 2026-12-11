import { createHash, randomUUID } from 'node:crypto';
import { link, lstat, mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';

const maxRecordBytes = 64 * 1024 * 1024;

// Participant-local derived state. Files are owner-readable only and replaced
// atomically; this store never grants authority or publishes a working set.
export class LocalJsonStore {
  private readonly directory: string;

  constructor(directory: string) {
    if (!isAbsolute(directory)) throw new Error('Participant state directory must be absolute');
    this.directory = resolve(directory);
  }

  private async prepare(): Promise<void> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const info = await lstat(this.directory);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('Participant state directory must be a real directory');
    if ((info.mode & 0o077) !== 0) throw new Error('Participant state directory must not be accessible by group or others');
    if (typeof process.getuid === 'function' && info.uid !== process.getuid()) throw new Error('Participant state directory ownership mismatch');
  }

  private pathFor(key: string): string {
    if (!key || key.length > 4096) throw new Error('Invalid participant state key');
    return join(this.directory, createHash('sha256').update(key).digest('hex') + '.json');
  }

  async read(key: string): Promise<unknown | undefined> {
    await this.prepare();
    const path = this.pathFor(key);
    let info;
    try { info = await lstat(path); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
      throw error;
    }
    if (!info.isFile() || info.isSymbolicLink()) throw new Error('Participant state record must be a regular file');
    if ((info.mode & 0o077) !== 0) throw new Error('Participant state record must not be accessible by group or others');
    if (typeof process.getuid === 'function' && info.uid !== process.getuid()) throw new Error('Participant state record ownership mismatch');
    if (info.size > maxRecordBytes) throw new Error('Participant state record is too large');
    try { return JSON.parse(await readFile(path, 'utf8')) as unknown; }
    catch { throw new Error('Participant state record is not valid JSON'); }
  }

  async write(key: string, value: unknown): Promise<void> {
    await this.publish(key, value, false);
  }

  // Publish a complete record exactly once across independent processes.
  async create(key: string, value: unknown): Promise<boolean> {
    return this.publish(key, value, true);
  }

  private async publish(key: string, value: unknown, exclusive: boolean): Promise<boolean> {
    await this.prepare();
    const path = this.pathFor(key);
    const bytes = Buffer.from(JSON.stringify(value) + '\n', 'utf8');
    if (bytes.length > maxRecordBytes) throw new Error('Participant state record is too large');
    const temporary = `${path}.${process.pid}.${randomUUID()}.tmp`;
    const handle = await open(temporary, 'wx', 0o600);
    try {
      try {
        await handle.writeFile(bytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
      if (exclusive) {
        try { await link(temporary, path); }
        catch (error) {
          if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
          throw error;
        }
      } else {
        await rename(temporary, path);
      }
      if (exclusive) {
        const directory = await open(this.directory, 'r');
        try { await directory.sync(); }
        finally { await directory.close(); }
      }
      return true;
    } finally {
      await rm(temporary, { force: true });
    }
  }
}
