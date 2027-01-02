// Precompressed copies of the built UI (`.gz`, `.br` next to each text file), so a server that
// honours Accept-Encoding sends them without compressing on the device.
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { gzipSync, brotliCompressSync, constants } from 'node:zlib';
const root = 'dist';
let raw = 0, gz = 0, br = 0, count = 0;
async function visit(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) { await visit(path); continue; }
    if (!entry.isFile()) throw Error('UI package contains a non-regular file');
    if (/\.(br|gz)$/.test(entry.name)) continue;
    const bytes = await readFile(path);
    if (!bytes.length || bytes.length > 1024 * 1024) throw Error(`${path}: a UI file is 1 byte to 1 MiB`);
    if (++count > 64) throw Error('the UI package has more than 64 files');
    raw += bytes.length;
    if (!/\.(js|css|html|svg|json)$/.test(path)) continue;
    const g = gzipSync(bytes, { level: 9 });
    const b = brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } });
    await writeFile(`${path}.gz`, g); await writeFile(`${path}.br`, b);
    gz += g.length; br += b.length;
  }
}
await visit(root);
console.log(`ui/dist: ${count} files, ${raw} bytes, ${gz} gzip, ${br} brotli`);
