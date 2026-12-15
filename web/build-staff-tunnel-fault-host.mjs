import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { withoutProductionHostProof } from './build-without-production-host-proof.mjs';

const outputDirectory = process.argv[2];
if (process.argv.length !== 3 || !outputDirectory) throw new Error('Supply a private fault bundle output directory');
const directory = dirname(fileURLToPath(import.meta.url));
const bundleName = 'staff-tunnel-fault-host.js';
const { metafile, outputFiles } = await build({
  entryPoints: [join(directory, 'fixtures', 'staff-tunnel-fault-host.ts')],
  plugins: [withoutProductionHostProof],
  outfile: bundleName,
  bundle: true,
  platform: 'browser',
  format: 'iife',
  target: 'es2022',
  minify: true,
  sourcemap: false,
  legalComments: 'none',
  charset: 'utf8',
  metafile: true,
  write: false,
});
const [bundle] = outputFiles;
if (outputFiles.length !== 1 || !bundle?.contents.length || bundle.contents.length > 1024 * 1024 ||
    /^[\t ]*\/\/[#@] sourceMappingURL=/m.test(bundle.text) ||
    Object.values(metafile.outputs).some((output) => output.imports.length > 0)) throw new Error('Invalid fault host bundle');

const sha256 = createHash('sha256').update(bundle.contents).digest();
await mkdir(outputDirectory, { recursive: true });
await writeFile(join(outputDirectory, bundleName), bundle.contents, { flag: 'wx' });
console.log(JSON.stringify({ bytes: bundle.contents.length, sha256: sha256.toString('hex'), sri: `sha256-${sha256.toString('base64')}` }));
