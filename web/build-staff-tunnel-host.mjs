import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { withoutProductionHostProof } from './build-without-production-host-proof.mjs';

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const maximumBundleBytes = 1024 * 1024;
const bundleName = 'staff-tunnel-host.js';

export async function buildStaffTunnelHost(outputDirectory = join(scriptDirectory, 'dist', 'staff-tunnel-host')) {
  const { metafile, outputFiles } = await build({
    entryPoints: [join(scriptDirectory, 'src', 'staff-tunnel-host.ts')],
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
  if (outputFiles.length !== 1 || !bundle?.contents.length || bundle.contents.length > maximumBundleBytes ||
      /^[\t ]*\/\/[#@] sourceMappingURL=/m.test(bundle.text) ||
      Object.values(metafile.outputs).some((output) => output.imports.length > 0)) {
    throw new Error('Invalid synthetic staff tunnel host bundle');
  }

  const manifest = {
    version: 2,
    purpose: 'synthetic-staff-tunnel-host',
    js_bytes: bundle.contents.length,
    js_sha256: createHash('sha256').update(bundle.contents).digest('hex'),
  };
  await mkdir(outputDirectory, { recursive: true });
  await writeFile(join(outputDirectory, bundleName), bundle.contents);
  await writeFile(join(outputDirectory, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return manifest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await buildStaffTunnelHost();
}
