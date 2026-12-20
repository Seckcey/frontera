import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { withoutProductionHostProof } from './build-without-production-host-proof.mjs';

const scriptDir = dirname(fileURLToPath(import.meta.url));

function resolveEntryPath(fileName) {
  const nested = join(scriptDir, 'src', fileName);
  if (existsSync(nested)) {
    return nested;
  }
  return join(scriptDir, fileName);
}

// A separately reviewed pilot build may link a local provider exporting
// qualifiedFronteraProfile(). It must check the current browser on every
// qualification call. The default bundle has no runtime lookup or page flag.
export async function buildStaffTunnel({ profileModule } = {}) {
  const jsEntry = resolveEntryPath('staff-tunnel-viewer.ts');
  const cssEntry = resolveEntryPath('staff-tunnel-viewer.css');
  const outDir = join(scriptDir, 'dist-staff-tunnel');
  const jsOut = join(outDir, 'viewer.js');
  const cssOut = join(outDir, 'viewer.css');
  const manifestOut = join(outDir, 'manifest.json');

  await rm(outDir, { recursive: true, force: true });
  await mkdir(outDir, { recursive: true });

  await build({
    entryPoints: [jsEntry],
    plugins: [withoutProductionHostProof],
    ...(profileModule ? { inject: [profileModule] } : { define: { qualifiedFronteraProfile: 'undefined' } }),
    outfile: jsOut,
    bundle: true,
    platform: 'browser',
    format: 'iife',
    target: 'es2022',
    sourcemap: false,
    legalComments: 'none',
    charset: 'utf8',
  });

  await build({
    entryPoints: [cssEntry],
    outfile: cssOut,
    bundle: true,
    target: 'es2022',
    sourcemap: false,
    legalComments: 'none',
    charset: 'utf8',
  });

  const [jsBytes, cssBytes] = await Promise.all([readFile(jsOut), readFile(cssOut)]);
  if (jsBytes.byteLength === 0 || cssBytes.byteLength === 0) {
    throw new Error('Staff tunnel bundle output cannot be empty');
  }

  const jsText = jsBytes.toString('utf8');
  const cssText = cssBytes.toString('utf8');
  for (const payload of ['frontera_console_v2', 'frontera_console_v3']) {
    if (!jsText.includes(payload)) throw new Error('Missing staff console parser');
  }
  if (jsText.includes('sourceMappingURL') || cssText.includes('sourceMappingURL')) {
    throw new Error('Source maps are not permitted in staff tunnel output');
  }
  if (/@import\b|url\s*\(/i.test(cssText)) {
    throw new Error('External CSS imports or URL assets are not permitted');
  }

  const jsSha256 = createHash('sha256').update(jsBytes).digest('hex').toLowerCase();
  const cssSha256 = createHash('sha256').update(cssBytes).digest('hex').toLowerCase();

  const manifest = {
    version: 2,
    js_sha256: jsSha256,
    css_sha256: cssSha256,
  };

  await writeFile(manifestOut, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return manifest;
}

await buildStaffTunnel();
