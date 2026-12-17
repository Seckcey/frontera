import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { withoutStaffViewer } from './build-without-production-host-proof.mjs';

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
export const PRODUCTION_HOST_MAX_BYTES = 1024 * 1024;
export const PRODUCTION_HOST_BUNDLE_NAME = 'staff-tunnel-production-host.js';
export const PRODUCTION_HOST_MANIFEST_NAME = 'manifest.json';
export const PRODUCTION_HOST_PURPOSE = 'production-staff-tunnel-host';
export const PRODUCTION_HOST_SOURCE_PAGE = 'https://frontera-host.invalid/staff-tunnel-host.html';
export const PRODUCTION_VIEWER_ORIGIN_META = 'frontera-viewer-origin';
export const PRODUCTION_HOST_SOCKET_META = 'frontera-host-socket';
export const DEFAULT_PRODUCTION_OUTPUT_DIR = join(scriptDirectory, 'dist-staff-tunnel-production-host');

const REQUIRED_MANIFEST_KEYS = [
  'version',
  'purpose',
  'js_file',
  'source_page',
  'viewer_origin_meta',
  'host_socket_meta',
  'max_js_bytes',
  'js_bytes',
  'js_sha256',
];

const FORBIDDEN_INPUT_PATTERNS = [
  /(?:^|\/)src\/staff-tunnel-host\.ts$/,
  /(?:^|\/)src\/staff-tunnel-host-encoder\.ts$/,
  /(?:^|\/)src\/staff-tunnel-host-protocol\.ts$/,
  /(?:^|\/)src\/staff-tunnel-host-state\.ts$/,
  /(?:^|\/)tests\//,
  /\.spec\.ts$/,
];

const FORBIDDEN_BUNDLE_PATTERNS = [
  /^[\t ]*\/\/[#@] sourceMappingURL=/m,
  /sourceMappingURL=/i,
  /frontera-synthetic-socket-target/i,
  /synthetic-staff-tunnel-host/i,
  /SyntheticStaffTunnelHost/,
  /bootSyntheticHost/,
  /encodeSyntheticHostFrame/,
  /\bsynthetic\b/i,
  /\b127\.0\.0\.1\b/,
  /__frontera/i,
  /fault[_-]?hook/i,
  /inject[_-]?fault/i,
  /allow[_-]?loopback/i,
  /enable[_-]?fixtures?/i,
];

/**
 * Validates that a production host manifest strictly matches the built JS bytes.
 * @param {Record<string, unknown>} manifest
 * @param {Uint8Array} bundleBytes
 */
export function validateProductionHostManifest(manifest, bundleBytes) {
  if (!manifest || typeof manifest !== 'object' || Object.getPrototypeOf(manifest) !== Object.prototype) {
    throw new Error('Invalid production staff tunnel host manifest object');
  }
  const keys = Object.getOwnPropertyNames(manifest);
  if (keys.length !== REQUIRED_MANIFEST_KEYS.length || !REQUIRED_MANIFEST_KEYS.every((key) => Object.prototype.hasOwnProperty.call(manifest, key))) {
    throw new Error('Production staff tunnel host manifest keys mismatch');
  }
  const actualSha256 = createHash('sha256').update(bundleBytes).digest('hex');
  if (
    manifest.version !== 2 ||
    manifest.purpose !== PRODUCTION_HOST_PURPOSE ||
    manifest.js_file !== PRODUCTION_HOST_BUNDLE_NAME ||
    manifest.source_page !== PRODUCTION_HOST_SOURCE_PAGE ||
    manifest.viewer_origin_meta !== PRODUCTION_VIEWER_ORIGIN_META ||
    manifest.host_socket_meta !== PRODUCTION_HOST_SOCKET_META ||
    manifest.max_js_bytes !== PRODUCTION_HOST_MAX_BYTES ||
    typeof manifest.js_bytes !== 'number' ||
    !Number.isSafeInteger(manifest.js_bytes) ||
    manifest.js_bytes < 1 ||
    manifest.js_bytes > PRODUCTION_HOST_MAX_BYTES ||
    manifest.js_bytes !== bundleBytes.byteLength ||
    typeof manifest.js_sha256 !== 'string' ||
    !/^[a-f0-9]{64}$/.test(manifest.js_sha256) ||
    manifest.js_sha256 !== actualSha256
  ) {
    throw new Error('Production staff tunnel host manifest validation failed');
  }
}

/**
 * Builds the isolated production WebView2 staff tunnel host bundle and strict manifest.
 * Accepts no URL or runtime policy inputs; outputDirectory defaults to web/dist-staff-tunnel-production-host.
 * @param {string} [outputDirectory]
 */
export async function buildStaffTunnelProductionHost(outputDirectory = DEFAULT_PRODUCTION_OUTPUT_DIR) {
  if (typeof outputDirectory !== 'string' || outputDirectory.length === 0) {
    throw new Error('Invalid production staff tunnel host output directory');
  }

  const { metafile, outputFiles } = await build({
    absWorkingDir: scriptDirectory,
    plugins: [withoutStaffViewer],
    entryPoints: [join(scriptDirectory, 'src', 'staff-tunnel-production-host.ts')],
    outfile: PRODUCTION_HOST_BUNDLE_NAME,
    bundle: true,
    platform: 'browser',
    format: 'iife',
    target: 'es2022',
    minify: true,
    treeShaking: true,
    sourcemap: false,
    legalComments: 'none',
    charset: 'utf8',
    metafile: true,
    write: false,
  });

  const [bundle] = outputFiles;
  const outputs = Object.values(metafile.outputs);
  if (
    outputFiles.length !== 1 ||
    !bundle?.contents.length ||
    bundle.contents.length > PRODUCTION_HOST_MAX_BYTES ||
    outputs.length !== 1 ||
    outputs.some((output) => output.imports.length > 0)
  ) {
    throw new Error('Invalid production staff tunnel host bundle');
  }

  const normalizedInputs = Object.keys(metafile.inputs).map((inputPath) => inputPath.replaceAll('\\', '/'));
  if (
    !normalizedInputs.some((inputPath) => /(?:^|\/)src\/staff-tunnel-production-host\.ts$/.test(inputPath)) ||
    normalizedInputs.some((inputPath) => FORBIDDEN_INPUT_PATTERNS.some((pattern) => pattern.test(inputPath)))
  ) {
    throw new Error('Production staff tunnel host bundle contains forbidden source inputs');
  }

  if (FORBIDDEN_BUNDLE_PATTERNS.some((pattern) => pattern.test(bundle.text))) {
    throw new Error('Production staff tunnel host bundle contains forbidden markers');
  }

  if (
    !bundle.text.includes(PRODUCTION_HOST_SOURCE_PAGE) ||
    !bundle.text.includes(PRODUCTION_VIEWER_ORIGIN_META) ||
    !bundle.text.includes(PRODUCTION_HOST_SOCKET_META) ||
    !bundle.text.includes('H2 READY PROOF1')
  ) {
    throw new Error('Production staff tunnel host bundle is missing required production identifiers');
  }

  const manifest = {
    version: 2,
    purpose: PRODUCTION_HOST_PURPOSE,
    js_file: PRODUCTION_HOST_BUNDLE_NAME,
    source_page: PRODUCTION_HOST_SOURCE_PAGE,
    viewer_origin_meta: PRODUCTION_VIEWER_ORIGIN_META,
    host_socket_meta: PRODUCTION_HOST_SOCKET_META,
    max_js_bytes: PRODUCTION_HOST_MAX_BYTES,
    js_bytes: bundle.contents.length,
    js_sha256: createHash('sha256').update(bundle.contents).digest('hex'),
  };
  validateProductionHostManifest(manifest, bundle.contents);

  await mkdir(outputDirectory, { recursive: true });
  await writeFile(join(outputDirectory, PRODUCTION_HOST_BUNDLE_NAME), bundle.contents);
  await writeFile(join(outputDirectory, PRODUCTION_HOST_MANIFEST_NAME), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return manifest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length > 2) {
    throw new Error('build-staff-tunnel-production-host.mjs accepts no CLI arguments');
  }
  await buildStaffTunnelProductionHost();
}
