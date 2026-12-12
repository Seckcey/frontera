import { copyFile, mkdir } from 'node:fs/promises';
import { build } from 'esbuild';

await mkdir('dist', { recursive: true });
await build({
  entryPoints: [
    'src/main.ts', 'src/style.css', 'src/managed.ts', 'src/managed-host.ts', 'src/managed.css',
    'src/managed-relay.ts', 'src/managed-relay-host.ts',
  ],
  outdir: 'dist',
  bundle: true,
  format: 'esm',
  target: 'es2022',
  legalComments: 'none',
});
await copyFile('index.html', 'dist/index.html');
