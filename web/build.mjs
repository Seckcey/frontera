import { copyFile, mkdir } from 'node:fs/promises';
import { build } from 'esbuild';

await mkdir('dist', { recursive: true });
await build({
  entryPoints: ['src/main.ts', 'src/style.css'],
  outdir: 'dist',
  bundle: true,
  format: 'esm',
  target: 'es2022',
  legalComments: 'none',
});
await copyFile('index.html', 'dist/index.html');
