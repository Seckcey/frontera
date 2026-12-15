import { readFile } from 'node:fs/promises';
import { dirname } from 'node:path';

const begin = '/* production-host:begin */';
const end = '/* production-host:end */';

// Preserve the pinned legacy bundles by excluding production WebView2 hooks before esbuild runs.
export const withoutProductionHostProof = {
  name: 'without-production-host-proof',
  setup(build) {
    build.onLoad({ filter: /tunnel-client\.ts$/ }, async ({ path }) => {
      const source = await readFile(path, 'utf8');
      const blocks = source.split(begin);
      let contents = blocks.shift();
      if (blocks.length === 0 || contents.includes(end)) throw new Error('Missing production host proof block');
      for (const block of blocks) {
        const parts = block.split(end);
        if (parts.length !== 2) throw new Error('Unbalanced production host proof block');
        contents += parts[1];
      }
      return { contents, loader: 'ts', resolveDir: dirname(path) };
    });
  },
};
