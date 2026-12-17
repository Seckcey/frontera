import { readFile } from 'node:fs/promises';
import { dirname } from 'node:path';

// Keep role-specific hooks out of the other role's pinned bundle.
function omitBlocks(source, role) {
  const begin = `/* ${role}:begin */`;
  const end = `/* ${role}:end */`;
  const blocks = source.split(begin);
  let contents = blocks.shift();
  if (blocks.length === 0 || contents.includes(end)) throw new Error(`Missing ${role} block`);
  for (const block of blocks) {
    const parts = block.split(end);
    if (parts.length !== 2) throw new Error(`Unbalanced ${role} block`);
    contents += parts[1];
  }
  return contents;
}

const omit = (...roles) => ({
  name: 'without-' + roles.join('-'),
  setup(build) {
    build.onLoad({ filter: /tunnel-client\.ts$/ }, async ({ path }) => {
      const source = await readFile(path, 'utf8');
      const contents = roles.reduce(omitBlocks, source);
      return { contents, loader: 'ts', resolveDir: dirname(path) };
    });
  },
});

export const withoutProductionHostProof = omit('production-host');
export const withoutStaffViewer = omit('staff-viewer');
export const withoutProductionRoles = omit('production-host', 'staff-viewer');
