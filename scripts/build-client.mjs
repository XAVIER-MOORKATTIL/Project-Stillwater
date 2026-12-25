import * as esbuild from 'esbuild';
import { mkdir } from 'node:fs/promises';

await mkdir('public/dist', { recursive: true });

await esbuild.build({
  entryPoints: ['src/client/main.ts', 'src/client/kdf.worker.ts'],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2022',
  sourcemap: 'external',
  outdir: 'public/dist',
});
