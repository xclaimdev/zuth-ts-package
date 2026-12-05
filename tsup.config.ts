import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    'tenant/index': 'src/tenant/index.ts',
    'verify/index': 'src/verify/index.ts',
    'router/index': 'src/router/index.ts',
  },
  format: ['cjs', 'esm'],
  dts: true,
  splitting: false,
  sourcemap: true,
  clean: true,
  minify: false,
  treeshake: true,
  platform: 'neutral',
  target: 'es2020',
  external: ['axios', 'crypto', 'buffer'],
  outExtension({ format }) {
    return { js: format === 'esm' ? '.esm.js' : '.js' };
  },
});

