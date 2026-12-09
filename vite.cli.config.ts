import { defineConfig } from 'vite';

// Bundles the CLI into a single ESM file so `npx mcp-audit` works without tsx.
export default defineConfig({
  build: {
    ssr: 'src/cli.ts',
    outDir: 'dist-cli',
    emptyOutDir: true,
    target: 'node20',
    rollupOptions: {
      output: { entryFileNames: 'cli.js', format: 'es' },
    },
  },
  ssr: { noExternal: true },
});
