import { defineConfig } from 'vitest/config';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The server embeds `dist/` (or serves it with --web-dir). Asset names carry a content hash and
// live under `assets/`, which the server caches for good; `index.html` is always revalidated.
export default defineConfig({
  plugins: [svelte()],
  base: '/',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    // no inline polyfill: the server's CSP allows no inline script, and modern browsers need none
    modulePreload: { polyfill: false },
  },
  server: {
    // `npm run dev`: the app on :5173, the API from a girust started with `girust serve`
    proxy: {
      '/api': 'http://127.0.0.1:8080',
      '/git': 'http://127.0.0.1:8080',
    },
  },
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
});
