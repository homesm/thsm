import { defineConfig, type Plugin } from 'vite';
// `npm run dev:mock` serves the UI against the sample daemon in mock/mock.ts instead of thsm.
// `npm run dev` proxies the API to a running thsm (THSM_URL, default http://127.0.0.1:8091).
const mock = (): Plugin => ({name: 'thsm-mock', apply: 'serve', transformIndexHtml: html => html.replace('<head>', '<head><script type="module" src="/mock/mock.ts"></script>')});
const target = process.env.THSM_URL || 'http://127.0.0.1:8091';
export default defineConfig(({mode}) => ({
  esbuild: {jsx: 'automatic', jsxImportSource: 'preact'},
  plugins: [...(mode === 'mock' ? [mock()] : [])],
  build: {target: 'es2022', sourcemap: false, modulePreload: false},
  server: {host: '127.0.0.1', ...(mode === 'mock' ? {} : {proxy: {'/api': {target, ws: true}}})},
}));
