import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  define: {
    __OBSCURA_SERVER_URL__: JSON.stringify(globalThis.process?.env?.OBSCURA_SERVER_URL ?? 'ws://127.0.0.1:18080/ws'),
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
  },
});
