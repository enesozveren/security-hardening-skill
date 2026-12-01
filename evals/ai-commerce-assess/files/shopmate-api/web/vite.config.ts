import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Only variables prefixed with VITE_ are exposed to the browser bundle.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': 'http://localhost:4000' } },
});
