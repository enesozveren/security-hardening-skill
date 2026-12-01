import { defineConfig } from 'vite'

// The collector (npm run collector) listens on 127.0.0.1:4317. Proxying it keeps the browser
// on one origin, so no CORS is needed and nothing is exposed beyond localhost.
export default defineConfig({
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': { target: 'http://127.0.0.1:4317', changeOrigin: false },
    },
  },
})
