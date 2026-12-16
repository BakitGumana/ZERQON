import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// dev proxy: /api and WS go to the Go API on 127.0.0.1:8080
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8080',
    },
  },
  build: {
    outDir: 'dist',
    // Keep dist/.gitkeep (web/embed.go's //go:embed placeholder) alive: a
    // local build must not break the next `go build ./...` on a clean tree.
    // Old hashed assets linger harmlessly; releases build from a clean
    // checkout where only the placeholder precedes the fresh output.
    emptyOutDir: false,
  },
})
