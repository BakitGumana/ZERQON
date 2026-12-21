import { defineConfig } from 'vite'
import { mkdirSync, writeFileSync } from 'node:fs'
import react from '@vitejs/plugin-react'

// dev proxy: /api and WS go to the Go API on 127.0.0.1:8080
export default defineConfig({
  plugins: [
    react(),
    {
      // Empty dist on every build so old hashed bundles (embedded into the Go
      // binary via //go:embed all:dist) never linger, then restore the tracked
      // placeholder needed by a clean-tree `go build`.
      name: 'keep-dist-gitkeep',
      closeBundle() {
        mkdirSync('dist', { recursive: true })
        writeFileSync('dist/.gitkeep', '')
      },
    },
  ],
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8080',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
})
