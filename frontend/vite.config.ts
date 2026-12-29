import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig(({ mode }) => ({
  base: mode === 'portfolio' ? './' : '/',
  build: { outDir: mode === 'desktop' ? 'desktop-dist' : mode === 'portfolio' ? 'portfolio-dist' : 'dist' },
  plugins: [react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
}))
