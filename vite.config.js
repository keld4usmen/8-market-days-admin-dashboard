import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const configuredUrl = Object.prototype.hasOwnProperty.call(
    process.env,
    'VITE_API_URL'
  )
    ? process.env.VITE_API_URL?.trim()
    : env.VITE_API_URL?.trim()

  if (mode === 'production') {
    if (!configuredUrl) {
      throw new Error(
        'VITE_API_URL is required for production builds and must use HTTPS.'
      )
    }

    let parsedUrl

    try {
      parsedUrl = new URL(configuredUrl)
    } catch {
      throw new Error(
        'VITE_API_URL must be a valid production HTTPS URL.'
      )
    }

    if (parsedUrl.protocol !== 'https:' || !parsedUrl.hostname) {
      throw new Error(
        'VITE_API_URL must use HTTPS in production.'
      )
    }
  }

  return {
    devtools: {
      // Remove this `apply` property to enable devtools for build as well
      apply: 'serve',
    },
    plugins: [react()],
  }
})
