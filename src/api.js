const DEVELOPMENT_API_URL = 'http://localhost:8000'

const configuredUrl = import.meta.env.VITE_API_URL?.trim()
let apiUrl

if (import.meta.env.DEV) {
  apiUrl = configuredUrl || DEVELOPMENT_API_URL
} else {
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

  apiUrl = configuredUrl
}

export const API_URL = apiUrl.replace(/\/+$/, '')
