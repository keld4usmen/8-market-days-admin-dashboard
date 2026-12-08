const DEVELOPMENT_API_URL = 'http://localhost:8000'

const configuredUrl = import.meta.env.VITE_API_URL?.trim()
let apiUrl

if (import.meta.env.DEV) {
  if (configuredUrl) {
    let parsedUrl

    try {
      parsedUrl = new URL(configuredUrl)
    } catch {
      throw new Error(
        'VITE_API_URL must be a valid development HTTP or HTTPS URL.'
      )
    }

    if (
      !['http:', 'https:'].includes(parsedUrl.protocol) ||
      !parsedUrl.hostname
    ) {
      throw new Error(
        'VITE_API_URL must be a valid development HTTP or HTTPS URL.'
      )
    }
  }

  apiUrl = configuredUrl || DEVELOPMENT_API_URL
} else {
  apiUrl = ''
}

export const API_URL = apiUrl.replace(/\/+$/, '')
