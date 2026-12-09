const CACHE_NAME = '8md-admin-shell-v1'

const APP_SHELL = [
  '/',
  '/index.html',
  '/offline.html',
]

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL))
  )
  self.skipWaiting()
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key.startsWith('8md-admin-shell-') && key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      )
    )
  )
  self.clients.claim()
})

self.addEventListener('fetch', (event) => {
  const request = event.request
  const url = new URL(request.url)

  // Only handle requests belonging to this application.
  if (url.origin !== self.location.origin) return

  // Never intercept API requests, authentication, or admin data.
  if (url.pathname.startsWith('/api/')) return

  // Never cache documentation or API schema routes.
  if (
    url.pathname.startsWith('/docs') ||
    url.pathname.startsWith('/redoc') ||
    url.pathname.startsWith('/openapi.json')
  ) return

  // Handle only page navigations with a network-first strategy.
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request).catch(async () => {
        const cachedPage = await caches.match('/index.html')
        return cachedPage || caches.match('/offline.html')
      })
    )
    return
  }

  // Cache only static files that belong to the app shell.
  if (
    request.method === 'GET' &&
    (
      url.pathname.startsWith('/assets/') ||
      url.pathname.startsWith('/icons/') ||
      url.pathname === '/favicon.svg'
    )
  ) {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        const cached = await cache.match(request)
        if (cached) return cached

        const response = await fetch(request)
        if (response.ok) {
          await cache.put(request, response.clone())
        }
        return response
      })
    )
  }
})
