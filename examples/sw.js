self.addEventListener('install', function () { self.skipWaiting(); });
self.addEventListener('fetch', function (e) {
  if (e.request.url.endsWith('/ping-printer')) {
    e.respondWith(fetch('http://127.0.0.1:13528/status'));
  }
});
