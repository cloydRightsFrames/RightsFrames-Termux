// The Cloudflare Worker of rightsframes.online: the front page, the sitemap and the page for
// wrong addresses. Everything else comes from the server behind it, unchanged.
// publish.py puts BUILD, INDEX, NOT_FOUND and SITEMAP in front of this file.
const HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'unsafe-inline'; connect-src 'self' https://api.rightsframes.online https://cloudflareinsights.com; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'referrer-policy': 'strict-origin-when-cross-origin',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'strict-transport-security': 'max-age=15552000; includeSubDomains; preload',
  'cross-origin-opener-policy': 'same-origin',
  'permissions-policy': 'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
  'x-rf-served-by': `rf-site ${BUILD}`,
};

const page = (request, body, status, type, keep) => new Response(request.method === 'HEAD' ? null : body, {
  status,
  headers: { ...HEADERS, 'content-type': `${type}; charset=utf-8`, 'cache-control': keep },
});

export default {
  async fetch(request) {
    const { pathname } = new URL(request.url);
    const reads = request.method === 'GET' || request.method === 'HEAD';
    if (reads && (pathname === '/' || pathname === '/index.html')) {
      return page(request, INDEX, 200, 'text/html', 'public, max-age=300');
    }
    if (reads && pathname === '/sitemap.xml') {
      return page(request, SITEMAP, 200, 'application/xml', 'public, max-age=3600');
    }
    const answer = await fetch(request);
    if (reads && answer.status === 404 && (answer.headers.get('content-type') || '').startsWith('text/html')) {
      return page(request, NOT_FOUND, 404, 'text/html', 'no-store');
    }
    return answer;
  },
};
