// The Cloudflare Worker of rightsframes.online. It serves the front page, the page for wrong
// addresses and the sitemap; everything else comes from the server behind it, unchanged.
//
// Those three files follow the repository: every 15 minutes the Worker looks at them on GitHub,
// in `main`, and keeps what has changed there. So a merge changes the website, and nobody has to
// publish anything. When GitHub has nothing usable, what the Worker already has stays.
import index from './index.html';
import missing from './404.html';
import sitemap from './sitemap.xml';

const SOURCE = 'https://raw.githubusercontent.com/cloydRightsFrames/RightsFrames-Termux/main/site/';
// `built` came with the Worker and is served until the first look; `whole` is what a file that
// arrived complete looks like.
const HTML = /^<!doctype html>[^]*<\/html>\s*$/i;
const FILES = {
  'index.html': { built: index, type: 'text/html', whole: HTML },
  '404.html': { built: missing, type: 'text/html', whole: HTML },
  'sitemap.xml': { built: sitemap, type: 'application/xml', whole: /^<\?xml [^]*<\/urlset>\s*$/ },
};

const HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'unsafe-inline'; connect-src 'self' https://api.rightsframes.online https://cloudflareinsights.com; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'referrer-policy': 'strict-origin-when-cross-origin',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'strict-transport-security': 'max-age=15552000; includeSubDomains; preload',
  'cross-origin-opener-policy': 'same-origin',
  'permissions-policy': 'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
};

async function serve(request, env, name, status, keep) {
  let kept = null;
  try {
    kept = await env.PAGES.get(name, { cacheTtl: 300 });
  } catch (error) {
    console.error(`${name}: ${error}`); // the built-in file is still a good answer
  }
  return new Response(request.method === 'HEAD' ? null : kept || FILES[name].built, {
    status,
    headers: {
      ...HEADERS,
      'content-type': `${FILES[name].type}; charset=utf-8`,
      'cache-control': keep,
      'x-rf-served-by': `rf-site ${env.VERSION.timestamp.replace(/[-:]|\.\d+/g, '')}`,
    },
  });
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const reads = request.method === 'GET' || request.method === 'HEAD';
    if (reads && (pathname === '/' || pathname === '/index.html')) {
      return serve(request, env, 'index.html', 200, 'public, max-age=300');
    }
    if (reads && pathname === '/sitemap.xml') {
      return serve(request, env, 'sitemap.xml', 200, 'public, max-age=3600');
    }
    const answer = await fetch(request);
    if (reads && answer.status === 404 && (answer.headers.get('content-type') || '').startsWith('text/html')) {
      return serve(request, env, '404.html', 404, 'no-store');
    }
    return answer;
  },

  async scheduled(event, env) {
    for (const [name, { whole }] of Object.entries(FILES)) {
      const answer = await fetch(SOURCE + name);
      const text = answer.ok ? await answer.text() : '';
      if (!whole.test(text)) {
        console.warn(`${name}: nothing usable on GitHub (HTTP ${answer.status}, ${text.length} characters)`);
      } else if (text !== await env.PAGES.get(name)) {
        await env.PAGES.put(name, text);
        console.log(`${name}: changed`);
      }
    }
  },
};
