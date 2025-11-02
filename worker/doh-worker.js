// Cloudflare Worker: DoH proxy with racing + geo-aware routing
// Env: DOH_UPSTREAMS (comma/whitespace-separated URLs). Each should be a DoH endpoint.

const DEFAULT_UPSTREAMS = [
  // Cloudflare
  "https://cloudflare-dns.com/dns-query",
  // Google
  "https://dns.google/dns-query",
  // Quad9
  "https://dns.quad9.net/dns-query",
  // LibreDNS
  "https://doh.libredns.gr/dns-query",
  // AliDNS
  "https://dns.alidns.com/dns-query",
  // DNSPod
  "https://doh.pub/dns-query",
  // NextDNS (works publicly, may rate limit)
  "https://dns.nextdns.io/dns-query"
];

// EWMA latency tracker per country to reorder upstreams
const countryLatencyEwma = new Map(); // Map<string country, Map<string upstreamUrl, number ewmaMs>>
const GLOBAL_LATENCY_EWMA = new Map(); // fallback when country is unknown

const EWMA_ALPHA = 0.3; // weight for new samples
const PER_REQUEST_TIMEOUT_MS = 2500; // timeout per upstream
const STAGGER_INTERVAL_MS = 50; // stagger between parallel fetch starts
const MAX_DNS_MESSAGE_BYTES = 8192; // safety cap

/**
 * Cloudflare Worker entry
 */
export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);

      if (request.method === 'OPTIONS') {
        return makeCorsResponse(new Response(null, { status: 204 }));
      }

      if (url.pathname !== '/dns-query') {
        return makeCorsResponse(new Response('Not Found', {
          status: 404,
          headers: { 'content-type': 'text/plain; charset=utf-8' }
        }));
      }

      if (request.method !== 'GET' && request.method !== 'POST') {
        return makeCorsResponse(new Response('Method Not Allowed', { status: 405 }));
      }

      const dohUpstreams = parseUpstreams(env?.DOH_UPSTREAMS);

      // Prepare DNS message and request mode
      let dnsMessageBody; // Uint8Array or ReadableStream
      let isGet = false;

      if (request.method === 'GET') {
        isGet = true;
        const dnsParam = url.searchParams.get('dns');
        if (!dnsParam) {
          return makeCorsResponse(new Response('Bad Request: missing dns param', { status: 400 }));
        }
        try {
          dnsMessageBody = decodeBase64UrlToBytes(dnsParam);
        } catch (err) {
          return makeCorsResponse(new Response('Bad Request: invalid dns param', { status: 400 }));
        }
        if (dnsMessageBody.byteLength === 0 || dnsMessageBody.byteLength > MAX_DNS_MESSAGE_BYTES) {
          return makeCorsResponse(new Response('Bad Request: invalid dns message size', { status: 400 }));
        }
      } else if (request.method === 'POST') {
        const contentType = request.headers.get('content-type') || '';
        if (!contentType.toLowerCase().startsWith('application/dns-message')) {
          return makeCorsResponse(new Response('Unsupported Media Type', { status: 415 }));
        }
        // Avoid buffering the whole body in memory; but we need for racing we can stream to each fetch.
        // For POST, we cannot tee to many streams efficiently; Use a single buffer up to cap.
        const buf = await request.arrayBuffer();
        if (buf.byteLength === 0 || buf.byteLength > MAX_DNS_MESSAGE_BYTES) {
          return makeCorsResponse(new Response('Bad Request: invalid dns message size', { status: 400 }));
        }
        dnsMessageBody = new Uint8Array(buf);
      }

      // Geo info
      const cf = request.cf || {};
      const country = (cf.country || 'ZZ').toUpperCase();

      // Determine order of upstreams based on EWMA and country
      const orderedUpstreams = orderUpstreams(dohUpstreams, country);

      // Perform racing fetches
      const acceptHeader = 'application/dns-message';
      const startTs = Date.now();

      const result = await raceUpstreams({
        request,
        orderedUpstreams,
        isGet,
        dnsMessageBody,
        acceptHeader,
        country,
      });

      // Update EWMA
      const rttMs = Math.max(1, Date.now() - startTs);
      updateEwma(country, result.upstream, rttMs);

      const resp = new Response(result.response.body, {
        status: result.response.status,
        headers: buildResponseHeaders(result.response.headers)
      });
      return makeCorsResponse(resp);
    } catch (err) {
      return makeCorsResponse(new Response('Internal Server Error', { status: 500 }));
    }
  },
};

function parseUpstreams(envValue) {
  const raw = typeof envValue === 'string' && envValue.trim().length > 0 ? envValue : DEFAULT_UPSTREAMS.join(',');
  const parts = raw
    .split(/[\s,]+/)
    .map(s => s.trim())
    .filter(Boolean)
    .map(normalizeUpstreamUrl)
    .filter(Boolean);
  // De-duplicate
  const seen = new Set();
  const unique = [];
  for (const u of parts) {
    if (!seen.has(u)) { seen.add(u); unique.push(u); }
  }
  return unique;
}

function normalizeUpstreamUrl(u) {
  try {
    const url = new URL(u);
    if (!url.pathname || url.pathname === '/') {
      url.pathname = '/dns-query';
    }
    return url.toString();
  } catch {
    return null;
  }
}

function decodeBase64UrlToBytes(b64url) {
  // Replace URL-safe chars
  let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  // Pad
  const pad = b64.length % 4;
  if (pad === 2) b64 += '==';
  else if (pad === 3) b64 += '=';
  else if (pad !== 0) throw new Error('invalid base64url');
  const binaryStr = atob(b64);
  const bytes = new Uint8Array(binaryStr.length);
  for (let i = 0; i < binaryStr.length; i++) {
    bytes[i] = binaryStr.charCodeAt(i);
  }
  return bytes;
}

function buildResponseHeaders(upstreamHeaders) {
  const headers = new Headers();
  headers.set('content-type', 'application/dns-message');
  const cc = upstreamHeaders.get('cache-control');
  if (cc) headers.set('cache-control', cc);
  const exp = upstreamHeaders.get('expires');
  if (exp) headers.set('expires', exp);
  const date = upstreamHeaders.get('date');
  if (date) headers.set('date', date);
  // dns response size may be unknown ahead of time; avoid setting content-length explicitly
  headers.set('x-doh-proxy', 'cf-worker');
  return headers;
}

function makeCorsResponse(resp) {
  const h = new Headers(resp.headers);
  h.set('Access-Control-Allow-Origin', '*');
  h.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  h.set('Access-Control-Allow-Headers', 'Content-Type, Accept, User-Agent, Cache-Control, X-Requested-With');
  h.set('Access-Control-Max-Age', '86400');
  h.set('Timing-Allow-Origin', '*');
  return new Response(resp.body, { status: resp.status, headers: h });
}

function orderUpstreams(upstreams, country) {
  const perCountry = countryLatencyEwma.get(country);
  const hasStats = perCountry && perCountry.size > 0;
  const globalStats = GLOBAL_LATENCY_EWMA;

  return [...upstreams].sort((a, b) => {
    const aScore = (perCountry?.get(a) ?? globalStats.get(a) ?? Number.POSITIVE_INFINITY);
    const bScore = (perCountry?.get(b) ?? globalStats.get(b) ?? Number.POSITIVE_INFINITY);
    if (!isFinite(aScore) && !isFinite(bScore)) return 0;
    if (!isFinite(aScore)) return 1;
    if (!isFinite(bScore)) return -1;
    return aScore - bScore;
  });
}

async function raceUpstreams({ request, orderedUpstreams, isGet, dnsMessageBody, acceptHeader, country }) {
  const controllers = [];

  const attempts = orderedUpstreams.map((upstreamUrl, index) => new Promise(async (resolve, reject) => {
    const controller = new AbortController();
    controllers.push(controller);

    // Stagger to reduce thundering herd
    if (index > 0) {
      await delay(index * STAGGER_INTERVAL_MS);
    }

    const timeoutId = setTimeout(() => controller.abort('timeout'), PER_REQUEST_TIMEOUT_MS);

    try {
      const upstreamReq = await buildUpstreamRequest({ request, upstreamUrl, isGet, dnsMessageBody, acceptHeader, signal: controller.signal });
      const t0 = Date.now();
      const r = await fetch(upstreamReq);
      const dt = Date.now() - t0;

      if (!r.ok) {
        clearTimeout(timeoutId);
        return reject(new Error(`bad status ${r.status} from ${upstreamUrl}`));
      }
      const ct = (r.headers.get('content-type') || '').toLowerCase();
      if (!ct.includes('application/dns-message')) {
        clearTimeout(timeoutId);
        return reject(new Error(`invalid content-type from ${upstreamUrl}`));
      }
      clearTimeout(timeoutId);
      resolve({ upstream: upstreamUrl, response: r, rttMs: dt });
    } catch (e) {
      clearTimeout(timeoutId);
      reject(e);
    }
  }));

  // Use the first fulfilled result
  try {
    const winner = await Promise.any(attempts);
    // Abort the rest
    for (const c of controllers) {
      try { c.abort('winner-selected'); } catch {}
    }
    return winner;
  } catch (aggErr) {
    // All failed; return the first rejection reason if available
    throw new Error('All upstreams failed');
  }
}

async function buildUpstreamRequest({ request, upstreamUrl, isGet, dnsMessageBody, acceptHeader, signal }) {
  const url = new URL(upstreamUrl);

  const headers = new Headers();
  headers.set('accept', acceptHeader);
  headers.set('cache-control', 'no-cache');
  headers.set('pragma', 'no-cache');

  let method;
  let body;

  if (isGet) {
    method = 'GET';
    // For GET, forward the same ?dns param to upstream
    // We re-encode the message we decoded to normalize and ensure validity
    const dnsParam = encodeBytesToBase64Url(dnsMessageBody);
    url.searchParams.set('dns', dnsParam);
  } else {
    method = 'POST';
    headers.set('content-type', 'application/dns-message');
    body = dnsMessageBody;
  }

  // Preserve EDNS Client Subnet opt-in: if client sets X-EDNS-Client-Subnet we forward to upstreams that understand (some do)
  const ecs = request.headers.get('x-edns-client-subnet');
  if (ecs) headers.set('x-edns-client-subnet', ecs);

  const init = {
    method,
    headers,
    body,
    signal,
    // Cloudflare fetch hints
    cf: {
      // Try to avoid caching upstream responses at fetch layer; DNS responses can be short-lived
      cacheEverything: false,
      // Provide a conservative timeout budget per connection
      connectTimeout: 2000,
      tlsTimeout: 2000,
      // IPv6/IPv4 auto
      ipVersion: 'auto',
    },
  };

  return new Request(url.toString(), init);
}

function encodeBytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 = btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  return b64;
}

function updateEwma(country, upstream, sampleMs) {
  if (!Number.isFinite(sampleMs)) return;
  const map = getOrInitCountryMap(country);
  const prev = map.get(upstream);
  const next = prev == null ? sampleMs : (EWMA_ALPHA * sampleMs + (1 - EWMA_ALPHA) * prev);
  map.set(upstream, next);
  // Also update global stats
  const gPrev = GLOBAL_LATENCY_EWMA.get(upstream);
  const gNext = gPrev == null ? sampleMs : (EWMA_ALPHA * sampleMs + (1 - EWMA_ALPHA) * gPrev);
  GLOBAL_LATENCY_EWMA.set(upstream, gNext);
}

function getOrInitCountryMap(country) {
  let m = countryLatencyEwma.get(country);
  if (!m) { m = new Map(); countryLatencyEwma.set(country, m); }
  return m;
}

function delay(ms) { return new Promise(res => setTimeout(res, ms)); }
