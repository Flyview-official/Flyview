// Flyview backend. Potřebuje: KV binding DB a tajnou proměnnou ADMIN_PASSWORD.
const START = {
  tagcs: 'Obchod s plánky a soubory k RC letadlům',
  tagen: 'Plans and files for RC aircraft',
  eur: 24.3, usd: 21,
  cats: [
    { id: 'ai', cs: 'AI plánky', en: 'AI plans' },
    { id: 'hand', cs: 'Ručně kreslené plánky', en: 'Hand-drawn plans' },
    { id: 'stl', cs: 'STL soubory', en: 'STL files' },
  ],
  items: [],
};
const json = (x) => new Response(JSON.stringify(x), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const fail = (msg, status) => new Response(msg, { status });
const enc = new TextEncoder();

async function sign(text, secret) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(text)))));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (!path.startsWith('/api/')) return env.ASSETS.fetch(req);
    if (!env.DB || !env.ADMIN_PASSWORD) return fail('Chybí nastavení DB nebo ADMIN_PASSWORD', 500);

    const [exp, sig] = (req.headers.get('Authorization') || '').split('.');
    const admin = +exp > Date.now() && sig === await sign(exp, env.ADMIN_PASSWORD);

    if (path === '/api/login' && req.method === 'POST') {
      // nejvýš 2 pokusy za minutu z jedné IP adresy
      const rl = 'rl:' + req.headers.get('CF-Connecting-IP');
      const tries = ((await env.DB.get(rl, 'json')) || []).filter((t) => t > Date.now() - 60000);
      if (tries.length >= 2) return fail('Moc pokusů. Počkej minutu.', 429);
      await env.DB.put(rl, JSON.stringify([...tries, Date.now()]), { expirationTtl: 60 });
      // víc hesel odděl čárkou
      if (!env.ADMIN_PASSWORD.split(',').includes(await req.text())) return fail('Špatné heslo', 401);
      const until = String(Date.now() + 4 * 3600e3);
      return json({ token: until + '.' + await sign(until, env.ADMIN_PASSWORD) });
    }

    const data = async () => (await env.DB.get('data', 'json')) || START;

    if (path === '/api/data') {
      if (req.method === 'GET') return json(await data());
      if (req.method !== 'PUT' || !admin) return fail('Přihlas se znovu', 401);
      await env.DB.put('data', JSON.stringify(await req.json()));
      return json({ ok: true });
    }

    if (path === '/api/file' && req.method === 'PUT') {
      if (!admin) return fail('Přihlas se znovu', 401);
      const body = await req.arrayBuffer();
      if (body.byteLength > 25 * 1024 * 1024) return fail('Soubor je větší než 25 MB', 413);
      const id = (url.searchParams.get('private') === '1' ? 's' : 'p') + crypto.randomUUID();
      await env.DB.put('f:' + id, body, {
        metadata: { name: url.searchParams.get('name'), type: req.headers.get('Content-Type') },
      });
      return json({ id });
    }

    if (path.startsWith('/api/file/')) {
      const id = path.slice('/api/file/'.length);
      // placený soubor jde stáhnout jen zdarma položkám
      if (id.startsWith('s') && !admin && !(await data()).items.some((i) => i.file === id && !+i.czk))
        return fail('Nedostupné', 403);
      const { value, metadata } = await env.DB.getWithMetadata('f:' + id, 'arrayBuffer');
      if (!value) return fail('Nenalezeno', 404);
      const headers = { 'Content-Type': metadata?.type || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff' };
      if (!headers['Content-Type'].startsWith('image/') || headers['Content-Type'].includes('svg'))
        headers['Content-Disposition'] = `attachment; filename*=UTF-8''${encodeURIComponent(metadata?.name || id)}`;
      return new Response(value, { headers });
    }
    return fail('Nenalezeno', 404);
  },
};
