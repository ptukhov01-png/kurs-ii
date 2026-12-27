// Один раз сохраняет всё на устройстве и дальше работает без интернета. Части сжаты и зашифрованы, ключ получается из кода доступа.
// Имена кэшей начинаются с kurs-ii-: на этом же домене живут соседние сайты, чужое не читаем и не удаляем.
const VERSIYA = '9968accd911c';
const CHASTI = 'kurs-ii-chasti', SOST = 'kurs-ii-sostoyanie', OBOL = 'kurs-ii-obolochka';
const KOREN = new URL('./', self.location).href, PUT = new URL(KOREN).pathname;
const M_URL = KOREN + '_sborka', K_URL = KOREN + '_klyuch';

self.addEventListener('install', e => e.waitUntil(caches.open(OBOL)
  .then(c => c.addAll(['./', 'znachok.png'].map(u => new Request(u, { cache: 'reload' }))))
  .then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const zapisannaya = async () => { const r = await (await caches.open(SOST)).match(M_URL); return r ? r.json() : null; };
// свежее описание сборки из интернета; нет сети или долго — null
const svezhaya = async () => {
  try {
    const r = await fetch(KOREN + 'sborka.json?t=' + Date.now(), { cache: 'no-store', signal: AbortSignal.timeout(4000) });
    const m = r.ok ? await r.json() : null;
    return m && m.id && m.chasti ? m : null;
  } catch (e) { return null; }
};
const podhodit = async (k, m) => {
  const p = b64(m.proba);
  try { await crypto.subtle.decrypt({ name: 'AES-GCM', iv: p.slice(0, 12) }, k, p.slice(12)); return true; } catch (e) { return false; }
};
// запомненный ключ, если он открывает эту сборку (код могли сменить)
const klyuch = async m => {
  const r = await (await caches.open(SOST)).match(K_URL);
  if (!r) return null;
  const k = await crypto.subtle.importKey('raw', await r.arrayBuffer(), 'AES-GCM', false, ['decrypt']);
  return await podhodit(k, m) ? k : null;
};
const obolochka = async req => (await (await caches.open(OBOL)).match(KOREN)) || fetch(req);

async function kurs(m, k) {
  const c = await caches.open(CHASTI), kuski = [];
  for (const x of m.chasti) {
    const r = await c.match(KOREN + x.b);
    if (!r) throw new Error('нет части');
    const z = await r.arrayBuffer();
    kuski.push(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(z, 0, 12) }, k, new Uint8Array(z, 12)));
  }
  const t = await new Response(new Blob(kuski).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer();
  return new Response(t, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
}

self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || !u.href.startsWith(KOREN)) return;
  const p = u.pathname.slice(PUT.length);
  if (e.request.mode === 'navigate' && (p === '' || p === 'index.html')) {
    return e.respondWith((async () => {
      try {
        const m = await zapisannaya();
        if (m) {
          const novaya = u.searchParams.has('staraya') ? null : await svezhaya();
          const k = !novaya || novaya.id === m.id ? await klyuch(m) : null;
          if (k) return await kurs(m, k);
        }
      } catch (er) { /* покажем страницу входа */ }
      return obolochka(e.request);
    })());
  }
  if (p === 'znachok.png') e.respondWith(caches.open(OBOL).then(c => c.match(KOREN + p)).then(r => r || fetch(e.request)));
});

// страница спрашивает: sost (что есть), kod (проверить и запомнить), skachat (сохранить сборку на устройстве)
let cel = null;
self.addEventListener('message', ev => {
  const o = x => ev.ports[0].postMessage(x), d = ev.data || {};
  ev.waitUntil((async () => {
    try {
      const staraya = await zapisannaya();
      if (d.t === 'sost' || !cel) cel = await svezhaya() || staraya;
      if (!cel) throw new Error('нет связи');
      if (d.t === 'sost') return o({ kluch: !!await klyuch(cel), staraya: !!staraya && staraya.id !== cel.id && !!await klyuch(staraya) });
      if (d.t === 'kod') {
        const n = await crypto.subtle.importKey('raw', new TextEncoder().encode(d.kod), 'PBKDF2', false, ['deriveBits']);
        const r = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(cel.sol), iterations: cel.krug }, n, 256);
        const k = await crypto.subtle.importKey('raw', r, 'AES-GCM', false, ['decrypt']);
        if (!await podhodit(k, cel)) return o({ ok: false });
        await (await caches.open(SOST)).put(K_URL, new Response(r));
        return o({ ok: true });
      }
      if (d.t === 'skachat') {
        const m = cel, c = await caches.open(CHASTI), vsego = m.chasti.reduce((a, x) => a + x.n, 0);
        let g = 0;
        for (const x of m.chasti) {
          if (!await c.match(KOREN + x.b)) {
            const r = await fetch(KOREN + x.b, { cache: 'no-store' });
            if (!r.ok) throw new Error('нет части');
            const telo = await r.arrayBuffer();
            if (telo.byteLength !== x.n) throw new Error('часть не целая');
            await c.put(KOREN + x.b, new Response(telo));
          }
          g += x.n;
          o({ g, vsego });
        }
        // новая сборка скачана целиком: только теперь переключаемся и убираем старые части
        await (await caches.open(SOST)).put(M_URL, new Response(JSON.stringify(m)));
        const nado = new Set(m.chasti.map(x => KOREN + x.b));
        for (const r of await c.keys()) if (!nado.has(r.url)) await c.delete(r);
        return o({ gotovo: true });
      }
    } catch (er) { o({ oshibka: String(er && er.message || er) }); }
  })());
});
