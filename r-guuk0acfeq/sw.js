/* JSSA 研究資料（Web 版）の Service Worker（2026-12-17）。
   app/ の下へのアクセスを受け取り、暗号化したファイル（c/*.bin）を取ってきて、この端末の中で復号して返す。
   鍵は、ログインのときにパスワードから取り出して IndexedDB に入れた 32 バイト（サーバーへは送らない）。
   2026-12-19: iPhone の Safari では、IndexedDB に入れた CryptoKey を Service Worker から読めないことがあるため、鍵のバイト列で持つ形に変えた。
   開けないときは、ログインのページへ戻す。そのとき、理由（why）を付ける（ログインのページが、入れ直し・登録し直しを選ぶ）。
   ファイルは 256 KiB ごとに AES-256-GCM で暗号化してある。動画・音は、要る所（Range）だけを取ってきて復号する。 */
"use strict";
const BASE = new URL("./", self.location).pathname;   // 例 /t70-xxxx/
const SCOPE = BASE + "app/";
const CH = 262144, TAG = 16;
let ST = null, STP = null, WHY = "";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => {
  if (e.data === "reset") { ST = null; STP = null; }
  if (e.source && e.data === "reset") e.source.postMessage("reset-ok");
});

function idbGet() {
  return new Promise((ok) => {
    const r = indexedDB.open("jssa-web", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("k");
    r.onerror = () => ok({ err: "idb" });
    r.onsuccess = () => {
      try {
        const tx = r.result.transaction("k", "readonly"), g = tx.objectStore("k").get("key");
        g.onsuccess = () => ok({ rec: g.result || null }); g.onerror = () => ok({ err: "idb" });
      } catch (e) { ok({ err: "idb" }); }
    };
  });
}
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function state() {
  if (ST) return ST;
  if (!STP) STP = (async () => {
    const g = await idbGet();
    if (g.err) { WHY = g.err; return null; }
    const rec = g.rec;
    if (!rec || !(rec.raw || rec.key)) { WHY = "nokey"; return null; }
    let key;
    try { key = rec.raw ? await crypto.subtle.importKey("raw", rec.raw, "AES-GCM", false, ["decrypt"]) : rec.key; }
    catch (e) { WHY = "dec"; return null; }
    let buf;
    try {
      const r = await fetch(BASE + "m.bin?v=" + encodeURIComponent(rec.v || ""), { cache: "no-cache" });
      if (!r.ok) { WHY = "man"; return null; }
      buf = new Uint8Array(await r.arrayBuffer());
    } catch (e) { WHY = "man"; return null; }        // 電波が悪いなど
    let man;
    try {
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, key, buf.slice(12));
      man = JSON.parse(new TextDecoder().decode(pt));
    } catch (e) { WHY = "dec"; return null; }       // 鍵が古い（鍵を作り直した）・読めない鍵など
    for (const k in man.files) man.files[k].np = b64(man.files[k].np);
    WHY = "";
    ST = { key, man };
    return ST;
  })().finally(() => { STP = null; });
  return STP;
}

function nonce(prefix, i) { const n = new Uint8Array(12); n.set(prefix, 0); new DataView(n.buffer).setUint32(8, i); return n; }
async function decChunk(st, f, i, data) {
  const last = i === f.n - 1;
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce(f.np, i), additionalData: new Uint8Array([last ? 1 : 0]) }, st.key, data));
}
/* 平文の [a, b]（両端を含む）を復号して返す */
const PCH = 160;   // 1 つの .bin に入っているかたまりの数（build_web.py と同じ）
/* 暗号のかたまり c0〜c1 を取ってくる（大きいファイルは fid-1.bin… に分かれている） */
async function fetchChunks(f, c0, c1) {
  const bufs = [];
  for (let p = Math.floor(c0 / PCH); p <= Math.floor(c1 / PCH); p++) {
    const a = Math.max(c0, p * PCH), b = Math.min(c1, p * PCH + PCH - 1);
    const pbytes = Math.min(PCH * (CH + TAG), f.es - p * PCH * (CH + TAG));      // この .bin の長さ
    const e0 = (a - p * PCH) * (CH + TAG), e1 = Math.min(pbytes, (b - p * PCH + 1) * (CH + TAG)) - 1;
    const url = BASE + "c/" + f.id + (p ? "-" + p : "") + ".bin";
    const r = await fetch(url, { headers: { Range: `bytes=${e0}-${e1}` } });
    let enc = new Uint8Array(await r.arrayBuffer());
    if (r.status === 200) enc = enc.slice(e0, e1 + 1);          // Range が効かないサーバーでも動くように
    else if (r.status !== 206) throw new Error("fetch " + r.status);
    bufs.push(enc);
  }
  if (bufs.length === 1) return bufs[0];
  const all = new Uint8Array(bufs.reduce((s, x) => s + x.length, 0)); let o = 0;
  for (const x of bufs) { all.set(x, o); o += x.length; }
  return all;
}
async function readRange(st, f, a, b) {
  const c0 = Math.floor(a / CH), c1 = Math.floor(b / CH);
  const enc = await fetchChunks(f, c0, c1);
  const out = new Uint8Array(b - a + 1);
  let w = 0;
  for (let i = c0; i <= c1; i++) {
    const off = (i - c0) * (CH + TAG), len = (i === f.n - 1 ? (f.size - i * CH) : CH) + TAG;
    const pt = await decChunk(st, f, i, enc.subarray(off, off + len));
    const s = i === c0 ? a - i * CH : 0, e = i === c1 ? b - i * CH + 1 : pt.length;
    out.set(pt.subarray(s, e), w); w += e - s;
  }
  return out;
}

self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (u.origin !== self.location.origin || !u.pathname.startsWith(SCOPE)) return;
  e.respondWith(handle(e.request, u));
});

async function handle(req, u) {
  let st;
  try { st = await state(); } catch (e) { st = null; WHY = WHY || "dec"; }
  if (!st) {
    if (req.mode === "navigate") {
      const t = u.searchParams.get("try") ? "&try=1" : "";
      return Response.redirect(BASE + "?next=" + encodeURIComponent(u.pathname.slice(SCOPE.length)) + "&why=" + (WHY || "nokey") + t, 302);
    }
    return new Response("ログインしてください", { status: 401 });
  }
  let p = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (p === "" || p.endsWith("/")) p += "index.html";
  const f = st.man.files[p];
  if (!f) return new Response("見つかりません: " + p, { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  const type = f.t, size = f.size;
  try {
    const rg = req.headers.get("range");
    const m = rg && /bytes=(\d*)-(\d*)/.exec(rg);
    if (m && size > 0) {
      let a = m[1] === "" ? Math.max(0, size - (+m[2])) : +m[1];
      let b = m[1] !== "" && m[2] !== "" ? +m[2] : size - 1;
      if (m[1] !== "" && m[2] === "") b = Math.min(size - 1, a + 4 * 1048576 - 1);   // 終わりの無い Range は 4 MB ずつ返す
      b = Math.min(b, size - 1);
      if (a > b || a >= size) return new Response(null, { status: 416, headers: { "Content-Range": `bytes */${size}` } });
      const body = await readRange(st, f, a, b);
      return new Response(body, { status: 206, headers: { "Content-Type": type, "Content-Range": `bytes ${a}-${b}/${size}`, "Content-Length": String(body.length), "Accept-Ranges": "bytes", "Cache-Control": "no-store" } });
    }
    const body = size ? await readRange(st, f, 0, size - 1) : new Uint8Array(0);
    return new Response(body, { status: 200, headers: { "Content-Type": type, "Content-Length": String(body.length), "Accept-Ranges": "bytes", "Cache-Control": "no-store" } });
  } catch (e) {
    return new Response("読めませんでした: " + e.message, { status: 500, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  }
}
