/* ClawCenterOPS panel layout maths. Pure functions, no DOM, so they can be unit tested. */
(function (root) {
  'use strict';
  const COLS = 12;

  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const isInt = (v) => Number.isInteger(v);
  const overlap = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

  /* Place `moved` (if any) exactly where it is, then drop every other panel as far up as it will go.
     Mutates and returns the list. Panels keep their order top-to-bottom, left-to-right. */
  function settle(items, moved) {
    const order = items.slice().sort((a, b) => (a === moved ? -1 : b === moved ? 1 : a.y - b.y || a.x - b.x));
    const placed = [];
    for (const it of order) {
      if (it !== moved) { it.y = 0; while (placed.some((p) => overlap(it, p))) it.y++; }
      placed.push(it);
    }
    return items;
  }

  /* Keep one panel inside the grid and above its minimum size. */
  function fit(it, min) {
    it.w = clamp(it.w, min.w, COLS);
    it.h = Math.max(min.h, it.h);
    it.x = clamp(it.x, 0, COLS - it.w);
    it.y = Math.max(0, it.y);
    return it;
  }

  /* Turn untrusted saved JSON into a valid layout. Anything unknown or malformed falls back to the default
     for that panel. `defs` is [{id, x, y, w, h, minW, minH}]. */
  function restore(raw, defs) {
    let saved = null;
    try { saved = raw ? JSON.parse(raw) : null; } catch (_) { saved = null; }
    if (!saved || typeof saved !== 'object' || Array.isArray(saved)) saved = {};
    const items = defs.map((d) => {
      const v = Object.prototype.hasOwnProperty.call(saved, d.id) ? saved[d.id] : null;
      const ok = Array.isArray(v) && v.length === 4 && v.every(isInt)
        && v[2] >= d.minW && v[3] >= d.minH && v[3] <= 40 && v[0] >= 0 && v[1] >= 0 && v[1] <= 200 && v[0] + v[2] <= COLS;
      return ok ? { id: d.id, x: v[0], y: v[1], w: v[2], h: v[3] } : { id: d.id, x: d.x, y: d.y, w: d.w, h: d.h };
    });
    return settle(items);
  }

  function serialise(items) {
    const out = {};
    for (const it of items) out[it.id] = [it.x, it.y, it.w, it.h];
    return JSON.stringify(out);
  }

  /* Move or resize one panel by whole cells and return the new settled layout (a fresh copy). */
  function nudge(items, id, dx, dy, dw, dh, mins) {
    const next = items.map((i) => ({ ...i }));
    const m = next.find((i) => i.id === id);
    if (!m) return next;
    m.x += dx; m.y += dy; m.w += dw; m.h += dh;
    fit(m, mins[id]);
    return settle(next, m);
  }

  const api = { COLS, clamp, overlap, settle, fit, restore, serialise, nudge };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.ClawLayout = api;
}(typeof window !== 'undefined' ? window : globalThis));
