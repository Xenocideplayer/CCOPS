/* ClawCenterOPS display and accessibility settings. Pure functions, no DOM, so they can be unit tested.
   Settings live in this browser only (localStorage) and are never sent to the server. */
(function (root) {
  'use strict';
  const KEY = 'clawops-settings';
  const PAGES = ['overview', 'nodes', 'activity', 'gate', 'console', 'setup', 'approvals', 'settings'];

  /* Each setting: allowed values (an array) or a [min, max] range for numbers. Anything else resets to the default. */
  const SCHEMA = {
    theme:     { def: 'system',  choices: ['system', 'dark', 'light'] },
    contrast:  { def: 'normal',  choices: ['normal', 'high'] },
    colourSafe:{ def: false,     bool: true },
    textSize:  { def: 100,       choices: [90, 100, 115, 130, 150, 175] },
    density:   { def: 'comfortable', choices: ['comfortable', 'compact'] },
    motion:    { def: 'system',  choices: ['system', 'reduce'] },
    temp:      { def: 'c',       choices: ['c', 'f'] },
    time:      { def: 'local24', choices: ['local24', 'local12', 'utc'] },
    refresh:   { def: 5,         choices: [0, 2, 5, 15, 60] },
    landing:   { def: 'overview', choices: PAGES.filter((p) => p !== 'settings') },
    maskAddresses: { def: false, bool: true },
    shortcuts: { def: true,      bool: true },
    announce:  { def: true,      bool: true },
    focusRing: { def: 'normal',  choices: ['normal', 'strong'] },
  };

  function defaults() {
    const out = {};
    for (const [k, s] of Object.entries(SCHEMA)) out[k] = s.def;
    return out;
  }

  /* Accept anything (parsed JSON, hand-edited text, an import file). Unknown keys are dropped and invalid values reset. */
  function sanitize(input) {
    const out = defaults();
    if (!input || typeof input !== 'object' || Array.isArray(input)) return out;
    for (const [k, s] of Object.entries(SCHEMA)) {
      if (!Object.prototype.hasOwnProperty.call(input, k)) continue;
      const v = input[k];
      if (s.bool) { if (typeof v === 'boolean') out[k] = v; }
      else if (s.choices.includes(v)) out[k] = v;
    }
    return out;
  }

  function parse(text) {
    if (typeof text !== 'string' || text.length > 4000) return { ok: false, settings: defaults() };
    try {
      const raw = JSON.parse(text);
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, settings: defaults() };
      return { ok: true, settings: sanitize(raw) };
    } catch (_) { return { ok: false, settings: defaults() }; }
  }

  function load(storage) {
    let s = null;
    try { s = storage.getItem(KEY); } catch (_) { return defaults(); }
    const out = s ? parse(s).settings : defaults();
    try {                                  /* the old single theme key, from before there was a settings page */
      const old = storage.getItem('clawops-theme');
      if (!s && (old === 'dark' || old === 'light')) out.theme = old;
    } catch (_) { /* ignore */ }
    return out;
  }

  function save(storage, settings) {
    try { storage.setItem(KEY, JSON.stringify(sanitize(settings))); return true; } catch (_) { return false; }
  }

  function serialise(settings) { return JSON.stringify(sanitize(settings), null, 2); }

  /* Resolve "system" choices against what the operating system asks for. */
  function resolve(settings, env) {
    const s = sanitize(settings);
    const e = env || {};
    return {
      theme: s.theme === 'system' ? (e.prefersLight ? 'light' : 'dark') : s.theme,
      contrast: s.contrast === 'normal' && e.prefersMoreContrast ? 'high' : s.contrast,
      motion: s.motion === 'system' ? (e.prefersReducedMotion ? 'reduce' : 'full') : 'reduce',
      zoom: s.textSize / 100,
    };
  }

  const toF = (c) => c * 9 / 5 + 32;
  function temp(c, unit) {
    if (c === null || c === undefined || Number.isNaN(Number(c))) return null;
    return unit === 'f' ? toF(Number(c)) : Number(c);
  }
  const tempUnit = (unit) => (unit === 'f' ? '°F' : '°C');

  /* Convert "72.5 °C" style numbers inside server-provided text. Only a number directly followed by °C is touched. */
  function convertTempText(text, unit) {
    if (unit !== 'f' || typeof text !== 'string') return text;
    const f = (n) => Math.round(toF(parseFloat(n)) * 10) / 10;
    /* "10-20 °C" is a range, not 10 minus 20. A leading minus only counts as a sign when it is not glued to a number. */
    return text.replace(/(?<![\d.])(-?\d+(?:\.\d+)?)(?:\s?[-\u2013]\s?(\d+(?:\.\d+)?))?\s?°\s?C\b/g,
      (_, a, b) => (b === undefined ? `${f(a)} °F` : `${f(a)}-${f(b)} °F`));
  }

  const pad = (n) => String(n).padStart(2, '0');
  function clockText(ts, mode, seconds) {
    const d = new Date(ts * 1000);
    const utc = mode === 'utc';
    let h = utc ? d.getUTCHours() : d.getHours();
    const m = utc ? d.getUTCMinutes() : d.getMinutes();
    const sec = utc ? d.getUTCSeconds() : d.getSeconds();
    const tail = `:${pad(m)}${seconds === false ? '' : ':' + pad(sec)}`;
    if (mode === 'local12') {
      const suffix = h >= 12 ? 'PM' : 'AM';
      h = h % 12 || 12;
      return `${h}${tail} ${suffix}`;
    }
    return `${pad(h)}${tail}${utc ? ' UTC' : ''}`;
  }

  /* Plain-language messages for a screen reader when node health changes between two polls. */
  function healthChanges(prev, next) {
    if (!Array.isArray(prev) || !Array.isArray(next)) return [];
    const before = new Map(prev.map((n) => [n.id, n.health]));
    const out = [];
    for (const n of next) {
      const was = before.get(n.id);
      if (was === undefined) continue;
      if (was !== n.health) out.push(`${n.id} is now ${n.health}`);
    }
    return out.slice(0, 5).concat(out.length > 5 ? [`and ${out.length - 5} more changes`] : []);
  }

  /* Mask the last two parts of an IPv4 address. Used when a screen is shared or recorded. */
  function maskAddress(text) {
    if (typeof text !== 'string') return text;
    return text.replace(/\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, '$1.•••.•••')
      /* IPv6 and MAC-style groups. Needs 2+ colons and a hex letter or "::", so clock times (12:05:09) and ratios survive. */
      .replace(/(?<![\w:])[0-9a-f:]{2,39}(?![\w:])/gi,
        (m) => ((m.match(/:/g) || []).length >= 2 && (/[a-f]/i.test(m) || m.includes('::')) ? `${m.split(':')[0]}:•••` : m));
  }

  const api = { KEY, PAGES, SCHEMA, defaults, sanitize, parse, load, save, serialise, resolve, temp, tempUnit,
    convertTempText, clockText, healthChanges, maskAddress };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.ClawSettings = api;
}(typeof window !== 'undefined' ? window : globalThis));
