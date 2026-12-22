"""Settings and accessibility suite for the web dashboard.

Three layers: the pure settings logic (run in node), static checks on the served HTML, JS and CSS that guard
accessibility features from being removed, and the live page in the demo app.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from clawops.demo.gui_feed import DemoFeed
from clawops.gui import create_app

STATIC = Path(__file__).resolve().parent.parent / "clawops" / "gui" / "static"
TOKEN = "t" * 32
H = {"X-ClawOps-Token": TOKEN}
HAS_NODE = shutil.which("node") is not None


def read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


# ----------------------------------------------------------------------------- pure logic, in node
CASES = r"""
const S = require(process.argv[2]);
const r = {};
const mem = () => { const m = {}; return { getItem: (k) => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = v; }, m }; };

r.defaults_valid = JSON.stringify(S.sanitize(S.defaults())) === JSON.stringify(S.defaults());
r.junk_gives_defaults = [null, undefined, 5, 'x', [], [1, 2]].every((v) => JSON.stringify(S.sanitize(v)) === JSON.stringify(S.defaults()));
r.unknown_keys_dropped = !('evil' in S.sanitize({ evil: 1, theme: 'dark' })) && S.sanitize({ theme: 'dark' }).theme === 'dark';
r.invalid_values_reset = (() => { const o = S.sanitize({ theme: 'neon', textSize: 9999, refresh: 3, temp: 'k', colourSafe: 'yes', landing: 'settings', time: null }); const d = S.defaults();
  return Object.keys(d).every((k) => o[k] === d[k]); })();
r.proto_pollution_safe = (() => { S.sanitize(JSON.parse('{"__proto__":{"polluted":1},"theme":"light"}')); return ({}).polluted === undefined; })();
r.every_choice_accepted = Object.entries(S.SCHEMA).every(([k, s]) => s.bool ? [true, false].every((v) => S.sanitize({ [k]: v })[k] === v) : s.choices.every((v) => S.sanitize({ [k]: v })[k] === v));
r.landing_cannot_be_settings = S.sanitize({ landing: 'settings' }).landing === 'overview';
r.landing_pages_exist = S.SCHEMA.landing.choices.every((p) => S.PAGES.includes(p));
r.text_size_has_floor_and_ceiling = Math.min(...S.SCHEMA.textSize.choices) >= 90 && Math.max(...S.SCHEMA.textSize.choices) >= 150;

r.parse_rejects_bad = ['', '{', '[]', 'null', '"x"', 'x'.repeat(5000)].every((t) => S.parse(t).ok === false);
r.parse_accepts_good = S.parse('{"theme":"light","temp":"f"}').ok && S.parse('{"theme":"light","temp":"f"}').settings.temp === 'f';
r.round_trip = (() => { const s = S.sanitize({ theme: 'light', textSize: 130, colourSafe: true, time: 'utc' }); return JSON.stringify(S.parse(S.serialise(s)).settings) === JSON.stringify(s); })();

r.storage_round_trip = (() => { const m = mem(); S.save(m, { theme: 'dark', density: 'compact' }); const l = S.load(m); return l.theme === 'dark' && l.density === 'compact' && l.temp === 'c'; })();
r.storage_corrupt_gives_defaults = (() => { const m = mem(); m.setItem(S.KEY, '{not json'); return JSON.stringify(S.load(m)) === JSON.stringify(S.defaults()); })();
r.storage_throws_is_safe = (() => { const bad = { getItem() { throw new Error('x'); }, setItem() { throw new Error('x'); } }; return JSON.stringify(S.load(bad)) === JSON.stringify(S.defaults()) && S.save(bad, {}) === false; })();
r.old_theme_key_migrates = (() => { const m = mem(); m.setItem('clawops-theme', 'light'); return S.load(m).theme === 'light'; })();
r.old_theme_key_ignored_when_new_exists = (() => { const m = mem(); m.setItem('clawops-theme', 'light'); S.save(m, { theme: 'dark' }); return S.load(m).theme === 'dark'; })();

const sys = (o) => S.resolve({ theme: 'system', contrast: 'normal', motion: 'system', textSize: 100 }, o);
r.system_theme = sys({ prefersLight: true }).theme === 'light' && sys({}).theme === 'dark';
r.explicit_theme_wins = S.resolve({ theme: 'dark' }, { prefersLight: true }).theme === 'dark';
r.os_more_contrast_honoured = sys({ prefersMoreContrast: true }).contrast === 'high' && sys({}).contrast === 'normal';
r.explicit_contrast_kept = S.resolve({ contrast: 'high' }, {}).contrast === 'high';
r.reduced_motion = sys({ prefersReducedMotion: true }).motion === 'reduce' && sys({}).motion === 'full' && S.resolve({ motion: 'reduce' }, {}).motion === 'reduce';
r.zoom = S.resolve({ textSize: 150 }, {}).zoom === 1.5;

r.temperature = S.temp(100, 'f') === 212 && S.temp(0, 'f') === 32 && S.temp(-40, 'f') === -40 && S.temp(21, 'c') === 21 && S.temp(null, 'f') === null && S.temp('x', 'f') === null;
r.temp_unit = S.tempUnit('f') === '°F' && S.tempUnit('c') === '°C';
r.temp_text = S.convertTempText('Peak 100 °C, fan 72.5°C ok', 'f') === 'Peak 212 °F, fan 162.5 °F ok';
r.temp_text_leaves_other_numbers = S.convertTempText('12 C 40% 3 CPUs 90 degrees', 'f') === '12 C 40% 3 CPUs 90 degrees' && S.convertTempText('80 °C', 'c') === '80 °C';
r.temp_text_non_string = S.convertTempText(5, 'f') === 5;

r.temp_range = S.convertTempText('range 10-20°C', 'f') === 'range 50-68 °F' && S.convertTempText('10 – 20 °C', 'f') === '50-68 °F';
r.temp_negative = S.convertTempText('now -5°C', 'f') === 'now 23 °F' && S.convertTempText('(-40 °C)', 'f') === '(-40 °F)';
r.temp_decimal_not_split = S.convertTempText('v1.5-2 C 21.5 °C', 'f') === 'v1.5-2 C 70.7 °F';
const ts = Date.UTC(2026, 11, 20, 15, 4, 9) / 1000;
r.clock_utc = S.clockText(ts, 'utc') === '15:04:09 UTC' && S.clockText(ts, 'utc', false) === '15:04 UTC';
const noon = Date.UTC(2026, 11, 20, 0, 5, 0) / 1000, midnight12 = Date.UTC(2026, 11, 20, 12, 5, 0) / 1000;
r.clock_12h_edges = (() => { const d = new Date(noon * 1000), e = new Date(midnight12 * 1000);
  const a = S.clockText(noon, 'local12', false), b = S.clockText(midnight12, 'local12', false);
  const ha = d.getHours() % 12 || 12, hb = e.getHours() % 12 || 12;
  return a.startsWith(`${ha}:`) && a.endsWith(d.getHours() >= 12 ? 'PM' : 'AM') && b.startsWith(`${hb}:`) && b.endsWith(e.getHours() >= 12 ? 'PM' : 'AM') && !/^0/.test(a); })();
r.clock_24h_padded = /^\d\d:\d\d:\d\d$/.test(S.clockText(ts, 'local24'));

r.health_changes = (() => { const c = S.healthChanges([{ id: 'a', health: 'healthy' }, { id: 'b', health: 'healthy' }], [{ id: 'a', health: 'critical' }, { id: 'b', health: 'healthy' }, { id: 'c', health: 'degraded' }]);
  return c.length === 1 && c[0] === 'a is now critical'; })();
r.health_changes_quiet_when_same = S.healthChanges([{ id: 'a', health: 'healthy' }], [{ id: 'a', health: 'healthy' }]).length === 0;
r.health_changes_bounded = (() => { const p = [], n = []; for (let i = 0; i < 30; i++) { p.push({ id: 'n' + i, health: 'healthy' }); n.push({ id: 'n' + i, health: 'critical' }); }
  const c = S.healthChanges(p, n); return c.length === 6 && /25 more/.test(c[5]); })();
r.health_changes_bad_input = S.healthChanges(null, []).length === 0 && S.healthChanges([], undefined).length === 0;

r.mask = S.maskAddress('node at 192.168.4.20 and 10.0.0.5:22') === 'node at 192.168.•••.••• and 10.0.•••.•••:22' && S.maskAddress('v1.2.3') === 'v1.2.3' && S.maskAddress(7) === 7; // privacy-ok
r.bytes_binary = (() => { const b = S.bytes(1536, 'binary'); return b.unit === 'KiB' && b.value === 1.5 && S.bytes(0, 'binary').unit === 'B' && S.bytes(1024 ** 3 * 32, 'binary').unit === 'GiB'; })();
r.bytes_decimal = (() => { const b = S.bytes(32e9, 'decimal'); return b.unit === 'GB' && b.value === 32; })();
r.bytes_rejects_bad = S.bytes(-1, 'binary') === null && S.bytes(NaN, 'binary') === null && S.bytes('x', 'decimal') === null;
r.bytes_huge_stops_at_eib = S.bytes(1e30, 'binary').unit === 'EiB';
r.power_units = S.power(1500, 'kw').unit === 'kW' && S.power(1500, 'kw').value === 1.5 && S.power(100, 'btu').value === 341 && S.power(100, 'w').value === 100 && S.power('x', 'kw') === null;
r.power_text = S.convertPowerText('Power 1000 W ok', 'kw') === 'Power 1 kW ok' && S.convertPowerText('WAN 5 Wh 40 W/m 3 Watts', 'btu') === 'WAN 5 Wh 40 W/m 3 Watts' && S.convertPowerText('127 W', 'w') === '127 W';
r.duration_styles = S.duration(93784, 'short') === '1d 2h' && S.duration(93784, 'long') === '1 day 2 hours' && S.duration(5400, 'hours') === '1.5 hours' && S.duration(0, 'short') === '0s' && S.duration(0, 'long') === '0 seconds';
r.duration_singular_plural = S.duration(3600, 'long') === '1 hour' && S.duration(7200, 'long') === '2 hours' && S.duration(59, 'short') === '59s';
r.duration_rejects_bad = S.duration(-5, 'short') === null && S.duration('x', 'long') === null && S.duration(NaN, 'short') === null;
r.number_formats = S.number(1234.5, 1, 'comma') === '1.234,5' && S.number(1234.5, 1, 'dot') === '1,234.5' && /^1.234,5$/.test(S.number(1234.5, 1, 'comma')) && S.number(null, 1, 'dot') === '—' && S.number(NaN, 0, 'auto') === '—';
r.number_format_unknown_falls_back = S.locale('evil') === undefined && S.locale('__proto__') === undefined;
r.fact_formatting = (() => { const p = S.defaults();
  return S.fact({ kind: 'bytes', value: 34359738368 }, p) === '32 GiB' && S.fact({ kind: 'bytes', value: 34359738368 }, { sizeUnit: 'decimal' }) === '34.4 GB'
    && S.fact({ kind: 'duration', value: 93784 }, p) === '1d 2h' && S.fact({ kind: 'temp', value: 41 }, { temp: 'f' }) === '105.8 °F'
    && S.fact({ kind: 'flag', value: false }, p) === 'No' && S.fact({ kind: 'percent', value: 37.5 }, p) === '37.5%' && S.fact({ kind: 'count', value: 12 }, p) === '12'
    && S.fact({ kind: 'text', value: 'x' }, p) === 'x' && S.fact({ kind: 'nope', value: 1 }, p) === '' && S.fact(null, p) === ''; })();
r.fix_kw_precision = S.power(127, 'kw').value === 0.127 && S.power(4, 'kw').value === 0.004 && S.power(600, 'kw').value === 0.6;
r.fix_thousands = S.convertPowerText('1,200 W', 'kw') === '1,200 W' && S.convertTempText('1,200 °C', 'f') === '1,200 °C';
r.fix_power_range = S.convertPowerText('PSU 500-750 W', 'kw') === 'PSU 0.5-0.75 kW' && S.convertPowerText('PSU 500-750 W', 'btu') === 'PSU 1706-2559 BTU/h';
r.fix_bytes_rollover = S.bytes(1048575, 'binary').unit === 'MiB' && S.bytes(999999, 'decimal').unit === 'MB' && S.bytes(1023, 'binary').unit === 'B';
r.fix_hours_singular = S.duration(3600, 'hours') === '1 hour' && S.duration(0, 'hours') === '0 hours' && S.duration(7200, 'hours') === '2 hours';
r.fix_duration_gap = S.duration(86400 + 300, 'short') === '1d' && S.duration(86400 + 7200, 'short') === '1d 2h' && S.duration(3605, 'short') === '1h';
r.mask_ipv6 = S.maskAddress('host fe80::1ff:fe23:4567:890a up') === 'host fe80:••• up' && S.maskAddress('2001:db8::1') === '2001:•••';  // privacy-ok
r.mask_mac = S.maskAddress('mac aa:bb:cc:dd:ee:ff ok') === 'mac aa:••• ok'; // privacy-ok
r.mask_leaves_times_alone = S.maskAddress('updated 12:05:09 and 10:11') === 'updated 12:05:09 and 10:11' && S.maskAddress('ratio 3:2') === 'ratio 3:2';
r.mask_idempotent = S.maskAddress(S.maskAddress('10.1.2.3 fe80::1')) === S.maskAddress('10.1.2.3 fe80::1'); // privacy-ok
console.log(JSON.stringify(r));
"""


@pytest.fixture(scope="module")
def node_results(tmp_path_factory):
    if not HAS_NODE:
        pytest.skip("node is not installed")
    script = tmp_path_factory.mktemp("settings") / "case.js"
    script.write_text(CASES, encoding="utf-8")
    run = subprocess.run(["node", str(script), str((STATIC / "settings.js").resolve())],
                         capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


NODE_CASES = re.findall(r"^r\.(\w+) =", CASES, re.M)


@pytest.mark.parametrize("case", NODE_CASES)
def test_settings_logic(node_results, case):
    assert node_results[case] is True, case


# ----------------------------------------------------------------------------- static accessibility checks
class Tree(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


@pytest.fixture(scope="module")
def page():
    p = Tree()
    p.feed(read("index.html"))
    return p.tags


def find(tags, tag, **attrs):
    return [a for t, a in tags if t == tag and all(a.get(k) == v for k, v in attrs.items())]


def test_document_language_and_title(page):
    assert find(page, "html")[0].get("lang") == "en"
    assert "<title>" in read("index.html")
    assert find(page, "meta", name="viewport")
    vp = find(page, "meta", name="viewport")[0]["content"]
    assert "user-scalable=no" not in vp and "maximum-scale" not in vp, "pinch zoom must stay possible"


def test_landmarks_and_skip_link(page):
    assert find(page, "a", href="#view") and find(page, "a", href="#view")[0].get("class") == "skip"
    assert find(page, "nav")[0].get("aria-label")
    assert find(page, "main")[0].get("aria-labelledby") == "page-title"
    assert find(page, "header") and find(page, "aside")
    assert len(find(page, "h1")) == 1


def test_live_regions_exist_and_are_polite(page):
    ann = find(page, "div", id="announcer")[0]
    assert ann.get("aria-live") == "polite" and ann.get("role") == "status"
    assert find(page, "div", id="toasts")[0].get("aria-live") == "polite"
    assert not [a for t, a in page if a.get("aria-live") == "assertive"]


def test_dialogs_are_marked_modal_and_named(page):
    for dialog_id in ("help", "drawer"):
        d = find(page, "div", id=dialog_id) or find(page, "aside", id=dialog_id)
        assert d, dialog_id
        assert d[0].get("role") == "dialog" and d[0].get("aria-modal") == "true"
        assert d[0].get("aria-label") or d[0].get("aria-labelledby")


def test_ids_are_unique(page):
    ids = [a["id"] for _, a in page if "id" in a]
    assert len(ids) == len(set(ids))


def test_icon_only_buttons_have_names(page):
    for t, a in page:
        if t == "button" and "icon-only" in (a.get("class") or ""):
            assert a.get("aria-label"), a


def test_images_have_alt(page):
    for t, a in page:
        if t == "img":
            assert "alt" in a


def test_no_positive_tabindex():
    for name in ("index.html", "app.js"):
        assert not re.search(r"tabindex[\"']?\s*[:=]\s*[\"']?[1-9]", read(name)), name


def test_css_keeps_the_accessibility_modes():
    css = read("app.css")
    for needle in ("prefers-reduced-motion", "forced-colors", "prefers-contrast", "pointer:coarse", ":focus-visible",
                   "[data-contrast=high]", '[data-cs="1"]', "[data-motion=reduce]", "[data-ring=strong]", "[data-density=compact]"):
        assert needle in css, needle


def test_status_is_never_colour_alone():
    css, js = read("app.css"), read("app.js")
    assert ".pill::before" in css and "[data-cs=\"1\"] .pill.critical::before" in css and "clip-path" in css
    pill = js[js.index("const pill = "): js.index("const pill = ") + 200]
    assert "text: label" in pill     # the word is always rendered, not just a colour


def test_focus_outline_is_never_removed():
    css = read("app.css")
    for m in re.finditer(r"outline\s*:\s*(none|0)\b", css):
        context = css[max(0, m.start() - 160): m.start()]
        assert "focus-visible" in context or ".switch input" in context or "#view{" in context, context[-120:]   # #view is only focused by script


def test_colour_safe_palette_is_distinct_from_red_green():
    css = read("app.css")
    block = re.search(r'\[data-cs="1"\]\{([^}]*)\}', css).group(1)
    ok, bad = re.search(r"--ok:(#\w+)", block).group(1), re.search(r"--bad:(#\w+)", block).group(1)
    assert ok != bad
    r, g, b = (int(ok[i:i + 2], 16) for i in (1, 3, 5))
    assert b > g > 0 and b > r, "ok must be blue, not green"


def _lum(hexv):
    c = [int(hexv[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _ratio(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _blend(fg, alpha, bg):
    f, b = [int(fg[i:i + 2], 16) for i in (1, 3, 5)], [int(bg[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(round(f[i] * alpha + b[i] * (1 - alpha)) for i in range(3))


def _vars(block):
    out = {}
    for name, value in re.findall(r"--([\w-]+):(#[0-9a-fA-F]{3,6})\b", block):
        if len(value) == 4:
            value = "#" + "".join(ch * 2 for ch in value[1:])
        out[name] = value
    return out


def _soft(block, name):
    m = re.search(rf"--{name}-soft:rgba\(\d+,\d+,\d+,([.\d]+)\)", block)
    return float(m.group(1))


def _themes():
    css = read("app.css")
    return {"dark": re.search(r":root\{([^}]*)\}", css, re.S).group(1),
            "light": re.search(r'\[data-theme="light"\]\{([^}]*)\}', css, re.S).group(1)}


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_contrast_ratios_meet_wcag(theme):
    block = _themes()[theme]
    v = _vars(block)
    assert _ratio(v["text"], v["bg"]) >= 7 and _ratio(v["text"], v["surface"]) >= 7
    assert _ratio(v["muted"], v["surface"]) >= 4.5, "secondary text"
    assert _ratio(v["faint"], v["surface"]) >= 4.5, "tertiary text is real text too"
    for status in ("ok", "warn", "bad", "unk"):
        # status pills are small text on their own tinted background
        tint = _blend(v[status], _soft(block, status), v["surface"])
        assert _ratio(v[status], tint) >= 4.5, f"{theme} {status} pill text on its tint"
    assert _ratio(v["accent"], v["surface"]) >= 3


def test_colour_safe_and_high_contrast_palettes_meet_wcag():
    css = read("app.css")
    for theme, surface, bg in (("dark", "#111a2e", "#080d1a"), ("light", "#ffffff", "#eef1f8")):
        sel = r'\[data-cs="1"\]' + ("" if theme == "dark" else r"\[data-theme=light\]")
        block = re.search(sel + r"\{([^}]*)\}", css).group(1)
        v = _vars(block)
        for status in ("ok", "warn", "bad"):
            tint = _blend(v[status], _soft(block, status), surface)
            assert _ratio(v[status], tint) >= 4.5, f"colour-safe {theme} {status}"
    for theme, rule, surface in (("dark", r"\[data-contrast=high\]", "#111a2e"), ("light", r"\[data-contrast=high\]\[data-theme=light\]", "#ffffff")):
        v = _vars(re.search(rule + r"\{([^}]*)\}", css).group(1))
        assert _ratio(v["text"], surface) >= 12 and _ratio(v["muted"], surface) >= 7 and _ratio(v["faint"], surface) >= 7


def test_every_pill_class_has_a_colour_safe_shape():
    css = read("app.css")
    classes = set(re.findall(r"\.pill\.([\w-]+)", css.split("/* Colour-blind safe")[0]))
    shaped = set(re.findall(r'\[data-cs="1"\] \.pill\.([\w-]+)::before', css))
    assert classes - {"plain"} <= shaped, classes - shaped - {"plain"}


def test_high_contrast_theme_is_stronger_than_default():
    css = read("app.css")
    hc = re.search(r"\[data-contrast=high\]\{([^}]*)\}", css).group(1)
    assert "--text:#fff" in hc and "--border-2:rgba(255,255,255,.8)" in hc


def test_settings_page_is_wired():
    js = read("app.js")
    assert "MOUNT.settings" in js and "settings: { label: 'Settings'" in js
    for key in ("theme", "contrast", "colourSafe", "textSize", "density", "motion", "temp", "time", "refresh",
                "landing", "maskAddresses", "shortcuts", "announce", "focusRing"):
        assert f"['{key}'," in js, f"no control for {key}"
    assert "role: 'switch'" in js


def test_every_setting_has_a_control_and_schema_entry():
    schema = set(re.findall(r"^\s{4}(\w+):\s*\{ def:", read("settings.js"), re.M))
    js = read("app.js")
    controls = set(re.findall(r"\['(\w+)', '[^']+', '(?:select|switch)'", js))
    assert schema == controls, (schema ^ controls)


def test_keyboard_support_is_present():
    js = read("app.js")
    assert "function trapFocus" in js and "function toggleHelp" in js
    assert "drawerOpener" in js and "helpOpener" in js, "focus must return to where it came from"
    assert "e.key === '?'" in js and "S.prefs.shortcuts" in js
    assert re.search(r"/\^\[1-8\]\$/", js), "shortcut digits must cover all pages"


def test_settings_stay_in_the_browser():
    js, st = read("app.js"), read("settings.js")
    assert "localStorage" in js
    assert "fetch(" not in st and "XMLHttpRequest" not in st
    assert not re.search(r"api\([^)]*prefs", js), "settings must never be sent to the server"


def test_text_scale_uses_zoom_and_allows_large_sizes():
    js = read("app.js")
    assert "document.body.style.zoom" in js


# ----------------------------------------------------------------------------- the live page
@pytest.fixture()
def client():
    config, store, feed, directory = DemoFeed.create()
    app = create_app(config, store, demo=feed, poll=False, token=TOKEN)
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        yield c
    shutil.rmtree(directory, ignore_errors=True)


def test_settings_script_is_served_and_referenced(client):
    r = client.get("/static/settings.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    html = client.get("/").text
    assert '<script src="/static/settings.js" defer></script>' in html
    assert html.index("settings.js") < html.index("app.js"), "settings must load before the app"


def test_csp_still_forbids_inline_and_remote_code(client):
    csp = client.get("/").headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "default-src 'none'" in csp
    html = client.get("/").text
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "no inline scripts"
    assert not re.search(r"\son\w+\s*=", html), "no inline handlers"


def test_settings_api_does_not_exist(client):
    for path in ("/api/settings", "/api/prefs", "/api/preferences"):
        assert client.get(path, headers=H).status_code == 404


def test_settings_page_needs_no_new_server_route(client):
    posts = {r.path for r in client.app.routes if "POST" in getattr(r, "methods", set())}
    assert not any("setting" in p or "pref" in p for p in posts)


def test_every_aria_reference_in_the_page_is_a_single_valid_id():
    js = read("app.js")
    assert "aria-labelledby': `set-${slug(title)}`" in js and "const slug = " in js
    # ids built from titles must never contain spaces (aria-labelledby is a space-separated list)
    assert not re.search(r"id: `[^`]*\$\{title\}", js)


def test_temp_and_address_filter_covers_every_string():
    js = read("app.js")
    assert "function shown(" in js
    assert js.count("shown(") >= 4, "text, title, aria-label and text nodes must all pass through it"
    assert "k === 'title' || k === 'aria-label'" in js


def test_focus_returns_to_the_node_not_a_stale_button():
    js = read("app.js")
    assert "drawerOpener = id" in js and "data-node" in js and "CSS.escape(drawerOpener)" in js


def test_page_lookup_ignores_prototype_names():
    assert "Object.hasOwn(PAGES, id)" in read("app.js")
