"""Receives Claude Code OTLP/JSON metrics, stores them in SQLite, shows a per-friend dashboard.

  VIEW_KEY=<dashboard password> python3 server.py       # 127.0.0.1:4318, put Caddy/HTTPS in front
  python3 server.py --add NAME [https://your.domain]    # new friend: saves their token in tokens.txt, prints their settings
  python3 server.py --check                             # self-test

Every friend has their OWN upload token in tokens.txt ("name token" per line; delete a line to revoke, no restart needed).
The server takes the friend's name from the token, so nobody can post as someone else, and a token can't read anything.
VIEW_KEY is the dashboard password, yours alone.

POST /v1/logs, /v1/traces        Events and trace spans, same upload-token authentication
GET /explore                   Filter, inspect, and export all telemetry
POST /v1/metrics                (Authorization: Bearer <friend's token>)  <- Claude Code exporter
POST /login                     form field `key` = VIEW_KEY -> session cookie (the key never appears in a URL)
GET  /?range=today|7d|all       race lanes, one per member
GET  /friend?name=<name>        one member's detail
GET  /fonts/<file>.woff2        self-hosted fonts from ./fonts, so no third-party requests
"""
import telemetry
import base64, hashlib, hmac, html, json, os, re, secrets, sqlite3, sys, time, zlib
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

VIEW_KEY = os.environ.get("VIEW_KEY", "")
TOKENS_FILE = os.environ.get("TOKENS_FILE", "tokens.txt")
DB = os.environ.get("DB", "usage.db")
PORT = int(os.environ.get("PORT", "4318"))
MAX_BODY = 4 << 20
MAX_DB = int(os.environ.get("MAX_DB_MB", "200")) << 20  # uploads refused past this: a rogue token can't fill the disk
METRICS = {"token.usage", "cost.usage", "session.count", "active_time.total"}
SCHEMA = "CREATE TABLE IF NOT EXISTS points(ts INTEGER, friend TEXT, metric TEXT, type TEXT, model TEXT, value REAL)"


UI_SCRIPT = """
document.querySelectorAll('.day-button').forEach(button => {
  const select = () => {
    const chart = button.closest('.daily-chart');
    chart.querySelectorAll('.day-button').forEach(b => b.setAttribute('aria-pressed', String(b === button)));
    chart.querySelector('.day-details').textContent = button.dataset.details;
  };
  button.addEventListener('pointerenter', select);
  button.addEventListener('focus', select);
  button.addEventListener('click', select);
  button.addEventListener('keydown', event => {
    const buttons = [...button.closest('.day-bars').querySelectorAll('button')];
    let index = buttons.indexOf(button);
    if (event.key === 'ArrowRight') index = Math.min(index + 1, buttons.length - 1);
    else if (event.key === 'ArrowLeft') index = Math.max(index - 1, 0);
    else if (event.key === 'Home') index = 0;
    else if (event.key === 'End') index = buttons.length - 1;
    else return;
    event.preventDefault(); buttons[index].focus();
  });
});
if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
  const fmt = {
    short: v => { for (const [lim, suf] of [[1e6, 'M'], [1e3, 'k']]) if (v >= lim) { const x = v / lim; return (x < 10 ? x.toFixed(1) : x.toFixed(0)) + suf; } return Math.round(v).toLocaleString('en-US'); },
    usd: v => '$' + v.toFixed(2),
    int: v => Math.round(v).toLocaleString('en-US'),
    pct: v => Math.round(v) + '%',
    dur: v => { const m = Math.round(v); return m >= 60 ? Math.floor(m / 60) + 'h ' + (m % 60) + 'm' : m + 'm'; }
  };
  document.querySelectorAll('[data-count]').forEach(el => {
    const f = fmt[el.dataset.fmt], end = Number(el.dataset.count), final = el.textContent, t0 = performance.now() + 250;
    if (!f || !isFinite(end)) return;
    el.textContent = f(0);
    const tick = now => {
      const p = Math.min(Math.max((now - t0) / 1100, 0), 1);
      el.textContent = p < 1 ? f(end * (1 - Math.pow(1 - p, 3))) : final;
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
}
"""
SCRIPT_HASH = base64.b64encode(hashlib.sha256(UI_SCRIPT.encode()).digest()).decode()

SEC_HEADERS = [
    ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; "
     f"script-src 'sha256-{SCRIPT_HASH}'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"), ("Cache-Control", "no-store")]


def same(a, b):
    return bool(b) and hmac.compare_digest(a.encode(), b.encode())


def bearer(header):
    return header[7:] if header.startswith("Bearer ") else ""


def session():
    """Cookie value, derived from VIEW_KEY so a stolen cookie never reveals the key (or the upload token)."""
    return hmac.new(VIEW_KEY.encode(), b"dashboard-session", "sha256").hexdigest() if VIEW_KEY else ""


def unzip(raw):
    d = zlib.decompressobj(31)  # 31 = gzip wrapper
    out = d.decompress(raw, MAX_BODY)  # capped, so a tiny gzip bomb can't eat the 1 GB box
    if d.unconsumed_tail:
        raise ValueError("decompressed body too large")
    return out


NAME = r"[A-Za-z0-9_.-]{1,32}"
WINDOW, LIMIT = 900, 5  # 5 wrong secrets from one address -> 15 minutes of 429s
FAILS = {}  # client ip -> (failures, window start); in memory, so a restart clears it


def blocked(ip):
    count, t0 = FAILS.get(ip, (0, 0))
    return count >= LIMIT and time.time() - t0 < WINDOW


def strike(ip):
    now = time.time()
    count, t0 = FAILS.get(ip, (0, now))
    FAILS[ip] = (1, now) if now - t0 >= WINDOW else (count + 1, t0)
    if len(FAILS) > 1000:  # forget expired entries so rotating addresses can't grow this forever
        for k in [k for k, (_, t) in FAILS.items() if now - t >= WINDOW]:
            del FAILS[k]


def load_tokens():
    """[(friend, token)] from TOKENS_FILE. Re-read on every upload, so adding or revoking a friend needs no restart."""
    try:
        with open(TOKENS_FILE) as token_file:
            lines = token_file.read().splitlines()
    except OSError:
        return []
    parts = [line.split() for line in lines]
    return [(p[0], p[1]) for p in parts if len(p) == 2 and re.fullmatch(NAME, p[0]) and len(p[1]) >= 16]


def add(name, url="https://YOUR-DOMAIN"):
    if not re.fullmatch(NAME, name):
        sys.exit("NAME: letters, digits, _ . - (max 32)")
    if name in [n for n, _ in load_tokens()]:
        sys.exit(f"{name} already has a token; delete its line in {TOKENS_FILE} to issue a new one")
    token = secrets.token_urlsafe(24)
    with os.fdopen(os.open(TOKENS_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a") as f:
        f.write(f"{name} {token}\n")
    print(f"Send this to {name} privately. They merge it into ~/.claude/settings.json and restart Claude Code:", file=sys.stderr)
    print(json.dumps({"env": {
        **telemetry.EXTRA_ENV, "CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_METRICS_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
        "OTEL_EXPORTER_OTLP_ENDPOINT": url, "OTEL_EXPORTER_OTLP_HEADERS": f"Authorization=Bearer {token}"}}, indent=2))


def connect():
    db = sqlite3.connect(DB)
    db.execute(SCHEMA)
    with db:
        telemetry.initialize(db)
    return db


cap = lambda s, k: None if s is None else str(s)[:k]


def attrs(kvs):
    return {kv["key"]: next(iter(kv["value"].values()), None) for kv in kvs or []}


def ingest(db, payload, friend):
    telemetry.ingest(db, payload, friend, 'metrics')


# ---- data ----------------------------------------------------------------------------------------------------------

n = lambda v: f"{(v or 0):,.0f}"
usd = lambda v: f"${(v or 0):.2f}"
TOK = "metric='token.usage'"
# tokens, input, output, cache, cost, sessions, active minutes
AGG = f"""SUM(CASE WHEN {TOK} THEN value END),
    SUM(CASE WHEN {TOK} AND type='input' THEN value END),
    SUM(CASE WHEN {TOK} AND type='output' THEN value END),
    SUM(CASE WHEN {TOK} AND type LIKE 'cache%' THEN value END),
    SUM(CASE WHEN metric='cost.usage' THEN value END),
    SUM(CASE WHEN metric='session.count' THEN value END),
    SUM(CASE WHEN metric='active_time.total' THEN value END) / 60"""
fmt = lambda v: (*map(n, v[:4]), usd(v[4]), n(v[5]), n(v[6]))  # formats an AGG slice
SUM_HEAD = ["tokens all", "input", "output", "cache", "est. cost", "sessions", "active min"]
# range -> (label, tokens column, cost column) in summary() rows
RANGES = {"today": ("Today", 1, 3), "7d": ("7 days", 2, 4), "all": ("All time", 5, 9)}


def summary(db):
    """One row per friend: name, tokens today, tokens 7d, cost today, cost 7d, then AGG (all time)."""
    day0 = int(time.time()) // 86400 * 86400
    return db.execute(f"""SELECT friend,
        SUM(CASE WHEN {TOK} AND ts>=:d THEN value END), SUM(CASE WHEN {TOK} AND ts>=:w THEN value END),
        SUM(CASE WHEN metric='cost.usage' AND ts>=:d THEN value END), SUM(CASE WHEN metric='cost.usage' AND ts>=:w THEN value END),
        {AGG} FROM points GROUP BY friend""", {"d": day0, "w": day0 - 6 * 86400}).fetchall()


# ---- html helpers --------------------------------------------------------------------------------------------------

class Safe(str):
    """Pre-escaped HTML cell."""


def tbl(head, rows):
    cell = lambda c: c if isinstance(c, Safe) else html.escape(str(c))
    th = "".join(f"<th>{h}</th>" for h in head)
    tr = "".join("<tr>" + "".join(f"<td>{cell(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="tw"><table><tr>{th}</tr>{tr}</table></div>'


def short(v):
    v = v or 0
    for lim, suf in ((1e6, "M"), (1e3, "k")):
        if v >= lim:
            x = v / lim
            return f"{x:.1f}{suf}" if x < 10 else f"{x:.0f}{suf}"
    return n(v)


def dur(minutes):
    m = int(round(minutes or 0))
    return f"{m // 60}h {m % 60}m" if m >= 60 else f"{m}m"


hue = lambda name: int(hashlib.md5(name.encode()).hexdigest()[:4], 16) % 360


def bib(name, size=40):
    """Race bib avatar: friend's colour, four safety pins, their initial."""
    ini = html.escape(name.strip()[:1].upper() or "?")
    pins = "".join(f'<circle cx="{x}" cy="{y}" r="1.8"/>' for x in (4, 46) for y in (4, 36))
    return (f'<svg class="bib" width="{size}" height="{size * 4 // 5}" viewBox="0 0 50 40" aria-hidden="true">'
            f'<rect x="1" y="1" width="48" height="38" rx="3" fill="hsl({hue(name)} 65% 38%)" stroke="#fff" stroke-width="1.5"/>'
            f'<g fill="#fff" fill-opacity=".8">{pins}</g>'
            '<text x="25" y="30" text-anchor="middle" font-size="26" font-weight="800" fill="#fff" '
            f'font-family="Big Shoulders Display,Arial Narrow,Impact,sans-serif">{ini}</text></svg>')


FONT_FILES = {}  # filename -> bytes, filled at startup from ./fonts (self-hosted: no third-party requests)

STYLE = """
@font-face{font-family:"Fira Sans";src:url(/fonts/firasans-400.woff2) format("woff2");font-weight:400;font-display:swap}
@font-face{font-family:"Fira Sans";src:url(/fonts/firasans-600.woff2) format("woff2");font-weight:600;font-display:swap}
@font-face{font-family:"Fira Code";src:url(/fonts/firacode.woff2) format("woff2");font-weight:400 600;font-display:swap}
@font-face{font-family:"Big Shoulders Display";src:url(/fonts/bigshoulders.woff2) format("woff2");font-weight:700 800;font-display:swap}
@property --p{syntax:"<number>";inherits:true;initial-value:1}
:root{--chalk:#F5F7FB;--card:#fff;--ink:#1E3A8A;--muted:#475569;--rule:#DBEAFE;--track:#1E40AF;--mark:#D97706;--on-mark:#000;
  --soft:#E3EDFF;--warm:#FFF1D6;--warm-line:#F8DFAE;--navy:#1E3A8A;--live:#2E9E6B;--heat:30,64,175;
  --shadow:0 4px 6px rgba(30,58,138,.05);--lift:0 14px 30px rgba(30,58,138,.14);
  --c-cache:#BBD0F5;--c-in:#3B82F6;--c-out:#1E3A8A;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--chalk:#0B1426;--card:#13203A;--ink:#E6EDF8;--muted:#9FB0C8;--rule:#22345A;--track:#1D3F9A;
  --soft:#182A4D;--warm:#3A2B12;--warm-line:#5A431B;--navy:#0F2A6B;--heat:108,147,207;
  --shadow:0 4px 6px rgba(0,0,0,.3);--lift:0 14px 30px rgba(0,0,0,.45);
  --c-cache:#3B4D6B;--c-in:#6C93CF;--c-out:#E6EDF8}}
*{box-sizing:border-box}
body{margin:0;background:var(--chalk);color:var(--ink);font:15px/1.5 "Fira Sans",system-ui,sans-serif}
main{max-width:75rem;margin:0 auto;padding:.5rem 32px 6rem}
h1,h2,.rank,.name{font-family:"Big Shoulders Display","Arial Narrow",Impact,sans-serif}
.num,dd,.val,.big{font-family:"Fira Code",ui-monospace,monospace;font-variant-numeric:tabular-nums}
h1{font-size:clamp(2.5rem,5vw,3.9rem);line-height:.95;margin:0;font-weight:800}
h2{font-size:1.9rem;line-height:1;margin:0 0 .6rem;font-weight:800}
a{color:inherit}
.note{color:var(--muted);margin:.5rem 0 0}
a:focus-visible,input:focus-visible,button:focus-visible,summary:focus-visible{outline:3px solid var(--mark);outline-offset:2px}

.topbar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem 2rem;max-width:75rem;margin:0 auto;padding:18px 32px}
.logo{display:flex;align-items:center;gap:.6rem;text-decoration:none;font:800 1.65rem/1 "Big Shoulders Display","Arial Narrow",Impact,sans-serif}
.logo i{width:16px;height:16px;background:var(--mark);border-radius:4px;transform:rotate(12deg)}
.topbar nav{display:flex;flex-wrap:wrap;gap:.5rem}
.topbar nav a{text-decoration:none;padding:.6rem 1.1rem;border-radius:999px;color:var(--muted);transition:background-color .2s}
.topbar nav a:hover{background:var(--soft)}
.topbar nav a[aria-current=page]{background:var(--navy);color:#fff;font-weight:600}
.back{display:inline-block;padding:.4rem 0 .9rem;color:var(--muted);text-decoration:none;transition:transform .2s}
.back:hover{transform:translateX(-4px)}

.bento{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
.s2{grid-column:span 2}.s3{grid-column:span 3}.s4{grid-column:span 4}.r2{grid-row:span 2}
.tile{position:relative;min-width:0;padding:24px;background:var(--card);border:1px solid var(--rule);border-radius:24px;box-shadow:var(--shadow);
  transition:transform .25s ease,box-shadow .25s ease;animation:tileIn .55s cubic-bezier(.34,1.56,.64,1) calc(var(--i,0) * 70ms) backwards}
.tile:hover{transform:translateY(-3px);box-shadow:var(--lift)}
.wide{padding:28px}
.stat{display:flex;flex-direction:column;justify-content:space-between;gap:16px}
.big{font-size:2.6rem;font-weight:600;line-height:1.1}
.label{display:flex;align-items:center;gap:.65rem;color:var(--muted)}
.ico{width:38px;height:38px;display:grid;place-items:center;border-radius:12px;background:var(--soft);color:var(--track)}
.warm{background:var(--warm);border-color:var(--warm-line)}
.warm .ico{background:rgba(217,119,6,.22);color:var(--ink)}
.soft{background:var(--soft)}
.soft .ico{background:var(--card);color:var(--mark)}
.navy{background:var(--navy);border-color:var(--navy);color:#fff}
.navy .label{color:inherit;opacity:.9}
.navy .ico{background:#ffffff24;color:#fff}
.hero{display:flex;flex-direction:column;justify-content:space-between;gap:1.5rem;min-height:260px;padding:32px}
.hero .note{max-width:46ch;margin-top:.9rem}
.live{display:inline-block;width:10px;height:10px;margin-right:.6rem;border-radius:50%;background:var(--live);animation:pulse 1.8s ease-out infinite}
.live.stale{background:var(--mark);animation:none}

.range{display:flex;flex-wrap:wrap;gap:.5rem}
.range a{display:inline-flex;align-items:center;min-height:44px;padding:0 1.3rem;border-radius:999px;text-decoration:none;font-weight:600;
  border:1px solid var(--c-cache);transition:background-color .2s,transform .2s}
.range a:hover{transform:translateY(-2px)}
.range a[aria-current=page]{background:var(--mark);border-color:var(--mark);color:var(--on-mark)}

.trackt{padding:0;overflow:hidden;background:var(--track);border-color:var(--track);color:#fff}
.trackt .head{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:.25rem 1rem;padding:24px 28px 8px}
.trackt h2{margin:0;font-size:2.1rem;color:#fff}
.trackt .note{margin:0;color:#ffffffd9}
.trackt .empty{margin:0;padding:1.5rem 28px 2rem;max-width:40rem}
.lanes{position:relative;margin-bottom:-2px}
.lane{display:flex;flex-wrap:wrap;align-items:center;gap:.75rem 1.1rem;padding:18px 24px;color:#fff;text-decoration:none;
  border-bottom:2px dashed #ffffff66;transition:background-color .2s}
.lane:hover{background:#ffffff1f}
.lane:focus-visible{outline:3px solid var(--mark);outline-offset:-3px}
.rank{width:44px;text-align:right;font-size:3.2rem;font-weight:800;line-height:1;color:#ffffff80}
.name{width:104px;font-size:1.75rem;font-weight:700;line-height:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.runbox{flex:1 1 280px;min-width:0}
.runner{display:flex;align-items:center;width:var(--w);animation:run .9s cubic-bezier(.2,.7,.2,1) calc(var(--i) * 120ms + .3s) backwards}
.bar{flex:1;min-width:4px;height:16px;border:2px solid #fff;border-right:0;border-radius:999px 0 0 999px;background:hsl(var(--h) 85% 62%)}
.bib{display:block;flex:none}
.lane:hover .bib{animation:wiggle .5s ease}
.lane.first .bib{animation:glow 2.2s ease-in-out infinite}
.lane .val{width:96px;text-align:right;font-size:1.6rem;font-weight:600;line-height:1.1}
.val small{display:block;font:400 .85rem "Fira Sans",system-ui,sans-serif;opacity:.9}
.finish{position:absolute;top:0;bottom:2px;right:124px;width:12px;opacity:.85;
  background:repeating-conic-gradient(#fff 0 25%,transparent 0 50%) 0 0/12px 12px;animation:checker 1.6s linear infinite}

.tw{overflow-x:auto}
table{border-collapse:collapse;width:100%;font:14px "Fira Code",ui-monospace,monospace;font-variant-numeric:tabular-nums}
th,td{padding:.7rem .5rem;text-align:right;white-space:nowrap;border-bottom:1px solid var(--rule)}
th{font:600 .875rem "Fira Sans",system-ui,sans-serif;color:var(--muted);border-bottom:2px solid var(--ink)}
th:first-child,td:first-child{text-align:left}
td:first-child{font-family:"Fira Sans",system-ui,sans-serif;font-weight:600}
td:last-child .minimix{min-width:110px}

.s-cache{background:var(--c-cache);fill:var(--c-cache)}
.s-in{background:var(--c-in);fill:var(--c-in)}
.s-out{background:var(--c-out);fill:var(--c-out)}
.minimix,.mixbar{display:flex;overflow:hidden;background:var(--rule)}
.minimix{height:14px;border-radius:4px}
.mixbar{height:2rem;border-radius:10px;margin:1rem 0 .75rem}
.minimix span,.mixbar span{transform-origin:left;animation:growx .8s cubic-bezier(.2,.7,.2,1) .6s backwards}
.legend{display:flex;flex-wrap:wrap;gap:.25rem 1.25rem;margin:0;padding:0;list-style:none;color:var(--muted);font-size:.9rem}
.legend i{display:inline-block;width:.8rem;height:.8rem;border-radius:3px;margin-right:.45rem}

.donutbox{display:flex;flex-direction:column;align-items:center;gap:1rem;text-align:center}
.donutbox h2{align-self:flex-start;font-size:1.65rem}
.donut{position:relative;width:160px;height:160px;border-radius:50%;
  background:conic-gradient(var(--c-cache) 0 calc(var(--a) * var(--p) * 1%),var(--c-in) calc(var(--a) * var(--p) * 1%) calc(var(--b) * var(--p) * 1%),
    var(--c-out) calc(var(--b) * var(--p) * 1%) calc(var(--c) * var(--p) * 1%),var(--rule) calc(var(--c) * var(--p) * 1%) 100%);
  animation:sweep 1.2s cubic-bezier(.2,.7,.2,1) .8s backwards}
.donut div{position:absolute;inset:22px;display:grid;place-content:center;border-radius:50%;background:var(--card)}
.donut b{font:600 1.9rem/1 "Fira Code",ui-monospace,monospace}
.donut small{color:var(--muted);font-size:.85rem}

.spark{display:flex;align-items:flex-end;gap:3px;height:48px;margin-top:14px}
.spark span{flex:1;height:var(--h);border-radius:3px 3px 0 0;background:var(--c-in);transform-origin:bottom;
  animation:grow .6s cubic-bezier(.2,.7,.2,1) calc(.4s + var(--i) * 40ms) backwards}

.heatrow{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem 1rem;margin-bottom:6px}
.heatrow b{width:84px}
.heatrow small{width:92px;color:var(--muted)}
.cells{flex:1 1 320px;min-width:0;display:grid;grid-template-columns:repeat(24,minmax(0,1fr));gap:3px}
.cells i{height:30px;border-radius:4px;background:rgba(var(--heat),var(--a));animation:cellIn .45s ease calc(.7s + var(--i) * 16ms) backwards}
.heataxis{display:flex;align-items:center;gap:1rem;margin-top:4px;color:var(--muted);font-size:.8rem}
.heataxis div{flex:1;display:flex;justify-content:space-between}
.heataxis b{width:84px}.heataxis u{width:92px}

.who{display:flex;flex-wrap:wrap;align-items:center;gap:1.25rem 1.75rem}
.who .bib{animation:drop .8s cubic-bezier(.34,1.56,.64,1) .25s backwards}
.who .note{margin-top:.6rem}
.mrow{padding:.8rem 0;border-top:1px solid var(--rule)}
.mhead{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:.25rem 1rem}
.mname{font-weight:600}
.mhead .num{font-size:.875rem}
.share{height:10px;margin-top:.5rem;border-radius:999px;background:var(--rule);overflow:hidden}
.share span{display:block;height:100%;width:var(--w);border-radius:999px;background:var(--track);transform-origin:left;animation:growx .8s cubic-bezier(.2,.7,.2,1) .7s backwards}

.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem;margin:0}
.card{border:1px solid var(--rule);border-radius:16px;padding:1rem;background:var(--chalk)}
.card strong{font-size:1.4rem;display:block}.card p{margin:.5rem 0 0}
.cards+h2{margin-top:2rem}
.badge{display:inline-block;font-size:.75rem;border:1px solid var(--rule);border-radius:99px;padding:.15rem .5rem}

.daily-chart{margin:.75rem 0}
.day-bars{display:flex;align-items:stretch;height:200px;gap:3px;overflow-x:auto}
.day-button{flex:1;min-width:0;display:flex;flex-direction:column;justify-content:flex-end;padding:0 2px;border:0;border-bottom:2px solid var(--rule);
  border-radius:6px 6px 0 0;background:transparent;cursor:pointer;color:var(--ink);transition:background-color .2s}
.day-button span{display:block;width:100%;min-height:0;pointer-events:none;transform-origin:bottom;
  animation:grow .6s cubic-bezier(.2,.7,.2,1) calc(.4s + var(--k,0) * 18ms) backwards}
.day-button:hover,.day-button[aria-pressed=true]{background:#d977062e;outline:2px solid var(--mark);outline-offset:1px}
.day-button .zero{height:2px;background:var(--muted)}
.day-details{white-space:pre-line;min-height:7.5rem;margin:1rem 0 0;padding:1rem 1.25rem;background:var(--soft);border-radius:16px;
  font:14px "Fira Code",ui-monospace,monospace;font-variant-numeric:tabular-nums}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:.8rem;margin-top:.5rem}
summary{cursor:pointer;font-weight:600;padding:1rem 0}

.sheet{padding:28px;background:var(--card);border:1px solid var(--rule);border-radius:24px;box-shadow:var(--shadow)}
.sheet.narrow{max-width:32rem;margin:4rem auto}
.sheet h1{margin-bottom:.6rem}.sheet h2{margin-top:2.25rem}.sheet table+h2,.sheet .tw+h2{margin-top:2.25rem}
.login{display:flex;gap:.5rem;margin-top:1rem}
.login input{flex:1;min-height:44px;padding:.6rem .9rem;font:inherit;color:inherit;background:transparent;border:1px solid var(--c-cache);border-radius:999px}
.login button{min-height:44px;padding:.6rem 1.4rem;font:inherit;font-weight:600;background:var(--mark);color:var(--on-mark);border:0;border-radius:999px;cursor:pointer}

@keyframes tileIn{from{opacity:0;transform:translateY(18px) scale(.93)}}
@keyframes run{from{width:0}}
@keyframes grow{from{transform:scaleY(0)}}
@keyframes growx{from{transform:scaleX(0)}}
@keyframes cellIn{from{opacity:0;transform:scale(.4)}}
@keyframes sweep{from{--p:0}}
@keyframes wiggle{0%,100%{transform:rotate(0)}25%{transform:rotate(-9deg) translateY(-3px)}75%{transform:rotate(9deg) translateY(-3px)}}
@keyframes glow{0%,100%{filter:drop-shadow(0 0 0 rgba(217,119,6,0))}50%{filter:drop-shadow(0 0 7px rgba(217,119,6,.95))}}
@keyframes drop{from{opacity:0;transform:translateY(-40px) rotate(-14deg)}}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(46,158,107,.55)}100%{box-shadow:0 0 0 10px rgba(46,158,107,0)}}
@keyframes checker{to{background-position:0 24px}}
@media (max-width:1000px){.bento{grid-template-columns:repeat(2,minmax(0,1fr))}.s3,.s4{grid-column:span 2}.r2{grid-row:auto}}
@media (max-width:760px){.day-bars .day-button{min-width:44px}}
@media (max-width:620px){main,.topbar{padding-left:16px;padding-right:16px}.bento{grid-template-columns:minmax(0,1fr)}.s2,.s3,.s4{grid-column:span 1}.finish{display:none}.hero{padding:24px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
"""


def start_for(rng):
    day0 = int(time.time()) // 86400 * 86400
    return day0 if rng == "today" else day0 - 6 * 86400 if rng == "7d" else 0


def range_nav(rng, friend=None):
    base = "/?" if friend is None else "/friend?name=" + quote(friend) + "&amp;"
    return '<nav class="range" aria-label="Date range">' + ''.join(
        f'<a href="{base}range={key}"' + (' aria-current="page"' if key == rng else '') + f'>{value[0]}</a>'
        for key, value in RANGES.items()) + '</nav>'


def coverage(db, friend=None, rng="7d"):
    where, args = ("AND friend=?", (start_for(rng), friend)) if friend else ("", (start_for(rng),))
    total = db.execute(f"SELECT SUM(value) FROM points WHERE metric='token.usage' AND ts>=? {where}", args).fetchone()[0]
    last = db.execute("SELECT MAX(ts) FROM points" + (" WHERE friend=?" if friend else ""), (friend,) if friend else ()).fetchone()[0]
    stamp = time.strftime('%d %b %Y, %H:%M UTC', time.gmtime(last)) if last else 'No metrics received'
    return (f'<section class="cards" aria-label="Usage coverage"><div class="card"><span class="badge">Measured · {RANGES[rng][0]}</span>'
            f'<p>Claude Code</p><strong>{n(total)} tokens</strong><p class="note">Last recorded activity: {stamp}</p></div>'
            '<div class="card"><span class="badge">Not connected</span><p>Claude Design · web &amp; app</p>'
            '<strong>Unavailable</strong><p class="note">Design tokens are not included in this collector. Unavailable does not mean zero usage.</p></div></section>')


def daily_chart(days, rng, dates=None, unit='day'):
    """One button per key in `dates` (default: the last 1/7/30 UTC days). Hourly use passes dates=['00:00', ...]."""
    day0 = int(time.time()) // 86400 * 86400
    count = 1 if rng == 'today' else 7 if rng == '7d' else 30
    by = {r[0]: r for r in days}
    dates = dates or [time.strftime('%Y-%m-%d', time.gmtime(day0-i*86400)) for i in range(count-1,-1,-1)]
    top = max([sum((r[i] or 0) for i in (2,3,4)) for r in days if r[0] in dates] + [1])
    buttons = []
    zone = 'IST' if unit == 'hour' else 'UTC'
    for k, date in enumerate(dates):
        r = by.get(date, (date,0,0,0,0,0,0,0))
        info = (f'{date} · {zone}\n{n(r[1])} total tokens · {usd(r[5])} estimated cost\n'
                f'Input {n(r[2])} · Output {n(r[3])} · Cache {n(r[4])}\n'
                f'Sessions {n(r[6])} · Active {dur(r[7])}') if date in by else f'{date} · {zone}\nNo telemetry recorded for this {unit}.'
        stack = ''.join(f'<span class="s-{c}" style="height:{160*(v or 0)/top:.2f}px"></span>'
                        for v,c in ((r[3],'out'),(r[2],'in'),(r[4],'cache')))
        if not r[1]: stack = '<span class="zero"></span>'
        buttons.append(f'<button type="button" class="day-button" style="--k:{k}" aria-pressed="false" aria-label="{html.escape(info, quote=True)}" data-details="{html.escape(info, quote=True)}">{stack}</button>')
    return (f'<div class="daily-chart"><p class="note">Hover, tap, or focus a {unit} for exact values. Use arrow keys to move between {unit}s.</p>'
            + '<div class="day-bars">'+''.join(buttons)+'</div>'
            +f'<div class="axis"><span>{dates[0]}</span><span>{dates[-1]} · {zone}</span></div>'
            +f'<p class="day-details" role="status" aria-live="polite">Select a {unit} to inspect tokens, cost, sessions, and active time.</p></div>')



HOURS = [f"{h:02}:00" for h in range(24)]


IST = "'+330 minutes'"  # hours of the day are shown in India time (UTC+5:30); days and ranges stay UTC


def hourly_rows(db, friend, rng):
    """Detail-page rows shaped like the daily ones: ('07:00', *AGG). IST hour of day, summed over the range."""
    return db.execute(f"SELECT strftime('%H:00',ts,'unixepoch',{IST}) AS h, {AGG} FROM points WHERE friend=? AND ts>=? AND ts>0 GROUP BY h",
                      (friend, start_for(rng))).fetchall()


def heatmap(db, rng):
    """Home page: one row per member, 24 IST hour cells shaded by share of the busiest cell. Returns (html, busiest hour or None)."""
    grid = {(f, h): v for f, h, v in db.execute(
        f"SELECT friend, strftime('%H:00',ts,'unixepoch',{IST}), SUM(value) FROM points WHERE {TOK} AND ts>=? AND ts>0 GROUP BY 1,2", (start_for(rng),))}
    peak = max(list(grid.values()) + [1])
    members = sorted({f for f, _ in grid}, key=lambda f: -sum(v for (g, _), v in grid.items() if g == f))
    rows = []
    for f in members:
        cells = "".join(
            f'<i title="{html.escape(f)} {h} IST: {n(grid.get((f, h)))} tokens" style="--i:{k};--a:{.06 if (f, h) not in grid else .12 + .88 * grid[f, h] / peak:.2f}"></i>'
            for k, h in enumerate(HOURS))
        best = max(HOURS, key=lambda h: grid.get((f, h), 0))
        rows.append(f'<div class="heatrow"><b>{link(f)}</b><div class="cells">{cells}</div><small>Peak {best}</small></div>')
    totals = {h: sum(v for (_, g), v in grid.items() if g == h) for h in HOURS}
    busiest = max(HOURS, key=lambda h: totals[h]) if grid else None
    axis = "".join(f"<span>{h}</span>" for h in ("00:00", "06:00", "12:00", "18:00", "23:00"))
    return "".join(rows) + f'<div class="heataxis"><b></b><div>{axis}</div><u></u></div>', busiest


def layout(title, body):
    nav = "" if title == "Sign in" else (
        '<header class="topbar"><a class="logo" href="/"><i></i>Claude usage</a><nav aria-label="Main">'
        f'<a href="/"{" aria-current=page" if title == "Claude usage" else ""}>Leaderboard</a>'
        f'<a href="/explore"{" aria-current=page" if title.startswith("Telemetry") else ""}>Explore all telemetry</a></nav></header>')
    return ("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{html.escape(title)}</title><link rel=icon href=data:,>"
            + "<style>" + STYLE + telemetry.STYLE + "</style>" + nav + "<main>" + body + "</main><script>" + UI_SCRIPT + "</script>")


NOTE = '<p class="note">Days are UTC, hours of the day are IST. Cost is an API-price estimate, not what Pro charges.</p>'
link = lambda f: Safe(f'<a href="/friend?name={quote(f)}">{html.escape(f)}</a>')


# ---- pages ---------------------------------------------------------------------------------------------------------

def svg(path):
    return ('<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{path}</svg>')


ICONS = {
    "tokens": svg('<path d="M12 3 3 8l9 5 9-5-9-5z"/><path d="m3 13 9 5 9-5"/>'),
    "cost": svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v10M9.5 9.5c0-1 1-1.5 2.5-1.5s2.5.7 2.5 1.7c0 2.3-5 1.3-5 3.6 0 1 1 1.7 2.5 1.7s2.5-.5 2.5-1.5"/>'),
    "sessions": svg('<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>'),
    "active": svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
    "busy": svg('<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8z"/>'),
}


def tile(cls, inner, i):
    return f'<section class="tile {cls}" style="--i:{i}">{inner}</section>'


def num(v, kind, text, cls="num"):
    """Final text is server-rendered; the page script counts up to it (data-count) unless motion is reduced."""
    return f'<span class="{cls}" data-count="{float(v or 0):.4f}" data-fmt="{kind}">{text}</span>'


def stat(i, label, value, kind, text, cls="", icon=None, extra=""):
    head = f'<span class="ico">{ICONS[icon]}</span>' if icon else ""
    return tile(f"stat {cls}", f'<div class="label">{head}{label}</div><div>{num(value, kind, text, "big")}{extra}</div>', i)


def last_seen(db, friend=None):
    last = db.execute("SELECT MAX(ts) FROM points" + (" WHERE friend=?" if friend else ""), (friend,) if friend else ()).fetchone()[0]
    return last, (time.strftime('%d %b %Y, %H:%M UTC', time.gmtime(last)) if last else 'No metrics received')


def spark(db):
    """Tokens per UTC day for the last 14 days, all members."""
    day0 = int(time.time()) // 86400 * 86400
    by = dict(db.execute(f"SELECT date(ts,'unixepoch'), SUM(value) FROM points WHERE {TOK} AND ts>=? GROUP BY 1", (day0 - 13 * 86400,)))
    vals = [by.get(time.strftime('%Y-%m-%d', time.gmtime(day0 - i * 86400)), 0) or 0 for i in range(13, -1, -1)]
    top = max(vals + [1])
    return '<div class="spark" role="img" aria-label="Tokens per day, last 14 days">' + "".join(
        f'<span style="--i:{i};--h:{max(48 * v / top, 2):.0f}px"></span>' for i, v in enumerate(vals)) + "</div>"


def lanes(rows, rng):
    _, vi, ci = RANGES[rng]
    ranked = sorted(rows, key=lambda r: -(r[vi] or 0))
    lead = max(ranked[0][vi] or 0, 1)
    return "".join(
        f'<a class="lane{" first" if i == 0 else ""}" href="/friend?name={quote(r[0])}" '
        f'aria-label="{html.escape(r[0])}, rank {i + 1}, {n(r[vi])} tokens">'
        f'<span class="rank">{i + 1}</span><span class="name">{html.escape(r[0])}</span>'
        f'<span class="runbox"><span class="runner" style="--i:{i};--w:{max(96 * (r[vi] or 0) / lead, 1):.1f}%;--h:{hue(r[0])}">'
        f'<span class="bar"></span>{bib(r[0], 48)}</span></span>'
        f'<span class="val">{num(r[vi], "short", short(r[vi]), "")}<small>{num(r[ci], "usd", usd(r[ci]), "")}</small></span></a>'
        for i, r in enumerate(ranked))


def minimix(r):
    """r: tokens, input, output, cache."""
    total = max((r[1] or 0) + (r[2] or 0) + (r[3] or 0), 1)
    parts = (("cache", r[3]), ("in", r[1]), ("out", r[2]))
    label = ", ".join(f"{name} {100 * (v or 0) / total:.0f}%" for name, v in (("cache", r[3]), ("input", r[1]), ("output", r[2])))
    return Safe(f'<span class="minimix" role="img" aria-label="{label}">'
                + "".join(f'<span class="s-{c}" style="width:{100 * (v or 0) / total:.1f}%"></span>' for c, v in parts) + "</span>")


def home(db, rng="7d"):
    rows = summary(db)
    label = RANGES[rng][0]
    last, stamp = last_seen(db)
    dot = f'<span class="live{"" if last and time.time() - last < 6 * 3600 else " stale"}"></span>'
    hero = tile("hero s2", f'<div><h1>Who&rsquo;s using the Pro account</h1><p class="note">{dot}Last recorded activity: {stamp}. '
                           f'Days are UTC, hours of the day are IST. Cost is an API-price estimate, not what Pro charges.</p></div>{range_nav(rng)}', 0)
    cover = tile("s4 wide", coverage(db, rng=rng), 10)
    if not rows:
        return layout("Claude usage", '<div class="bento">' + hero + tile("trackt s2", '<p class="empty">No one on the track yet. Add the telemetry settings to a '
                      "friend's Claude Code and they'll show up here after their first prompt.</p>", 1) + cover + "</div>")
    t = db.execute(f"SELECT {AGG} FROM points WHERE ts>=?", (start_for(rng),)).fetchone()
    total = max((t[1] or 0) + (t[2] or 0) + (t[3] or 0), 1)
    a, b = 100 * (t[3] or 0) / total, 100 * ((t[3] or 0) + (t[1] or 0)) / total
    heat, busiest = heatmap(db, rng)
    track = tile("trackt s3 r2", f'<div class="head"><h2>The track</h2><span class="note">Open a lane for that member&rsquo;s page</span></div>'
                                 f'<div class="lanes">{lanes(rows, rng)}<div class="finish" aria-hidden="true"></div></div>', 3)
    table = tile("s3 wide", f"<h2>Full breakdown · {label}</h2>" + tbl(
        ["Member", "Tokens", "Est. cost", "Sessions", "Active", "Input", "Output", "Token mix"],
        [(link(r[0]), short(r[1]), usd(r[5]), n(r[6]), dur(r[7]), short(r[2]), short(r[3]), minimix(r[1:5])) for r in db.execute(
            f"SELECT friend, {AGG} FROM points WHERE ts>=? GROUP BY friend ORDER BY 2 DESC", (start_for(rng),))]), 6)
    donut = tile("donutbox", f'<h2>Where tokens come from</h2><div class="donut" role="img" style="--a:{a:.1f};--b:{b:.1f};--c:100" '
                             f'aria-label="Cache {a:.0f}%, input {100 * (t[1] or 0) / total:.0f}%, output {100 * (t[2] or 0) / total:.0f}%">'
                             f'<div><b data-count="{a:.4f}" data-fmt="pct">{a:.0f}%</b><small>from cache</small></div></div>'
                             '<ul class="legend"><li><i class="s-cache"></i>Cache</li><li><i class="s-in"></i>Input</li><li><i class="s-out"></i>Output</li></ul>', 7)
    when = tile("s3 wide", f'<h2>When people work · {label}</h2><p class="note" style="margin:0 0 1.25rem">Hour of day in IST (UTC+5:30). Darker means more tokens.</p>{heat}', 8)
    busy = tile("stat soft", f'<div class="label"><span class="ico">{ICONS["busy"]}</span>Busiest hour</div><div><span class="big num">{busiest or "None yet"}</span>'
                             '<p class="note">IST, all members combined</p></div>', 9)
    return layout("Claude usage", '<div class="bento">' + hero
                  + stat(1, "Tokens", t[0], "short", short(t[0]), icon="tokens", extra=spark(db))
                  + stat(2, "Est. cost", t[4], "usd", usd(t[4]), "warm", "cost", '<p class="note">At API prices, not your Pro plan.</p>')
                  + track
                  + stat(4, "Sessions", t[5], "int", n(t[5]), icon="sessions")
                  + stat(5, "Active time", t[6], "dur", dur(t[6]), "navy", "active")
                  + table + donut + when + busy + cover + "</div>")


def mix(r):
    parts = [("cache", "cache", r[8]), ("in", "input", r[6]), ("out", "output", r[7])]
    total = sum(v or 0 for *_, v in parts) or 1
    bar = "".join(f'<span class="s-{c}" style="width:{100 * (v or 0) / total:.2f}%"></span>' for c, _, v in parts)
    key = "".join(f'<li><i class="s-{c}"></i>{label} {short(v)} ({100 * (v or 0) / total:.0f}%)</li>' for c, label, v in parts)
    return f'<div class="mixbar" aria-hidden="true">{bar}</div><ul class="legend">{key}</ul>'


def chart(days):
    """30 columns, one per UTC day, stacked cache/input/output. days rows: date, tokens, input, output, cache, cost, ..."""
    day0 = int(time.time()) // 86400 * 86400
    by = {d[0]: d for d in days}
    span = [time.gmtime(day0 - i * 86400) for i in range(29, -1, -1)]
    top = max([(d[2] or 0) + (d[3] or 0) + (d[4] or 0) for d in days] + [1])
    cols, labels = [], []
    for k, g in enumerate(span):
        x, date, label = k * 20 + 3, time.strftime("%Y-%m-%d", g), time.strftime("%b %d", g)
        if k % 7 == 0:
            labels.append(f'<text x="{x}" y="153">{label}</text>')
        r = by.get(date)
        parts = [(r[4] or 0, "cache"), (r[2] or 0, "in"), (r[3] or 0, "out")] if r else []
        total = sum(v for v, _ in parts)
        if not total:
            cols.append(f'<rect class="stub" x="{x}" y="133" width="14" height="2"/>')
            continue
        y, rects = 135.0, ""
        for v, c in parts:
            h = 130 * v / top
            y -= h
            rects += f'<rect class="s-{c}" x="{x}" y="{y:.1f}" width="14" height="{h:.1f}"/>'
        cols.append(f'<g><title>{label}: {n(total)} tokens, {usd(r[5])}</title>'
                    f'<rect x="{k * 20}" y="0" width="20" height="135" fill="transparent"/>'
                    f'<g class="col" style="--i:{k}">{rects}</g></g>')
    return ('<div class="chartwrap"><svg class="chart" viewBox="0 0 600 160" role="img" aria-label="Tokens per day, last 30 days">'
            '<line class="base" x1="0" x2="600" y1="135" y2="135"/>' + "".join(cols) + "".join(labels) + "</svg></div>")


def detail(db, friend, rng="all"):
    rows = summary(db)
    r = next((r for r in rows if r[0] == friend), None)
    if r is None:
        return None
    rank = [x[0] for x in sorted(rows, key=lambda x: -(x[2] or 0))].index(friend) + 1
    day0 = int(time.time()) // 86400 * 86400
    label = RANGES[rng][0]
    days = db.execute(f"""SELECT date(ts,'unixepoch') AS d, {AGG} FROM points
        WHERE friend=? AND ts>=? GROUP BY d""", (friend, day0 - 29 * 86400)).fetchall()
    period = db.execute(f"SELECT {AGG} FROM points WHERE friend=? AND ts>=?", (friend, start_for(rng))).fetchone()
    cache = db.execute("SELECT type, SUM(value) FROM points WHERE friend=? AND ts>=? AND metric='token.usage' GROUP BY type ORDER BY 2 DESC", (friend, start_for(rng))).fetchall()
    models = db.execute(f"SELECT model, {AGG} FROM points WHERE friend=? AND ts>=? GROUP BY model ORDER BY 2 DESC", (friend, start_for(rng))).fetchall()
    last, _ = last_seen(db, friend)
    dot = f'<span class="live{"" if last and time.time() - last < 6 * 3600 else " stale"}"></span>'
    legend = '<ul class="legend"><li><i class="s-cache"></i>Cache</li><li><i class="s-in"></i>Input</li><li><i class="s-out"></i>Output</li></ul>'
    types = {"input": "Input (uncached)", "output": "Output", "cacheRead": "Cache read", "cacheCreation": "Cache write"}
    top = max([m[1] or 0 for m in models] + [1])
    by_model = "".join(
        f'<div class="mrow"><div class="mhead"><span class="mname">{html.escape(m[0] or "Unspecified")}</span>'
        f'<span class="num">{short(m[1])} tokens, {usd(m[5])}</span></div>'
        f'<div class="share"><span style="--w:{100 * (m[1] or 0) / top:.1f}%"></span></div></div>' for m in models)
    chart_title = "Last 30 days" if rng == "all" else f"Daily usage · {label}"
    return layout(friend, '<a class="back" href="/">&larr; All members</a><div class="bento">'
                  + tile("s2 wide", f'<div class="who">{bib(friend, 96)}<div><h1>{html.escape(friend)}</h1>'
                                    f'<p class="note">{dot}Rank {rank} of {len(rows)} over the last 7 days</p>{NOTE}</div></div>', 0)
                  + stat(1, "Today", r[1], "short", short(r[1]))
                  + stat(2, "7 days", r[2], "short", short(r[2]))
                  + tile("s3 r2 wide", f"<h2>{chart_title}</h2>" + daily_chart(days, rng) + legend
                         + "<details><summary>Daily values · last 30 days</summary>"
                         + tbl(["UTC date"] + SUM_HEAD, [(d[0], *fmt(d[1:])) for d in reversed(sorted(days))]) + "</details>", 3)
                  + stat(4, "All time", r[5], "short", short(r[5]), "navy")
                  + stat(5, "All-time est. cost", r[9], "usd", usd(r[9]), "warm", extra='<p class="note">At API prices, not your Pro plan.</p>')
                  + tile("s2 wide", f"<h2>Token mix · {label}</h2>" + range_nav(rng, friend) + mix((friend, 0, 0, 0, 0, *period))
                         + tbl(["Token type", "Tokens"], [(types.get(t, t or "Unspecified"), n(v)) for t, v in cache]), 6)
                  + tile("s2 wide", f"<h2>Hourly usage · {label} · IST</h2>" + daily_chart(hourly_rows(db, friend, rng), rng, HOURS, "hour"), 7)
                  + tile("s2 wide", f"<h2>By model · {label}</h2>{by_model}", 8)
                  + stat(9, "All-time sessions", r[10], "int", n(r[10]), "soft")
                  + stat(10, "All-time active", r[11], "dur", dur(r[11]))
                  + tile("s4 wide", coverage(db, friend, rng) + telemetry.usage_summary(db, friend), 11) + "</div>")


LOGIN = layout("Sign in", '<div class="sheet narrow"><h1>Claude Code usage</h1><p class="note">Enter the dashboard password.</p>'
               '<form class="login" method="post" action="/login"><input name="key" type="password" placeholder="Password" '
               'aria-label="Password" autofocus>'
               "<button>Open dashboard</button></form></div>")


class H(BaseHTTPRequestHandler):
    timeout = 15  # drop stalled connections (slowloris)
    server_version, sys_version = "usage", ""

    def send(self, code, body=b"{}", ctype="application/json", headers=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**dict(SEC_HEADERS), **dict(headers)}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def html(self, code, body, headers=()):
        self.send(code, body.encode(), "text/html; charset=utf-8", headers)

    def read(self, limit):
        """Request body, or None if Content-Length is missing, negative, junk or over the limit."""
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return None
        return self.rfile.read(n) if 0 <= n <= limit else None

    def ip(self):
        return self.headers.get("X-Forwarded-For", "").split(",")[-1].strip() or self.client_address[0]  # last hop = Caddy

    def fail(self, what):  # shows brute-force attempts in journald; never logs the secret itself
        ip = self.ip()
        strike(ip)
        sys.stderr.write(f"{what} from {ip}\n")

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/v1/metrics", "/v1/logs", "/v1/traces", "/login", "/usage"):
            return self.send(404)
        if blocked(self.ip()):
            return self.send(429, headers=[("Retry-After", str(WINDOW))])
        if path == "/usage":  # dashboard-only form; SameSite=Strict session cookie stops cross-site posts
            jar = dict(p.strip().partition("=")[::2] for p in self.headers.get("Cookie", "").split(";"))
            if not same(jar.get("session", ""), session()):
                return self.html(401, LOGIN)
            form = parse_qs((self.read(4096) or b"").decode("utf-8", "replace"))
            try:
                with closing(connect()) as db, db:
                    telemetry.add_snapshot(db, form.get("friend", [""])[0], form.get("label", [""])[0], form.get("pct", [""])[0], form.get("note", [""])[0])
            except ValueError:
                return self.html(400, layout("Invalid reading", '<p>Pick a reading and a percentage from 0 to 100. <a href="/explore?tab=usage">Back</a></p>'))
            return self.send(303, b"", "text/plain", [("Location", "/explore?tab=usage")])
        if path.startswith("/v1/"):
            given, friend = bearer(self.headers.get("Authorization", "")), None
            for name, token in load_tokens():  # no early exit
                if same(given, token):
                    friend = name
            if friend is None:
                self.fail("bad upload token")
                return self.send(401)
            if os.path.exists(DB) and os.path.getsize(DB) > MAX_DB:
                return self.send(507)
            raw = self.read(MAX_BODY)
            try:
                if raw is None:
                    raise ValueError("bad Content-Length")
                if self.headers.get("Content-Encoding") == "gzip":
                    raw = unzip(raw)
                with closing(connect()) as db, db:
                    telemetry.ingest(db, json.loads(raw), friend, path.rsplit("/", 1)[-1])
            except sqlite3.OperationalError:  # e.g. database locked: exporter retries later
                return self.send(503)
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError, zlib.error):
                return self.send(400)
            return self.send(200)
        raw = self.read(4096)  # /login
        key = parse_qs((raw or b"").decode("utf-8", "replace")).get("key", [""])[0]
        if not same(key, VIEW_KEY):
            self.fail("bad dashboard key")
            return self.html(401, LOGIN)
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""  # Caddy sets it
        return self.send(303, b"", "text/plain", [
            ("Location", "/"), ("Set-Cookie", f"session={session()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000{secure}")])

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path.startswith("/fonts/"):  # public on purpose (the sign-in page needs them); only names loaded from ./fonts
            data = FONT_FILES.get(u.path[7:])
            return self.send(200, data, "font/woff2", [("Cache-Control", "public, max-age=31536000, immutable")]) if data else self.send(404)
        jar = dict(p.strip().partition("=")[::2] for p in self.headers.get("Cookie", "").split(";"))
        if not same(jar.get("session", ""), session()):
            return self.html(401, LOGIN)
        with closing(connect()) as db:
            if u.path == "/explore":
                try:
                    if q.get("format", [""])[0] == "ndjson":
                        telemetry.filters(telemetry.params(q))
                        self.send_response(200)
                        for k,v in SEC_HEADERS:
                            self.send_header(k,v)
                        self.send_header("Content-Type", "application/x-ndjson")
                        self.send_header("Content-Disposition", 'attachment; filename="telemetry-all.ndjson"')
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.close_connection = True
                        for chunk in telemetry.export_all(db,q):
                            self.wfile.write(chunk)
                        return
                    if q.get("format", [""])[0] in ("json", "csv"):
                        data, ctype, filename, nxt = telemetry.export_page(db, q)
                        headers = [("Content-Disposition", f'attachment; filename="{filename}"')]
                        if nxt:
                            headers.append(("Link", f'<{nxt}>; rel="next"'))
                        return self.send(200, data, ctype, headers)
                    return self.html(200, layout("Telemetry explorer", '<div class="sheet">' + telemetry.page(db, q) + "</div>"))
                except (ValueError, OverflowError):
                    return self.html(400, layout("Invalid filters", "<p>Check the dates and page number in your filters.</p>"))
            if u.path == "/":
                rng = q.get("range", ["7d"])[0]
                return self.html(200, home(db, rng if rng in RANGES else "7d"))
            if u.path == "/friend":
                rng = q.get("range", ["all"])[0]
                body = detail(db, q.get("name", [""])[0], rng if rng in RANGES else "all")
                return self.html(200, body) if body else self.html(404, layout("Not found", '<p>No such member. <a href="/">All members</a></p>'))
        self.send(404)

    def log_message(self, *a):  # default log would print request paths
        pass


def check():
    import tempfile
    global VIEW_KEY, TOKENS_FILE
    now = str(int(time.time() * 1e9))
    dp = lambda v, **kw: {
        "asInt" if isinstance(v, int) else "asDouble": str(v) if isinstance(v, int) else v, "timeUnixNano": now,
        "attributes": [{"key": k, "value": {"stringValue": x}} for k, x in kw.items()]}
    metric = lambda name, *dps: {"name": "claude_code." + name, "sum": {"dataPoints": list(dps)}}
    wrap = lambda *metrics: {"resourceMetrics": [{"scopeMetrics": [{"metrics": list(metrics)}]}]}
    db = sqlite3.connect(":memory:")
    db.execute(SCHEMA)
    ingest(db, wrap(metric("token.usage", dp(100, type="input", model="m", **{"friend.name": "evil"}), dp(50.0, type="output", model="m")),
                    metric("cost.usage", dp(0.5, model="m")), metric("lines_of_code.count", dp(9))), "rahul")
    ingest(db, wrap(metric("token.usage", dp(7, type="input"))), "asha")
    db.execute("INSERT INTO points VALUES(?,?,?,?,?,?)", (int(time.time()), "<b>x", "session.count", None, None, 1.0))
    got = dict(db.execute("SELECT friend, SUM(value) FROM points WHERE metric='token.usage' GROUP BY friend"))
    assert got == {"rahul": 150.0, "asha": 7.0}, got  # the name comes from the token, not the payload
    assert db.execute("SELECT COUNT(*) FROM points").fetchone()[0] == 6  # all numeric sum metrics retained

    out = home(db)  # lanes are ranked and escaped
    assert out.index("name=rahul") < out.index("name=asha")
    assert "&lt;b&gt;x" in out and "<b>x" not in out and 'class="bib"' in out and "When people work" in out and "IST" in out and "data-count=" in out
    db.execute("INSERT INTO points VALUES(?,?,?,?,?,?)", (int(time.time()) - 20 * 86400, "oldie", "token.usage", "input", "m", 10000.0))
    assert home(db, "all").index("name=oldie") < home(db, "all").index("name=rahul")  # range re-ranks
    assert home(db, "today").index("name=rahul") < home(db, "today").index("name=oldie")
    empty = sqlite3.connect(":memory:")
    empty.execute(SCHEMA)
    assert "No one on the track yet" in home(empty)

    d = detail(db, "rahul")
    assert d.count('class="day-button"') == 30 + 24 and "Hourly usage" in d and "· IST" in d
    assert "All members" in d and "$0.50" in d and "150" in d and ">m<" in d and "Rank 1 of" in d
    assert "150 total tokens" in d and "data-details=" in d and "Unavailable" in d
    assert "&lt;b&gt;x" in detail(db, "<b>x") and detail(db, "nobody") is None

    ingest(db, wrap(metric("token.usage", dp(-5, type="input"), dp(float("nan"), type="input"), dp(float("inf"), type="input"),
                           dp(3, type="input", model="z" * 500))), "capcheck")  # negative/NaN/inf dropped, long model cut
    assert db.execute("SELECT MAX(LENGTH(model)), COUNT(*) FROM points WHERE friend='capcheck'").fetchone() == (64, 1)

    VIEW_KEY = "dashboard-password-123"
    assert session() == session() and VIEW_KEY not in session() and len(session()) == 64
    assert same("a", "a") and not same("a", "b") and not same("a", "") and not same("", "")
    assert bearer("Bearer t") == "t" and bearer("t") == "" and bearer("") == ""
    z = zlib.compressobj(wbits=31)
    assert unzip(z.compress(b'{"a":1}') + z.flush()) == b'{"a":1}'
    z = zlib.compressobj(wbits=31)
    try:
        unzip(z.compress(b"0" * (MAX_BODY + 1)) + z.flush())
        raise AssertionError("gzip bomb accepted")
    except ValueError:
        pass

    with tempfile.TemporaryDirectory() as tmp:  # tokens file: comments, bad names and short tokens are ignored
        TOKENS_FILE = os.path.join(tmp, "tokens.txt")
        assert load_tokens() == []
        open(TOKENS_FILE, "w").write("# c\nrahul " + "a" * 24 + "\nbad!name " + "b" * 24 + "\nshort abc\nasha " + "c" * 24 + "\n\nthree parts here\n")
        assert [n for n, _ in load_tokens()] == ["rahul", "asha"]
    FAILS.clear()  # 5 strikes block one address for the window, then it resets
    for _ in range(LIMIT):
        strike("1.2.3.4")
    assert blocked("1.2.3.4") and not blocked("5.6.7.8")
    FAILS["1.2.3.4"] = (LIMIT, time.time() - WINDOW - 1)
    assert not blocked("1.2.3.4")
    strike("1.2.3.4")
    assert FAILS["1.2.3.4"][0] == 1
    assert 'method="post"' in LOGIN and "Open dashboard" in LOGIN and short(412_000) == "412k" and short(1_900_000) == "1.9M" and dur(200) == "3h 20m"


if __name__ == "__main__":
    if "--check" in sys.argv:
        check()
        print("ok")
    elif "--add" in sys.argv:
        args = sys.argv[sys.argv.index("--add") + 1:]
        add(*args[:2]) if args else sys.exit("usage: server.py --add NAME [https://your.domain]")
    else:
        if len(VIEW_KEY) < 16:
            sys.exit("set VIEW_KEY (at least 16 characters)")
        tokens = load_tokens()
        if not tokens:
            sys.exit(f"no tokens in {TOKENS_FILE}; create one with: python3 server.py --add NAME")
        if any(t == VIEW_KEY for _, t in tokens):
            sys.exit("VIEW_KEY must differ from every upload token")
        os.umask(0o077)  # database files readable by this user only
        connect().close()
        os.chmod(DB, 0o600)
        fonts = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")
        for f in os.listdir(fonts) if os.path.isdir(fonts) else []:
            if f.endswith(".woff2"):
                FONT_FILES[f] = open(os.path.join(fonts, f), "rb").read()
        ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
