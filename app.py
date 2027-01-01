#!/usr/bin/env python3
"""L0-compliant Track B custom clinical reader & ROI comparison web service (<25 MiB RSS, zero pip bloat).

Enforces all OPL Eval L0/L2 & subpath contracts:
1. Listens on PORT (default 8080), mounts all HTML/CSS/JS/API/redirects under EVAL_BASE_PATH (/<slug>).
2. Unauthenticated GET <EVAL_BASE_PATH>/healthz returns 200 (or 500 when SIMULATE_UNHEALTHY=1 for rollback drills).
3. Persists SQLite WAL database under /data/app.sqlite (WAL + synchronous=NORMAL + busy_timeout=5000 + FK=ON).
4. Session Cookie strictly named eval_<slug>_sid with Path=/<slug>; HttpOnly; Secure; SameSite=Lax.
5. Magic Link ?t=<token> cleanses URL via 303 See Other + Referrer-Policy: no-referrer.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import re
import secrets
import sqlite3
import threading
import time
from typing import Any
import urllib.parse

SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{2,31}$")
RESERVED_SLUGS = frozenset(
    {
        "healthz",
        "_ops",
        "_core",
        "api",
        "admin",
        "auth",
        "assets",
        "static",
        "favicon.ico",
    }
)
DEFAULT_RUBRIC_VERSION = "l0-reader-v1.0"


def validate_slug(slug: str) -> str:
    if not isinstance(slug, str) or not SLUG_RE.match(slug):
        raise ValueError(f"Invalid project slug {slug!r}: must match ^[a-z][a-z0-9-]{{2,31}}$")
    if slug in RESERVED_SLUGS or slug.startswith("_"):
        raise ValueError(f"Slug {slug!r} conflicts with reserved system prefix")
    return slug


def _normalize_origin(raw: str) -> tuple[str, str] | None:
    text = raw.strip()
    if not text:
        return None
    parts = urllib.parse.urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        netloc = host
    else:
        netloc = f"{host}:{port}"
    return scheme, netloc


def _normalize_host_header(raw: str, scheme: str) -> str | None:
    first = raw.split(",", 1)[0].strip()
    if not first:
        return None
    norm = _normalize_origin(f"{scheme}://{first}")
    return norm[1] if norm is not None else None


FAVICON_URI = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
    "%3Crect width='32' height='32' rx='8' fill='%230284c7'/%3E"
    "%3Ccircle cx='16' cy='16' r='7' stroke='%23fff' stroke-width='3' fill='none'/%3E%3C/svg%3E"
)

DEMO_CASES: list[dict[str, Any]] = [
    {
        "case_id": "ENDO_0001",
        "modality": "白光 + NBI 内镜脱敏特征卡",
        "summary": "匿名编号 ENDO_0001：横结肠 0-IIa 型浅表隆起病变（8 mm），已彻底清除四角水印与检查时间戳。",
        "arm_a": {"arm_id": "roi_detector_v2", "finding": "提示 JNET Type 2A（低级别上皮内瘤变倾向），建议冷圈套切除（CSP/EMR）。"},
        "arm_b": {"arm_id": "baseline_v1", "finding": "提示炎性增生性息肉，建议无需处理随访观察。"},
    },
    {
        "case_id": "ENDO_0002",
        "modality": "放大内镜脱敏特征卡",
        "summary": "匿名编号 ENDO_0002：直肠下段 0-IIa+IIc 病变（14 mm），中央微凹陷，已彻底去标识化。",
        "arm_a": {"arm_id": "roi_detector_v2", "finding": "提示 JNET Type 2B/3 交界区，警惕黏膜下深层浸润，建议 ESD 整块切除或超声内镜评估。"},
        "arm_b": {"arm_id": "baseline_v1", "finding": "提示普通管状腺瘤，建议活检钳分片钳除。"},
    },
]

APP_CSS = """
:root { --bg:#f8fafc; --card:#fff; --bd:#e2e8f0; --tx:#0f172a; --mut:#475569; --ac:#0284c7; --ok:#15803d; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--tx); font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif; line-height:1.6; }
.wrap { max-width:980px; margin:0 auto; padding:20px 16px 48px; }
.card { background:var(--card); border:1px solid var(--bd); border-radius:12px; padding:18px; margin-bottom:14px; }
.bar { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:16px; }
.tag { background:#e0f2fe; color:var(--ac); padding:2px 10px; border-radius:999px; font-size:0.8rem; font-weight:600; }
.cols { display:grid; grid-template-columns:repeat(auto-fit,minmax(270px,1fr)); gap:12px; margin:12px 0; }
.pane { background:#f1f5f9; border:1px solid var(--bd); border-radius:10px; padding:14px; }
.btn { background:var(--ac); color:#fff; border:none; border-radius:9px; padding:10px 16px; min-height:42px; font-weight:600; cursor:pointer; }
.btn-alt { background:#f1f5f9; color:var(--tx); border:1px solid var(--bd); }
input[type="text"], input[type="password"], textarea, select { width:100%; padding:10px; border:1px solid var(--bd); border-radius:8px; font-size:0.95rem; }
.pills { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px; }
.pill { padding:6px 12px; border-radius:8px; border:1px solid var(--bd); background:#fff; cursor:pointer; }
.pill.active { background:var(--ac); color:#fff; border-color:var(--ac); }
.pill.done { background:#dcfce7; color:var(--ok); border-color:#86efac; }
""".strip()

APP_JS = """
(function () {
  "use strict";
  const bootEl = document.getElementById("app-boot");
  if (!bootEl) return;
  const CFG = JSON.parse(bootEl.textContent);
  const BASE = CFG.base_path;
  const LS_KEY = "eval:" + CFG.slug + ":draft";
  let CSRF_TOKEN = CFG.csrf_token || "";

  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const code = (document.getElementById("code-in").value || "").trim();
      const res = await fetch(BASE + "/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ short_code: code })
      });
      if (res.ok) {
        window.location.href = BASE + "/";
      } else {
        document.getElementById("err-box").textContent = "口令无效，请核对后重试。";
      }
    });
    return;
  }

  const root = document.getElementById("reader-root");
  if (!root) return;

  let STATE = null;
  let idx = 0;
  let t0 = Date.now();

  const outBtn = document.getElementById("logout-btn");
  if (outBtn) {
    outBtn.addEventListener("click", async function () {
      await fetch(BASE + "/auth/logout", {
        method: "POST",
        headers: { "X-CSRF-Token": CSRF_TOKEN },
        credentials: "same-origin"
      });
      window.location.href = BASE + "/";
    });
  }

  function esc(s) {
    const d = document.createElement("div");
    d.textContent = s == null ? "" : String(s);
    return d.innerHTML;
  }

  function render() {
    const c = STATE.cases[idx];
    t0 = Date.now();
    const saved = c.saved || {};
    const pills = STATE.cases.map(function (it, i) {
      const cls = "pill" + (it.saved ? " done" : "") + (i === idx ? " active" : "");
      return '<button type="button" class="' + cls + '" data-i="' + i + '">' + esc(it.case_id) + (it.saved ? " ✓" : "") + "</button>";
    }).join("");

    root.innerHTML =
      '<div class="card"><div class="pills">' + pills + '</div><div style="font-size:0.9rem;color:#475569">已完成 ' +
      STATE.cases.filter(function (x) { return !!x.saved; }).length + " / " + STATE.cases.length + "</div></div>" +
      '<div class="card"><h2>' + esc(c.case_id) + ' · <span class="tag">' + esc(c.modality) + "</span></h2>" +
      "<p>" + esc(c.summary) + '</p><div class="cols">' +
      c.arms.map(function (a) {
        return '<div class="pane"><strong>' + esc(a.label) + "</strong><p>" + esc(a.finding) + "</p></div>";
      }).join("") +
      "</div></div>" +
      '<form id="grade-form" class="card">' +
      '<div style="margin-bottom:12px"><label><strong>1. 病灶分级与处置建议更准确的一方：</strong></label>' +
      '<select id="pref-sel" required><option value="">请选择...</option>' +
      '<option value="slot_0"' + (saved.preference_slot === "slot_0" ? " selected" : "") + '>候选读片提示 A 更优</option>' +
      '<option value="slot_1"' + (saved.preference_slot === "slot_1" ? " selected" : "") + '>候选读片提示 B 更优</option>' +
      '<option value="tie"' + (saved.preference_slot === "tie" ? " selected" : "") + '>平局 (Tie)</option></select></div>' +
      '<div style="margin-bottom:12px"><label><strong>2. 辅助诊断信心评分 (1-5)：</strong></label>' +
      '<select id="conf-sel" required>' +
      [1,2,3,4,5].map(function (n) { return '<option value="' + n + '"' + (Number(saved.confidence || 5) === n ? " selected" : "") + ">" + n + " 分</option>"; }).join("") +
      "</select></div>" +
      '<div style="margin-bottom:12px"><label><strong>3. 读片复核意见：</strong></label>' +
      '<textarea id="note-in" required placeholder="输入内镜特征判断依据...">' + esc(saved.note || "") + "</textarea></div>" +
      '<button type="submit" class="btn">提交本例读片结果</button><span id="save-tip" style="margin-left:12px;color:#15803d"></span></form>';

    root.querySelectorAll("[data-i]").forEach(function (b) {
      b.addEventListener("click", function () {
        idx = parseInt(b.getAttribute("data-i"), 10);
        render();
      });
    });

    document.getElementById("grade-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const body = {
        case_id: c.case_id,
        preference: document.getElementById("pref-sel").value,
        confidence: parseInt(document.getElementById("conf-sel").value, 10),
        note: document.getElementById("note-in").value,
        duration_ms: Math.max(60, Date.now() - t0)
      };
      const res = await fetch(BASE + "/api/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF_TOKEN },
        credentials: "same-origin",
        body: JSON.stringify(body)
      });
      if (res.ok) {
        try { window.localStorage.removeItem(LS_KEY); } catch (_) {}
        await load();
      }
    });
  }

  async function load() {
    const res = await fetch(BASE + "/api/state", { credentials: "same-origin" });
    if (!res.ok) { window.location.reload(); return; }
    STATE = await res.json();
    if (STATE.csrf_token) { CSRF_TOKEN = STATE.csrf_token; }
    if (CFG.initial_case_id) {
      const found = STATE.cases.findIndex(function (x) { return x.case_id === CFG.initial_case_id; });
      if (found >= 0) { idx = found; CFG.initial_case_id = null; render(); return; }
    }
    const next = STATE.cases.findIndex(function (x) { return !x.saved; });
    idx = next >= 0 ? next : 0;
    render();
  }

  load();
})();
""".strip()


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _utc_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AppStore:
    """Thread-safe SQLite WAL persistence under /data/app.sqlite."""

    def __init__(self, db_path: pathlib.Path, slug: str, rubric_version: str = DEFAULT_RUBRIC_VERSION) -> None:
        self.db_path = db_path
        self.slug = slug
        self.rubric_version = rubric_version.strip() or DEFAULT_RUBRIC_VERSION
        self._local = threading.local()
        self._init_db()

    def _configure(self, conn: sqlite3.Connection) -> None:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        try:
            self._configure(conn)
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS raters (
                    rater_anon_id TEXT PRIMARY KEY,
                    token_sha256 TEXT NOT NULL UNIQUE,
                    short_code TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    sid_sha256 TEXT PRIMARY KEY,
                    rater_anon_id TEXT NOT NULL REFERENCES raters(rater_anon_id) ON DELETE CASCADE,
                    expires_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS submissions (
                    rater_anon_id TEXT NOT NULL REFERENCES raters(rater_anon_id) ON DELETE CASCADE,
                    case_id TEXT NOT NULL,
                    arm_order_json TEXT NOT NULL,
                    responses_json TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL CHECK(duration_ms > 0),
                    submitted_at TEXT NOT NULL,
                    PRIMARY KEY (rater_anon_id, case_id)
                );
                """
            )
            self._configure(conn)
            conn.execute("BEGIN IMMEDIATE;")
            if conn.execute("SELECT v FROM meta WHERE k='salt'").fetchone() is None:
                conn.execute("INSERT INTO meta(k, v) VALUES ('salt', ?)", (secrets.token_hex(32),))
            conn.execute("COMMIT;")
        finally:
            conn.close()

    def _conn(self) -> sqlite3.Connection:
        c: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
            self._configure(c)
            self._local.conn = c
        return c

    def check_wal(self) -> bool:
        mode = str(self._conn().execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        return mode == "wal"

    def salt(self) -> str:
        return str(self._conn().execute("SELECT v FROM meta WHERE k='salt'").fetchone()[0])

    def upsert_raters(self, rater_ids: list[str]) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE;")
        try:
            for rid in rater_ids:
                clean = rid.strip()
                if not clean:
                    continue
                tok = secrets.token_urlsafe(24)
                tok_hash = _sha256(tok)
                code = f"{clean}-{secrets.token_hex(3).upper()}"
                existing = conn.execute(
                    "SELECT token_sha256, short_code FROM raters WHERE rater_anon_id=?",
                    (clean,),
                ).fetchone()
                conn.execute(
                    """
                    INSERT INTO raters(rater_anon_id, token_sha256, short_code, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(rater_anon_id) DO UPDATE SET token_sha256=excluded.token_sha256, short_code=excluded.short_code
                    """,
                    (clean, tok_hash, code, _utc_iso()),
                )
                if existing is not None and (
                    str(existing["token_sha256"]) != tok_hash or str(existing["short_code"]) != code
                ):
                    conn.execute("DELETE FROM sessions WHERE rater_anon_id=?", (clean,))
                out.append({"rater_anon_id": clean, "magic_token": tok, "short_code": code})
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        return out

    def login_token(self, raw_token: str) -> tuple[str, str] | None:
        if not raw_token:
            return None
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE;")
        try:
            row = conn.execute("SELECT rater_anon_id FROM raters WHERE token_sha256=?", (_sha256(raw_token),)).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                return None
            sid = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO sessions(sid_sha256, rater_anon_id, expires_ms) VALUES (?, ?, ?)",
                (_sha256(sid), str(row[0]), int(time.time() * 1000) + 14 * 86400 * 1000),
            )
            conn.execute("COMMIT;")
            return sid, str(row[0])
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    def login_code(self, code: str) -> tuple[str, str] | None:
        if not code:
            return None
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE;")
        try:
            row = conn.execute("SELECT rater_anon_id FROM raters WHERE short_code=?", (code.strip(),)).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                return None
            sid = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO sessions(sid_sha256, rater_anon_id, expires_ms) VALUES (?, ?, ?)",
                (_sha256(sid), str(row[0]), int(time.time() * 1000) + 14 * 86400 * 1000),
            )
            conn.execute("COMMIT;")
            return sid, str(row[0])
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    def verify_sid(self, raw_sid: str | None) -> str | None:
        if not raw_sid:
            return None
        row = self._conn().execute(
            """
            SELECT s.rater_anon_id
              FROM sessions s
              JOIN raters r ON r.rater_anon_id = s.rater_anon_id
             WHERE s.sid_sha256=? AND s.expires_ms>?
            """,
            (_sha256(raw_sid), int(time.time() * 1000)),
        ).fetchone()
        return str(row[0]) if row else None

    def csrf_token_for_sid(self, raw_sid: str) -> str:
        return hmac.new(
            self.salt().encode("utf-8"),
            f"csrf:{_sha256(raw_sid)}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def logout_sid(self, raw_sid: str | None) -> None:
        if not raw_sid:
            return
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("DELETE FROM sessions WHERE sid_sha256=?", (_sha256(raw_sid),))
        conn.execute("COMMIT;")

    def arm_order(self, case_obj: dict[str, Any], rater_id: str) -> list[dict[str, str]]:
        arms = [case_obj["arm_a"], case_obj["arm_b"]]
        dig = hmac.new(self.salt().encode("utf-8"), f"{case_obj['case_id']}:{rater_id}".encode("utf-8"), hashlib.sha256).digest()
        if dig[0] & 1:
            arms = [arms[1], arms[0]]
        return arms

    def save_submission(
        self,
        *,
        rater_id: str,
        case_obj: dict[str, Any],
        pref_slot: str,
        confidence: int,
        note: str,
        duration_ms: int,
    ) -> dict[str, Any]:
        ordered = self.arm_order(case_obj, rater_id)
        arm_ids = [a["arm_id"] for a in ordered]
        if pref_slot == "slot_0":
            pref_val = arm_ids[0]
        elif pref_slot == "slot_1":
            pref_val = arm_ids[1]
        elif pref_slot == "tie":
            pref_val = "tie"
        else:
            raise ValueError("Invalid preference")
        if not (1 <= int(confidence) <= 5) or not note.strip():
            raise ValueError("Invalid confidence or empty note")

        if isinstance(duration_ms, bool) or not isinstance(duration_ms, int) or duration_ms <= 0:
            raise ValueError("duration_ms must be a positive integer")
        eff_dur = duration_ms
        ts = _utc_iso()
        responses = {"preference": pref_val, "confidence": int(confidence), "note": note.strip()}

        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                INSERT INTO submissions(rater_anon_id, case_id, arm_order_json, responses_json, duration_ms, submitted_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(rater_anon_id, case_id) DO UPDATE SET
                    arm_order_json=excluded.arm_order_json,
                    responses_json=excluded.responses_json,
                    duration_ms=MAX(submissions.duration_ms, excluded.duration_ms),
                    submitted_at=excluded.submitted_at
                """,
                (rater_id, case_obj["case_id"], json.dumps(arm_ids), json.dumps(responses, ensure_ascii=False), eff_dur, ts),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        return {"ok": True, "case_id": case_obj["case_id"], "duration_ms": eff_dur, "submitted_at": ts}

    def list_saved(self, rater_id: str) -> dict[str, dict[str, Any]]:
        rows = self._conn().execute(
            "SELECT case_id, arm_order_json, responses_json, duration_ms FROM submissions WHERE rater_anon_id=?",
            (rater_id,),
        ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            arm_ids = json.loads(str(r["arm_order_json"]))
            resp = json.loads(str(r["responses_json"]))
            pref = resp.get("preference")
            slot = "tie" if pref == "tie" else (f"slot_{arm_ids.index(pref)}" if pref in arm_ids else "")
            out[str(r["case_id"])] = {
                "preference_slot": slot,
                "confidence": resp.get("confidence", 5),
                "note": resp.get("note", ""),
                "duration_ms": int(r["duration_ms"]),
            }
        return out

    def export_l2(self) -> list[dict[str, Any]]:
        rows = self._conn().execute(
            "SELECT case_id, rater_anon_id, arm_order_json, responses_json, duration_ms, submitted_at FROM submissions ORDER BY case_id, rater_anon_id"
        ).fetchall()
        return [
            {
                "schema_version": "opl_eval_export.v1",
                "project_slug": self.slug,
                "rubric_version": self.rubric_version,
                "case_id": str(r["case_id"]),
                "rater_anon_id": str(r["rater_anon_id"]),
                "arm_order": json.loads(str(r["arm_order_json"])),
                "responses": json.loads(str(r["responses_json"])),
                "duration_ms": int(r["duration_ms"]),
                "submitted_at": str(r["submitted_at"]),
            }
            for r in rows
        ]


def render_html_shell(
    base_path: str,
    slug: str,
    title: str,
    body: str,
    initial_case_id: str | None = None,
    csrf_token: str | None = None,
) -> bytes:
    cfg: dict[str, Any] = {"base_path": base_path, "slug": slug}
    if initial_case_id:
        cfg["initial_case_id"] = initial_case_id
    if csrf_token:
        cfg["csrf_token"] = csrf_token
    doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>{html.escape(title)}</title>
  <link rel="icon" href="{FAVICON_URI}">
  <link rel="stylesheet" href="{html.escape(base_path)}/static/app.css">
</head>
<body>
  <div class="wrap">{body}</div>
  <script id="app-boot" type="application/json">{json.dumps(cfg, ensure_ascii=False)}</script>
  <script src="{html.escape(base_path)}/static/app.js" defer></script>
</body>
</html>"""
    return doc.encode("utf-8")


def create_server(
    *,
    host: str = "0.0.0.0",
    port: int = 8080,
    base_path: str = "/demo-app",
    data_dir: pathlib.Path = pathlib.Path("/data"),
    cookie_secure: bool = True,
    simulate_unhealthy: bool = False,
    rubric_version: str | None = None,
    public_origin: str | None = None,
) -> ThreadingHTTPServer:
    slug = validate_slug(base_path.strip("/"))
    norm_base = f"/{slug}"
    cookie_name = f"eval_{slug}_sid"
    eff_rubric_version = (
        (rubric_version if rubric_version is not None else os.environ.get("EVAL_RUBRIC_VERSION", "")).strip()
        or DEFAULT_RUBRIC_VERSION
    )
    raw_origin = (public_origin if public_origin is not None else os.environ.get("EVAL_PUBLIC_ORIGIN", "")).strip()
    eff_origin = _normalize_origin(raw_origin) if raw_origin else None
    if raw_origin and eff_origin is None:
        raise ValueError(f"Invalid public_origin {raw_origin!r}")
    store = AppStore(data_dir / "app.sqlite", slug, rubric_version=eff_rubric_version)
    admin_tok_path = data_dir / "admin.token"
    if not admin_tok_path.is_file():
        data_dir.mkdir(parents=True, exist_ok=True)
        admin_tok_path.write_text(secrets.token_hex(24) + "\n", encoding="utf-8")
        try:
            os.chmod(admin_tok_path, 0o600)
        except OSError:
            pass

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _cookie_sid(self) -> str | None:
            raw = self.headers.get("Cookie", "")
            if not raw:
                return None
            jar = SimpleCookie()
            try:
                jar.load(raw)
            except Exception:
                return None
            morsel = jar.get(cookie_name)
            return morsel.value if morsel else None

        def _admin_ok(self) -> bool:
            expected = admin_tok_path.read_text(encoding="utf-8").strip()
            hdr = self.headers.get("Authorization", "")
            if hdr.lower().startswith("bearer "):
                cand = hdr[7:].strip()
                return bool(cand and expected and hmac.compare_digest(cand, expected))
            return False

        def _send(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _check_same_origin(self) -> bool:
            sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sfs and sfs not in ("same-origin", "none"):
                return False
            origin_hdr = (self.headers.get("Origin") or "").strip()
            if not origin_hdr:
                return True
            parsed_origin = _normalize_origin(origin_hdr)
            if parsed_origin is None:
                return False
            if eff_origin is not None:
                return parsed_origin == eff_origin
            fwd_proto = (self.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
            if fwd_proto and parsed_origin[0] != fwd_proto:
                return False
            req_host_hdr = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
            expected_netloc = _normalize_host_header(req_host_hdr, parsed_origin[0])
            return bool(expected_netloc and parsed_origin[1] == expected_netloc)

        def _check_csrf(self, raw_sid: str) -> bool:
            if not self._check_same_origin():
                return False
            cand = (self.headers.get("X-CSRF-Token") or "").strip()
            if not cand:
                return False
            expected = store.csrf_token_for_sid(raw_sid)
            return hmac.compare_digest(cand, expected)

        def _cookie_header(self, sid_val: str, max_age: int = 14 * 86400) -> str:
            parts = [
                f"{cookie_name}={sid_val}",
                f"Path={norm_base}",
                f"Max-Age={max_age}",
                "HttpOnly",
                "SameSite=Lax",
            ]
            if cookie_secure:
                parts.append("Secure")
            return "; ".join(parts)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == f"{norm_base}/healthz":
                if simulate_unhealthy:
                    self._send(500, b'{"ok":false,"error":"simulated_unhealthy"}\n', "application/json; charset=utf-8")
                    return
                ok = store.check_wal()
                self._send(
                    200 if ok else 500,
                    json.dumps({"ok": ok, "slug": slug, "track": "app", "wal": ok}).encode("utf-8") + b"\n",
                    "application/json; charset=utf-8",
                )
                return

            if path == norm_base:
                qs = f"?{parsed.query}" if parsed.query else ""
                self._send(308, b"", "text/plain", {"Location": f"{norm_base}/{qs}"})
                return

            if path == f"{norm_base}/static/app.css":
                self._send(200, APP_CSS.encode("utf-8"), "text/css; charset=utf-8", {"Cache-Control": "public, max-age=300"})
                return

            if path == f"{norm_base}/static/app.js":
                self._send(200, APP_JS.encode("utf-8"), "application/javascript; charset=utf-8", {"Cache-Control": "public, max-age=300"})
                return

            if path == f"{norm_base}/" or path.startswith(f"{norm_base}/cases/"):
                qs_map = urllib.parse.parse_qs(parsed.query)
                if "t" in qs_map:
                    tok = (qs_map["t"] or [""])[0]
                    res = store.login_token(tok)
                    if res is None:
                        self._send(401, b"Invalid magic link token\n", "text/plain; charset=utf-8", {"Cache-Control": "no-store"})
                        return
                    sid, _ = res
                    self._send(
                        303,
                        b"",
                        "text/plain; charset=utf-8",
                        {
                            "Location": f"{norm_base}/",
                            "Set-Cookie": self._cookie_header(sid),
                            "Cache-Control": "no-store",
                        },
                    )
                    return

                init_case: str | None = None
                if path.startswith(f"{norm_base}/cases/"):
                    init_case = path[len(f"{norm_base}/cases/") :].strip("/")
                    if not any(c["case_id"] == init_case for c in DEMO_CASES):
                        self._send(404, b"Unknown case\n", "text/plain; charset=utf-8")
                        return

                raw_sid = self._cookie_sid()
                rater_id = store.verify_sid(raw_sid)
                if rater_id is None:
                    login_html = (
                        f'<div class="bar"><strong>多模态临床读片盲评 ({html.escape(slug)})</strong><span class="tag">Track B · L0</span></div>'
                        '<form id="login-form" class="card"><h1>专家读片登录</h1>'
                        '<p style="color:#475569">请使用专属 Magic Link 访问，或输入项目读片短口令：</p>'
                        '<div style="margin:12px 0"><input id="code-in" type="password" placeholder="短口令"></div>'
                        '<button type="submit" class="btn">进入读片工作台</button>'
                        '<div id="err-box" style="color:#b91c1c;margin-top:10px"></div></form>'
                    )
                    self._send(
                        200,
                        render_html_shell(norm_base, slug, f"{slug} · 专家读片登录", login_html),
                        "text/html; charset=utf-8",
                        {"Cache-Control": "no-store"},
                    )
                    return

                ws_html = (
                    f'<div class="bar"><div><strong>多模态临床读片工作台</strong> <span class="tag">专家 {html.escape(rater_id)}</span></div>'
                    '<button id="logout-btn" type="button" class="btn btn-alt">退出登录</button></div>'
                    '<main id="reader-root"><div class="card">加载读片序列中...</div></main>'
                )
                self._send(
                    200,
                    render_html_shell(
                        norm_base,
                        slug,
                        f"{slug} · 读片工作台",
                        ws_html,
                        initial_case_id=init_case,
                        csrf_token=store.csrf_token_for_sid(raw_sid or ""),
                    ),
                    "text/html; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
                return

            if path == f"{norm_base}/api/state":
                raw_sid = self._cookie_sid()
                rater_id = store.verify_sid(raw_sid)
                if rater_id is None:
                    self._send(401, b'{"ok":false,"error":"unauthorized"}\n', "application/json; charset=utf-8")
                    return
                saved = store.list_saved(rater_id)
                cases_payload = []
                for c in DEMO_CASES:
                    ordered = store.arm_order(c, rater_id)
                    cases_payload.append(
                        {
                            "case_id": c["case_id"],
                            "modality": c["modality"],
                            "summary": c["summary"],
                            "arms": [
                                {"slot_id": "slot_0", "label": "候选读片提示 A", "finding": ordered[0]["finding"]},
                                {"slot_id": "slot_1", "label": "候选读片提示 B", "finding": ordered[1]["finding"]},
                            ],
                            "saved": saved.get(c["case_id"]),
                        }
                    )
                self._send(
                    200,
                    json.dumps(
                        {
                            "ok": True,
                            "slug": slug,
                            "rater_anon_id": rater_id,
                            "csrf_token": store.csrf_token_for_sid(raw_sid or ""),
                            "cases": cases_payload,
                        },
                        ensure_ascii=False,
                    ).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
                return

            if path == f"{norm_base}/admin/export.jsonl":
                if not self._admin_ok():
                    self._send(403, b'{"ok":false,"error":"forbidden"}\n', "application/json; charset=utf-8")
                    return
                recs = store.export_l2()
                body_b = ("\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in recs) + ("\n" if recs else "")).encode("utf-8")
                self._send(200, body_b, "application/x-ndjson; charset=utf-8", {"Cache-Control": "no-store"})
                return

            self._send(404, b'{"ok":false,"error":"not_found"}\n', "application/json; charset=utf-8")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            cl = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(cl) if 0 < cl <= 1024 * 1024 else b"{}"

            if path == f"{norm_base}/auth/login":
                if not self._check_same_origin():
                    self._send(403, b'{"ok":false,"error":"csrf_origin_rejected"}\n', "application/json; charset=utf-8")
                    return
                try:
                    obj = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    self._send(400, b'{"ok":false}\n', "application/json; charset=utf-8")
                    return
                res = store.login_code(str(obj.get("short_code") or ""))
                if res is None:
                    self._send(401, b'{"ok":false,"error":"invalid_code"}\n', "application/json; charset=utf-8")
                    return
                sid, rid = res
                self._send(
                    200,
                    json.dumps({"ok": True, "rater_anon_id": rid, "csrf_token": store.csrf_token_for_sid(sid)}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Set-Cookie": self._cookie_header(sid), "Cache-Control": "no-store"},
                )
                return

            if path == f"{norm_base}/auth/logout":
                raw_sid = self._cookie_sid()
                if not self._check_same_origin():
                    self._send(403, b'{"ok":false,"error":"csrf_origin_rejected"}\n', "application/json; charset=utf-8")
                    return
                if store.verify_sid(raw_sid) is not None and not self._check_csrf(raw_sid or ""):
                    self._send(403, b'{"ok":false,"error":"csrf_token_invalid"}\n', "application/json; charset=utf-8")
                    return
                store.logout_sid(raw_sid)
                self._send(
                    200,
                    b'{"ok":true}\n',
                    "application/json; charset=utf-8",
                    {"Set-Cookie": self._cookie_header("", max_age=0)},
                )
                return

            if path == f"{norm_base}/api/submit":
                raw_sid = self._cookie_sid()
                rater_id = store.verify_sid(raw_sid)
                if rater_id is None:
                    self._send(401, b'{"ok":false,"error":"unauthorized"}\n', "application/json; charset=utf-8")
                    return
                if not self._check_csrf(raw_sid or ""):
                    self._send(403, b'{"ok":false,"error":"csrf_rejected"}\n', "application/json; charset=utf-8")
                    return
                try:
                    obj = json.loads(raw_body.decode("utf-8"))
                    cid = str(obj.get("case_id") or "")
                    case_obj = next((c for c in DEMO_CASES if c["case_id"] == cid), None)
                    if case_obj is None:
                        self._send(404, b'{"ok":false,"error":"unknown_case"}\n', "application/json; charset=utf-8")
                        return
                    raw_dur = obj.get("duration_ms")
                    if isinstance(raw_dur, bool) or not isinstance(raw_dur, int):
                        raise ValueError("duration_ms must be a positive integer")
                    saved = store.save_submission(
                        rater_id=rater_id,
                        case_obj=case_obj,
                        pref_slot=str(obj.get("preference") or ""),
                        confidence=int(obj.get("confidence", 0)),
                        note=str(obj.get("note") or ""),
                        duration_ms=raw_dur,
                    )
                except Exception as exc:
                    self._send(422, json.dumps({"ok": False, "detail": str(exc)}).encode("utf-8"), "application/json; charset=utf-8")
                    return
                self._send(200, json.dumps(saved).encode("utf-8"), "application/json; charset=utf-8")
                return

            if path == f"{norm_base}/admin/raters":
                if not self._admin_ok():
                    self._send(403, b'{"ok":false,"error":"forbidden"}\n', "application/json; charset=utf-8")
                    return
                obj = json.loads(raw_body.decode("utf-8"))
                issued = store.upsert_raters(list(obj.get("raters") or []))
                self._send(200, json.dumps({"ok": True, "raters": issued}).encode("utf-8"), "application/json; charset=utf-8")
                return

            self._send(404, b'{"ok":false,"error":"not_found"}\n', "application/json; charset=utf-8")

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    srv.store = store  # type: ignore[attr-defined]
    return srv


def main() -> int:
    port = int(os.environ.get("PORT", "8080"))
    env_slug = os.environ.get("EVAL_SLUG", "").strip()
    env_base = os.environ.get("EVAL_BASE_PATH", "").strip()
    if env_base:
        base_slug = validate_slug(env_base.strip("/"))
        if env_slug and validate_slug(env_slug) != base_slug:
            raise ValueError(f"EVAL_SLUG {env_slug!r} does not match EVAL_BASE_PATH {env_base!r}")
        base_path = f"/{base_slug}"
    elif env_slug:
        base_path = f"/{validate_slug(env_slug)}"
    else:
        base_path = "/demo-app"
    data_dir = pathlib.Path(os.environ.get("EVAL_DATA_DIR", "/data"))
    secure = os.environ.get("EVAL_COOKIE_SECURE", "1").strip().lower() not in ("0", "false", "no")
    unhealthy = os.environ.get("SIMULATE_UNHEALTHY", "0").strip() == "1"
    rubric_version = os.environ.get("EVAL_RUBRIC_VERSION")
    public_origin = os.environ.get("EVAL_PUBLIC_ORIGIN")
    srv = create_server(
        host="0.0.0.0",
        port=port,
        base_path=base_path,
        data_dir=data_dir,
        cookie_secure=secure,
        simulate_unhealthy=unhealthy,
        rubric_version=rubric_version,
        public_origin=public_origin,
    )
    print(json.dumps({"ok": True, "base_path": base_path, "port": port, "simulate_unhealthy": unhealthy}), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
