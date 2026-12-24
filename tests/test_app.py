"""L0/L2 contract tests for eval-template-app."""

from __future__ import annotations

import http.client
import json
import pathlib
import tempfile
import threading
import unittest

import app as eval_app


class TrackBAppContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = pathlib.Path(self.tmp.name)
        self.srv = eval_app.create_server(
            host="127.0.0.1",
            port=0,
            base_path="/demo-app",
            data_dir=self.data_dir,
            cookie_secure=True,
            simulate_unhealthy=False,
        )
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.admin_token = (self.data_dir / "admin.token").read_text(encoding="utf-8").strip()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            out_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, out_hdrs, raw
        finally:
            conn.close()

    def test_l0_subpath_cookie_magic_link_and_l2_export(self) -> None:
        # 1. Healthz & static resources under EVAL_BASE_PATH return 200
        st, _, raw = self._req("GET", "/demo-app/healthz")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)["wal"])
        self.assertEqual(self._req("GET", "/demo-app/static/app.css")[0], 200)
        self.assertEqual(self._req("GET", "/demo-app/static/app.js")[0], 200)

        # 2. Provision rater via admin API
        st_r, _, raw_r = self._req(
            "POST",
            "/demo-app/admin/raters",
            body={"raters": ["R01"]},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(st_r, 200)
        magic_tok = json.loads(raw_r)["raters"][0]["magic_token"]

        # 3. Magic Link cleanses URL with 303 + Path=/demo-app; HttpOnly; Secure; SameSite=Lax + Referrer-Policy: no-referrer
        st_ml, hdr_ml, _ = self._req("GET", f"/demo-app/?t={magic_tok}")
        self.assertEqual(st_ml, 303)
        self.assertEqual(hdr_ml["location"], "/demo-app/")
        self.assertEqual(hdr_ml["referrer-policy"], "no-referrer")
        sc = hdr_ml["set-cookie"]
        self.assertIn("eval_demo-app_sid=", sc)
        self.assertIn("Path=/demo-app", sc)
        self.assertIn("HttpOnly", sc)
        self.assertIn("Secure", sc)
        self.assertIn("SameSite=Lax", sc)
        sid = sc.split(";", 1)[0].split("=", 1)[1]

        # 4. Sub-route refresh returns 200; cross-project cookie returns 401
        self.assertEqual(
            self._req("GET", "/demo-app/cases/ENDO_0001", headers={"Cookie": f"eval_demo-app_sid={sid}"})[0],
            200,
        )
        self.assertEqual(
            self._req("GET", "/demo-app/api/state", headers={"Cookie": "eval_demo-survey_sid=" + sid})[0],
            401,
        )

        # 5. Submit grading & export L2 JSONL
        st_sub, _, _ = self._req(
            "POST",
            "/demo-app/api/submit",
            body={"case_id": "ENDO_0001", "preference": "slot_0", "confidence": 5, "note": "Clear JNET 2A", "duration_ms": 1500},
            headers={"Cookie": f"eval_demo-app_sid={sid}"},
        )
        self.assertEqual(st_sub, 200)

        st_exp, _, raw_exp = self._req(
            "GET",
            "/demo-app/admin/export.jsonl",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(st_exp, 200)
        rec = json.loads(raw_exp.decode("utf-8").strip())
        self.assertEqual(rec["schema_version"], "opl_eval_export.v1")
        self.assertEqual(rec["project_slug"], "demo-app")
        self.assertGreater(rec["duration_ms"], 0)


if __name__ == "__main__":
    unittest.main()
