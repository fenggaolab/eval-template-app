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
        st_page, _, raw_page = self._req("GET", "/demo-app/cases/ENDO_0001", headers={"Cookie": f"eval_demo-app_sid={sid}"})
        self.assertEqual(st_page, 200)
        self.assertIn(b"csrf_token", raw_page)
        st_state, _, raw_state = self._req("GET", "/demo-app/api/state", headers={"Cookie": f"eval_demo-app_sid={sid}"})
        self.assertEqual(st_state, 200)
        csrf_tok = json.loads(raw_state)["csrf_token"]
        self.assertTrue(csrf_tok)
        self.assertEqual(
            self._req("GET", "/demo-app/api/state", headers={"Cookie": "eval_demo-survey_sid=" + sid})[0],
            401,
        )

        # 5. CSRF / Same-Origin guards reject missing/wrong token and foreign Origin / cross-site Sec-Fetch-Site
        submit_body = {"case_id": "ENDO_0001", "preference": "slot_0", "confidence": 5, "note": "Clear JNET 2A", "duration_ms": 1500}
        self.assertEqual(
            self._req("POST", "/demo-app/api/submit", body=submit_body, headers={"Cookie": f"eval_demo-app_sid={sid}"})[0],
            403,
        )
        self.assertEqual(
            self._req(
                "POST",
                "/demo-app/api/submit",
                body=submit_body,
                headers={"Cookie": f"eval_demo-app_sid={sid}", "X-CSRF-Token": "wrong"},
            )[0],
            403,
        )
        self.assertEqual(
            self._req(
                "POST",
                "/demo-app/api/submit",
                body=submit_body,
                headers={
                    "Cookie": f"eval_demo-app_sid={sid}",
                    "X-CSRF-Token": csrf_tok,
                    "Origin": "https://evil.example",
                },
            )[0],
            403,
        )
        self.assertEqual(
            self._req(
                "POST",
                "/demo-app/api/submit",
                body=submit_body,
                headers={
                    "Cookie": f"eval_demo-app_sid={sid}",
                    "X-CSRF-Token": csrf_tok,
                    "Sec-Fetch-Site": "cross-site",
                },
            )[0],
            403,
        )
        self.assertEqual(
            self._req(
                "POST",
                "/demo-app/auth/logout",
                headers={"Cookie": f"eval_demo-app_sid={sid}"},
            )[0],
            403,
        )
        self.assertEqual(
            self._req(
                "POST",
                "/demo-app/auth/login",
                body={"short_code": "invalid"},
                headers={"Origin": "https://evil.example"},
            )[0],
            403,
        )

        # 6. Reject non-positive or non-integer duration_ms with HTTP 422
        for bad_dur in (0, -5000, True, "100", None):
            bad_body = dict(submit_body)
            bad_body["duration_ms"] = bad_dur
            st_bad, _, _ = self._req(
                "POST",
                "/demo-app/api/submit",
                body=bad_body,
                headers={"Cookie": f"eval_demo-app_sid={sid}", "X-CSRF-Token": csrf_tok},
            )
            self.assertEqual(st_bad, 422, f"expected 422 for duration_ms={bad_dur!r}")

        # 7. Submit grading & export L2 JSONL (matching same-origin Host header accepted)
        st_sub, _, _ = self._req(
            "POST",
            "/demo-app/api/submit",
            body=submit_body,
            headers={
                "Cookie": f"eval_demo-app_sid={sid}",
                "X-CSRF-Token": csrf_tok,
                "Origin": f"http://127.0.0.1:{self.port}",
                "Sec-Fetch-Site": "same-origin",
            },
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
        self.assertEqual(rec["rubric_version"], "l0-reader-v1.0")
        self.assertEqual(rec["duration_ms"], 1500)

    def test_rotation_revokes_old_session_and_slug_and_rubric_version(self) -> None:
        # Invalid slugs rejected in create_server()
        for bad_slug in ("/demo_app", "/A-bad", "/ab", "/admin", "/_internal", "/a/b"):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad_slug!r}"):
                eval_app.create_server(host="127.0.0.1", port=0, base_path=bad_slug, data_dir=self.data_dir)

        # Provision R01 and R02, establish sessions for both
        st_r, _, raw_r = self._req(
            "POST",
            "/demo-app/admin/raters",
            body={"raters": ["R01", "R02"]},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(st_r, 200)
        raters = {item["rater_anon_id"]: item for item in json.loads(raw_r)["raters"]}

        _, hdr1, _ = self._req("GET", f"/demo-app/?t={raters['R01']['magic_token']}")
        sid1 = hdr1["set-cookie"].split(";", 1)[0].split("=", 1)[1]
        _, hdr2, _ = self._req("GET", f"/demo-app/?t={raters['R02']['magic_token']}")
        sid2 = hdr2["set-cookie"].split(";", 1)[0].split("=", 1)[1]

        self.assertEqual(self._req("GET", "/demo-app/api/state", headers={"Cookie": f"eval_demo-app_sid={sid1}"})[0], 200)
        self.assertEqual(self._req("GET", "/demo-app/api/state", headers={"Cookie": f"eval_demo-app_sid={sid2}"})[0], 200)

        # Rotate only R01; R01 old session must return 401 while R02 remains valid
        st_rot, _, raw_rot = self._req(
            "POST",
            "/demo-app/admin/raters",
            body={"raters": ["R01"]},
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(st_rot, 200)
        new_tok1 = json.loads(raw_rot)["raters"][0]["magic_token"]
        self.assertEqual(self._req("GET", "/demo-app/api/state", headers={"Cookie": f"eval_demo-app_sid={sid1}"})[0], 401)
        self.assertEqual(self._req("GET", "/demo-app/api/state", headers={"Cookie": f"eval_demo-app_sid={sid2}"})[0], 200)

        # New magic link works for R01
        st_new, hdr_new, _ = self._req("GET", f"/demo-app/?t={new_tok1}")
        self.assertEqual(st_new, 303)
        sid1_new = hdr_new["set-cookie"].split(";", 1)[0].split("=", 1)[1]
        self.assertEqual(self._req("GET", "/demo-app/api/state", headers={"Cookie": f"eval_demo-app_sid={sid1_new}"})[0], 200)

        # Custom rubric_version & explicit public_origin honored
        with tempfile.TemporaryDirectory() as tmp2:
            srv2 = eval_app.create_server(
                host="127.0.0.1",
                port=0,
                base_path="/demo-app",
                data_dir=pathlib.Path(tmp2),
                cookie_secure=True,
                rubric_version="custom-v2.1",
                public_origin="https://eval.example.org",
            )
            t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
            t2.start()
            try:
                p2 = srv2.server_address[1]
                adm2 = (pathlib.Path(tmp2) / "admin.token").read_text(encoding="utf-8").strip()

                def req2(method: str, path: str, body: dict | None = None, headers: dict[str, str] | None = None):
                    c = http.client.HTTPConnection("127.0.0.1", p2, timeout=5)
                    try:
                        h = dict(headers or {})
                        pl = json.dumps(body).encode("utf-8") if body is not None else None
                        if pl is not None:
                            h["Content-Type"] = "application/json"
                        c.request(method, path, body=pl, headers=h)
                        r = c.getresponse()
                        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
                    finally:
                        c.close()

                _, _, r_raw = req2("POST", "/demo-app/admin/raters", {"raters": ["R99"]}, {"Authorization": f"Bearer {adm2}"})
                tok = json.loads(r_raw)["raters"][0]["magic_token"]
                _, h_ml, _ = req2("GET", f"/demo-app/?t={tok}")
                sid = h_ml["set-cookie"].split(";", 1)[0].split("=", 1)[1]
                _, _, s_raw = req2("GET", "/demo-app/api/state", headers={"Cookie": f"eval_demo-app_sid={sid}"})
                csrf = json.loads(s_raw)["csrf_token"]
                sub = {"case_id": "ENDO_0001", "preference": "tie", "confidence": 4, "note": "ok", "duration_ms": 900}
                # Mismatched origin rejected against public_origin
                self.assertEqual(
                    req2("POST", "/demo-app/api/submit", sub, {"Cookie": f"eval_demo-app_sid={sid}", "X-CSRF-Token": csrf, "Origin": f"http://127.0.0.1:{p2}"})[0],
                    403,
                )
                # Matching public_origin accepted
                self.assertEqual(
                    req2("POST", "/demo-app/api/submit", sub, {"Cookie": f"eval_demo-app_sid={sid}", "X-CSRF-Token": csrf, "Origin": "https://eval.example.org"})[0],
                    200,
                )
                _, _, exp_raw = req2("GET", "/demo-app/admin/export.jsonl", headers={"Authorization": f"Bearer {adm2}"})
                self.assertEqual(json.loads(exp_raw.decode("utf-8").strip())["rubric_version"], "custom-v2.1")
            finally:
                srv2.shutdown()
                srv2.server_close()


if __name__ == "__main__":
    unittest.main()
