"""Offline regression tests for PR #22 WorkBuddy and TRAE CN fixes (stdlib only, mocked HTTP)."""
import importlib.util
from pathlib import Path
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

def load_module(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

cr = load_module("wb_credit_runtime", "platforms/workbuddy/credit_runtime.py")
trae = load_module("trae_daily", "platforms/trae-cn/daily.py")

class FakeResponse:
    def __init__(self, status=200, payload=None, json_error=False, content_type="application/json"):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self._json_error = json_error
        self.headers = {"Content-Type": content_type}
    def json(self):
        if self._json_error:
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return self._payload
    def raise_for_status(self):
        if self.status_code >= 400:
            raise ValueError("http %s" % self.status_code)

class FakeSession:
    def __init__(self, routes):
        self.routes = list(routes)
    def get(self, url, **kwargs):
        return self.routes.pop(0)
    def post(self, url, **kwargs):
        return self.routes.pop(0)

class WorkBuddyRuntimeTests(unittest.TestCase):
    def test_html_401_raises_readable_runtime_error(self):
        s = FakeSession([FakeResponse(401, json_error=True, content_type="text/html")])
        with self.assertRaises(RuntimeError) as ctx:
            cr.api(s, "/v2/billing/meter/daily-checkin", {})
        self.assertIn("session expired or revoked", str(ctx.exception))
        self.assertIn("HTTP 401 text/html", str(ctx.exception))

    def test_html_502_non_json_error(self):
        s = FakeSession([FakeResponse(502, json_error=True, content_type="text/html; charset=utf-8")])
        with self.assertRaises(RuntimeError) as ctx:
            cr.api(s, "/test")
        self.assertIn("HTTP 502 non-JSON response (text/html)", str(ctx.exception))

    def test_travel_skips_when_buddy_not_visible(self):
        s = FakeSession([FakeResponse(200, {"code": 0, "data": {"has_buddy": False, "buddy_visible": True}})])
        out = cr.travel(s)
        self.assertEqual(out["status"], "skipped")
        self.assertEqual(len(s.routes), 0)

    def test_travel_skips_when_idle_buddy_id_zero(self):
        s = FakeSession([
            FakeResponse(200, {"code": 0, "data": {"has_buddy": True, "buddy_visible": True}}),
            FakeResponse(200, {"code": 0, "data": {"state": "idle", "buddy_id": 0}}),
        ])
        out = cr.travel(s)
        self.assertEqual(out["status"], "skipped")

    def test_travel_depart_buddy_403_degrades_to_skipped(self):
        s = FakeSession([
            FakeResponse(200, {"code": 0, "data": {"has_buddy": True, "buddy_visible": True}}),
            FakeResponse(200, {"code": 0, "data": {"state": "idle", "buddy_id": 123}}),
            FakeResponse(200, {"code": 0, "data": {"locations": [{"id": "L1"}]}}),
            FakeResponse(403, {"code": 403, "msg": "no active buddy"}),
        ])
        out = cr.travel(s)
        self.assertEqual(out["status"], "skipped")

    def test_travel_normal_depart_unchanged(self):
        s = FakeSession([
            FakeResponse(200, {"code": 0, "data": {"has_buddy": True, "buddy_visible": True}}),
            FakeResponse(200, {"code": 0, "data": {"state": "idle", "buddy_id": 123}}),
            FakeResponse(200, {"code": 0, "data": {"locations": [{"id": "L1"}]}}),
            FakeResponse(200, {"code": 0, "data": {}}),
        ])
        out = cr.travel(s)
        self.assertEqual(out["status"], "departed")

    def test_run_cycle_log_includes_reason(self):
        logs = []
        orig_ops = (cr.sign_in, cr.travel, cr.redeem, cr.lottery, cr.collect_tasks, cr.balance)
        try:
            cr.balance = lambda session: {"remaining": "10", "error": None}
            cr.sign_in = lambda s: (_ for _ in ()).throw(RuntimeError("HTTP 401 text/html: session expired or revoked"))
            for op_name in ("travel", "redeem", "lottery", "collect_tasks"):
                setattr(cr, op_name, lambda s: {"status": "skipped", "credits": "0"})
            report = cr.run_cycle(object(), 1, lambda msg: logs.append(msg))
            self.assertTrue(any("session expired or revoked" in line for line in logs))
        finally:
            cr.sign_in, cr.travel, cr.redeem, cr.lottery, cr.collect_tasks, cr.balance = orig_ops

class TraeRetryTests(unittest.TestCase):
    def test_retry_wait_respects_retry_after_floor(self):
        self.assertGreaterEqual(trae.retry_wait(0, retry_after=120), 120)

    def test_claim_retries_on_9074_soft_limit(self):
        calls = {"n": 0}
        def fake_request(account, action):
            if action == "status":
                return {"checked_in": True} if calls["n"] >= 3 else {"checked_in": False}
            calls["n"] += 1
            if calls["n"] < 3:
                raise trae.SoftLimit("活动限流 (9074)", retry_after=0)
            return {}
        stats = {"retries": 0, "waited": 0}
        with mock.patch.object(trae, "request_checkin", side_effect=fake_request), \
             mock.patch.object(trae, "retry_wait", return_value=1), \
             mock.patch.object(trae.time, "sleep", return_value=None), \
             mock.patch.object(trae, "expiry", return_value=time.time() + 86400):
            msg = trae.checkin({"accessToken": "t", "refreshToken": "r"}, [], deadline=time.monotonic() + 600, stats=stats)
        self.assertEqual(msg, "签到成功")
        self.assertEqual(calls["n"], 3)
        self.assertGreaterEqual(stats["retries"], 2)

    def test_budget_exhaustion_fails_cleanly_without_sleeping(self):
        def always_limit(account, action):
            raise trae.SoftLimit("活动限流 (9074)", retry_after=0)
        stats = {"retries": 0, "waited": 0}
        with mock.patch.object(trae, "request_checkin", side_effect=always_limit), \
             mock.patch.object(trae, "expiry", return_value=time.time() + 86400), \
             mock.patch.object(trae.time, "sleep") as sleep_mock:
            with self.assertRaises(trae.CheckinError) as ctx:
                trae.checkin({"accessToken": "t", "refreshToken": "r"}, [], deadline=time.monotonic() + 30, stats=stats)
            self.assertIn("预算不足", str(ctx.exception))
            sleep_mock.assert_not_called()


    def test_claim_lost_response_then_already_rejected_confirms_status(self):
        state = {"checked": False, "claims": 0}
        def fake_req(account, action):
            if action == "status":
                return {"checked_in": state["checked"]}
            state["claims"] += 1
            if state["claims"] == 1:
                # Server committed claim #1 but client got a transport error.
                state["checked"] = True
                raise trae.TransientError("响应解析失败")
            # Subsequent claim would be a non-zero business rejection; must not happen.
            raise trae.CheckinError("服务端拒绝签到，检查授权及账号状态")
        stats = {"retries": 0, "waited": 0}
        with mock.patch.object(trae, "request_checkin", side_effect=fake_req), \
             mock.patch.object(trae, "expiry", return_value=time.time() + 86400):
            msg = trae.checkin({"accessToken": "t", "refreshToken": "r"}, [], deadline=time.monotonic() + 600, stats=stats)
        self.assertEqual(msg, "签到成功")
        self.assertEqual(state["claims"], 1)

    def test_claim_transient_without_commit_retries_and_succeeds(self):
        state = {"checked": False, "claims": 0}
        def fake_req(account, action):
            if action == "status":
                return {"checked_in": state["checked"]}
            state["claims"] += 1
            if state["claims"] < 3:
                raise trae.SoftLimit("活动限流 (9074)")
            state["checked"] = True
            return {}
        stats = {"retries": 0, "waited": 0}
        with mock.patch.object(trae, "request_checkin", side_effect=fake_req), \
             mock.patch.object(trae, "retry_wait", return_value=1), \
             mock.patch.object(trae.time, "sleep", return_value=None), \
             mock.patch.object(trae, "expiry", return_value=time.time() + 86400):
            msg = trae.checkin({"accessToken": "t", "refreshToken": "r"}, [], deadline=time.monotonic() + 600, stats=stats)
        self.assertEqual(msg, "签到成功")
        self.assertEqual(state["claims"], 3)

    def test_default_stagger_and_jitter_are_zero(self):
        self.assertEqual(trae.ACCOUNT_STAGGER_MAX_SECONDS, 0)
        self.assertEqual(trae.RUN_JITTER_MAX_SECONDS, 0)

    def test_retry_after_large_value_capped_and_http_date_supported(self):
        self.assertEqual(trae._retry_after_seconds({"Retry-After": "999999"}), trae.MAX_WAIT_SECONDS)
        from email.utils import format_datetime
        from datetime import datetime, timedelta, timezone
        future = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=30))
        val = trae._retry_after_seconds({"Retry-After": future})
        self.assertTrue(0 < val <= 30, val)


    def test_main_with_startup_jitter_and_stagger_enabled_counts_budget(self):
        import os
        env = {"TRAE_PRIVATE_REPO": "true", "GITHUB_ACTIONS": "true"}
        accounts = [{"uid": str(i), "accessToken": "t", "refreshToken": "r", "deviceId": "d", "req_source": "1"} for i in (1, 2)]
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(trae, "load_accounts", return_value=accounts), \
             mock.patch.object(trae, "STATE") as state_mock, \
             mock.patch.object(trae, "RUN_JITTER_MAX_SECONDS", 30), \
             mock.patch.object(trae, "ACCOUNT_STAGGER_MAX_SECONDS", 30), \
             mock.patch.object(trae.random, "randint", return_value=10), \
             mock.patch.object(trae.time, "sleep", return_value=None), \
             mock.patch.object(trae, "checkin", return_value="签到成功") as ci_mock:
            state_mock.exists.return_value = True
            rc = trae.main()
            self.assertEqual(rc, 0)
            self.assertEqual(ci_mock.call_count, 2)
            # First account gets startup jitter (10s) in waited stats; second gets stagger (10s).
            self.assertEqual(ci_mock.call_args_list[0][0][3]["waited"], 10)
            self.assertEqual(ci_mock.call_args_list[1][0][3]["waited"], 10)

if __name__ == "__main__":
    unittest.main()
