#!/usr/bin/env python3
"""MiniMax Code daily check-in for GitHub Actions (private repo only).

Secret MINIMAX_ACCOUNTS: JSON array of accounts, each
  {"access_token": "...", "refresh_token": "...", "expires_at": "...", "token_type": "Bearer", "scope": "agent.default"}

Runtime state: minimax_refresh_tokens.json (rotated tokens are written back to
the private repository, same pattern as the Trae/Qoder jobs in this repo).
"""
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

STATE = Path("minimax_refresh_tokens.json")
ACCOUNT_HOST = "https://account.minimax.cn"
API_HOST = "https://agent.minimax.cn"
TOKEN_PATH = "/oauth2/token"
SIGNIN_STATUS_PATH = "/minimax-cloud/api/v1/signin/status"
SIGNIN_CLAIM_PATH = "/minimax-cloud/api/v1/signin/claim"
CLIENT_ID = "mcode-public"
SCOPE = "agent.default"
TIMEZONE_ID = "Asia/Shanghai"
TIMEOUT = 30

STATUS_CLAIMABLE = 1
STATUS_CLAIMED = 2
RESULT_CLAIMED = 1
RESULT_ALREADY = 2


class CheckinError(Exception):
    pass


class ExpiredToken(CheckinError):
    pass


class StateWriteError(CheckinError):
    pass


def _expires_ms(account):
    raw = account.get("expires_at")
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        return 0
    return value if value > 10**12 else value * 1000


def _http_json(url, method="GET", headers=None, body=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        text = error.read().decode("utf-8", "replace") if error.fp else ""
        if error.code in (401, 403):
            raise ExpiredToken("HTTP %s" % error.code) from None
        raise CheckinError("HTTP %s: %s" % (error.code, text[:160])) from None
    except Exception as error:  # noqa: BLE001
        raise CheckinError("network error: %s" % str(error)[:120]) from None
    try:
        return json.loads(text) if text else {}
    except ValueError:
        raise CheckinError("non-JSON response: %s" % text[:120]) from None


def refresh_account(account):
    """Rotate AT/RT through the official OAuth token endpoint (form-encoded)."""
    form = urllib.parse.urlencode({
        "grant_type": "refresh_token",
        "refresh_token": account.get("refresh_token", ""),
        "client_id": CLIENT_ID,
        "scope": SCOPE,
    }).encode()
    result = _http_json(ACCOUNT_HOST + TOKEN_PATH, "POST", {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }, form)
    token = result.get("access_token")
    if not isinstance(token, str) or not token:
        raise CheckinError("refresh failed: %s" % str(result.get("error") or result.get("msg") or "no access_token")[:120])
    next_rt = result.get("refresh_token") or account.get("refresh_token", "")
    expires_in = result.get("expires_in")
    try:
        expires_at = str(int(time.time() * 1000) + int(expires_in) * 1000)
    except (TypeError, ValueError):
        expires_at = str(int(time.time() * 1000))
    account.update({
        "access_token": token,
        "refresh_token": next_rt,
        "token_type": result.get("token_type") or "Bearer",
        "scope": result.get("scope") or SCOPE,
        "expires_at": expires_at,
    })
    if result.get("account_id"):
        account["account_id"] = result["account_id"]
    return account


def load_accounts():
    if STATE.exists():
        data = json.loads(STATE.read_text(encoding="utf-8"))
        if isinstance(data, list) and data:
            return data
    raw = os.environ.get("MINIMAX_ACCOUNTS", "").strip()
    if not raw:
        raise CheckinError("MINIMAX_ACCOUNTS is empty")
    data = json.loads(raw)
    if not isinstance(data, list) or not data:
        raise CheckinError("MINIMAX_ACCOUNTS must be a non-empty JSON array")
    return data


def save_state(accounts):
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("MINIMAX_PRIVATE_REPO") != "true":
        return
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=".", delete=False) as stream:
            tmp = stream.name
            json.dump(accounts, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, STATE)
    except OSError as error:
        raise StateWriteError("state write failed: %s" % error) from None


def git(*args):
    import subprocess
    proc = subprocess.run(["git", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if proc.returncode:
        raise StateWriteError("git %s failed" % args[0])


def persist_state(accounts):
    """Write state back to the private repo like the Trae workflow does."""
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("MINIMAX_PRIVATE_REPO") != "true":
        return
    before = STATE.read_text(encoding="utf-8") if STATE.exists() else ""
    save_state(accounts)
    after = STATE.read_text(encoding="utf-8")
    if before == after:
        return
    git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    git("config", "user.name", "github-actions[bot]")
    git("add", "-f", str(STATE))
    git("commit", "-m", "chore: update MiniMax account state [skip ci]", "--", str(STATE))
    git("pull", "--rebase", "origin", os.environ["GITHUB_REF_NAME"])
    git("push", "origin", "HEAD:" + os.environ["GITHUB_REF"])


def _headers(account):
    return {"Authorization": "Bearer " + account["access_token"], "Accept": "application/json"}


def _envelope(payload):
    """Validate MiniMax business envelope and unwrap data."""
    if not isinstance(payload, dict):
        raise CheckinError("unexpected response")
    base = payload.get("base_resp") or {}
    code = base.get("status_code")
    if code not in (None, 0):
        raise CheckinError("business error %s: %s" % (code, str(base.get("status_msg", ""))[:120]))
    inner = payload.get("data")
    return inner if isinstance(inner, dict) else payload


def signin_status(account):
    url = "%s%s?%s" % (API_HOST, SIGNIN_STATUS_PATH, urllib.parse.urlencode({"timezone_id": TIMEZONE_ID}))
    return _envelope(_http_json(url, "GET", _headers(account)))


def signin_claim(account):
    url = "%s%s?%s" % (API_HOST, SIGNIN_CLAIM_PATH, urllib.parse.urlencode({"timezone_id": TIMEZONE_ID}))
    return _envelope(_http_json(url, "POST", {**_headers(account), "Content-Type": "application/json"}, b"{}"))


def checked_today(status):
    days = status.get("days")
    if not isinstance(days, list) or not days:
        return None
    for day in days:
        if isinstance(day, dict) and day.get("is_today") is True:
            return day.get("status") == STATUS_CLAIMED
    return None


def checkin(account, accounts, index):
    expires = _expires_ms(account)
    refreshed = False
    if not account.get("access_token") or (expires and expires <= time.time() * 1000 + 3600 * 1000):
        if not account.get("refresh_token"):
            raise CheckinError("access token expired and no refresh_token")
        refresh_account(account)
        persist_state(accounts)
        refreshed = True
    try:
        status = signin_status(account)
    except ExpiredToken:
        if refreshed:
            raise CheckinError("authentication still rejected after refresh")
        if not account.get("refresh_token"):
            raise CheckinError("authentication rejected and no refresh_token")
        refresh_account(account)
        persist_state(accounts)
        status = signin_status(account)
    state = checked_today(status)
    if state is True:
        return "already checked in today"
    claim = signin_claim(account)
    result = claim.get("claim_result")
    if result == RESULT_ALREADY:
        return "already checked in today"
    if result != RESULT_CLAIMED:
        raise CheckinError("claim not confirmed (claim_result=%r)" % (result,))
    points = claim.get("points")
    return "claimed %s points" % (points if points is not None else "?")


def main():
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("MINIMAX_PRIVATE_REPO") != "true":
        raise CheckinError("refusing to run outside a private GitHub Actions repository")
    accounts = load_accounts()
    if not STATE.exists():
        save_state(accounts)
    failed = 0
    for index, account in enumerate(accounts, 1):
        try:
            message = checkin(account, accounts, index)
        except CheckinError as error:
            failed += 1
            message = "FAILED: %s" % error
        print("account %d: %s" % (index, message))
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckinError, ValueError, KeyError) as error:
        print("error: %s" % error)
        sys.exit(1)
