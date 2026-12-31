#!/usr/bin/env python3
"""Loomy (讯飞) daily quota initialization for GitHub Actions (private repo only).

Secret LOOMY_ACCOUNTS: JSON array of accounts, each
  {"access_token": "...", "userid": "...", "expires_at": "<epoch-ms>"}

Loomy credentials are issued without a refresh_token; when the access token
expires the account has to be logged in again on the device that holds it.
The daily quota is initialized by POST /points/first-login, which is what the
official client does on first use of the day.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API_BASE = "https://loomyad.xunfei.cn/api/v1"
DAILY_PATH = "/points/first-login"
OK_CODE = "000000"
AUTH_ERROR_CODE = "100002"
TIMEOUT = 60


class CheckinError(Exception):
    pass


def _expires_ms(account):
    raw = account.get("expires_at")
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        return 0
    return value if value > 10**12 else value * 1000


def load_accounts():
    raw = os.environ.get("LOOMY_ACCOUNTS", "").strip()
    if not raw:
        raise CheckinError("LOOMY_ACCOUNTS is empty")
    data = json.loads(raw)
    if not isinstance(data, list) or not data:
        raise CheckinError("LOOMY_ACCOUNTS must be a non-empty JSON array")
    return data


def daily_quota(account):
    req = urllib.request.Request(
        API_BASE + DAILY_PATH,
        data=b"{}",
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "token": account["access_token"],
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        text = error.read().decode("utf-8", "replace") if error.fp else ""
        raise CheckinError("HTTP %s: %s" % (error.code, text[:160])) from None
    except Exception as error:  # noqa: BLE001
        raise CheckinError("network error: %s" % str(error)[:120]) from None
    try:
        payload = json.loads(text) if text else {}
    except ValueError:
        raise CheckinError("non-JSON response: %s" % text[:120]) from None
    if not isinstance(payload, dict):
        raise CheckinError("unexpected response")
    code = str(payload.get("code", ""))
    if code != OK_CODE:
        message = str(payload.get("desc") or payload.get("message") or "")[:120]
        if code == AUTH_ERROR_CODE:
            raise CheckinError("credential rejected (%s) %s" % (code, message))
        raise CheckinError("business error %s: %s" % (code, message))
    data = payload.get("data")
    return data if isinstance(data, dict) else {}


def checkin(account):
    expires = _expires_ms(account)
    if expires and expires <= time.time() * 1000:
        raise CheckinError("access token expired at %s; no refresh_token, log in again" % time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expires / 1000)))
    data = daily_quota(account)
    quota = data.get("dailyQuota")
    balance = data.get("dailyBalance")
    if data.get("alreadyProcessed") is True:
        return "already initialized today (daily %s/%s)" % (balance if balance is not None else "?", quota if quota is not None else "?")
    return "daily quota initialized (quota=%s balance=%s)" % (quota if quota is not None else "?", balance if balance is not None else "?")


def main():
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("LOOMY_PRIVATE_REPO") != "true":
        raise CheckinError("refusing to run outside a private GitHub Actions repository")
    accounts = load_accounts()
    failed = 0
    for index, account in enumerate(accounts, 1):
        try:
            if not isinstance(account, dict) or not isinstance(account.get("access_token"), str) or not account["access_token"]:
                raise CheckinError("missing access_token")
            message = checkin(account)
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
