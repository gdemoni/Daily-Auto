#!/usr/bin/env python3
"""Meoo (秒悟 / meoo-web) daily login grant for GitHub Actions (private repo only).

Secret MEOO_WEB_ACCOUNTS: JSON array of accounts, each
  {"nickname": "...", "user_id": "...", "cookie": "<raw Cookie header>"}

Meoo has no check-in endpoint: the daily login grant is issued by the server
when the authenticated web client calls GET https://meoo.com/api/v1/user/me.
The plugin's own dailyLogin() does exactly this request with the stored cookie
and reads data.entitlementInit.{dailyLoginGranted,dailyLoginGrantAmount,
dailyLoginBalanceAfter,dailyLoginSkipReason}. Cookies are only kept in the
repository Secret; nothing is written back to the repo.
"""
import json
import os
import sys
import urllib.error
import urllib.request

USER_ME = "https://meoo.com/api/v1/user/me"
USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
TIMEOUT = 30


class CheckinError(Exception):
    pass


def load_accounts():
    raw = os.environ.get("MEOO_WEB_ACCOUNTS", "").strip()
    if not raw:
        raise CheckinError("MEOO_WEB_ACCOUNTS is empty")
    data = json.loads(raw)
    if not isinstance(data, list) or not data:
        raise CheckinError("MEOO_WEB_ACCOUNTS must be a non-empty JSON array")
    return data


def daily_login(account):
    cookie = account.get("cookie")
    if not isinstance(cookie, str) or not cookie.strip():
        raise CheckinError("missing cookie")
    req = urllib.request.Request(USER_ME, method="GET", headers={
        "cookie": cookie.strip(),
        "accept": "application/json",
        "origin": "https://meoo.com",
        "referer": "https://meoo.com/",
        "user-agent": USER_AGENT,
    })
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            status = resp.status
            text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        status = error.code
        text = error.read().decode("utf-8", "replace") if error.fp else ""
        if status in (401, 403):
            raise CheckinError("login state rejected (HTTP %s); paste a fresh cookie" % status) from None
        raise CheckinError("HTTP %s: %s" % (status, text[:120])) from None
    except Exception as error:  # noqa: BLE001
        raise CheckinError("network error: %s" % str(error)[:120]) from None
    if status != 200:
        raise CheckinError("HTTP %s" % status)
    try:
        payload = json.loads(text) if text else None
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        raise CheckinError("response is not API JSON (likely SPA fallback); login state may be gone")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise CheckinError("not logged in (data is empty)")
    init = data.get("entitlementInit")
    if not isinstance(init, dict) or not init:
        raise CheckinError("entitlementInit missing; server did not report the grant")
    if init.get("dailyLoginGranted") is True:
        amount = init.get("dailyLoginGrantAmount")
        balance = init.get("dailyLoginBalanceAfter")
        return "granted +%s (balance %s)" % (amount if amount is not None else "?", balance if balance is not None else "?")
    skip = str(init.get("dailyLoginSkipReason") or "")
    if skip == "ALREADY_GRANTED_TODAY":
        return "already granted today"
    raise CheckinError("not granted (skipReason=%s)" % (skip or "unknown"))


def main():
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("MEOO_WEB_PRIVATE_REPO") != "true":
        raise CheckinError("refusing to run outside a private GitHub Actions repository")
    accounts = load_accounts()
    failed = 0
    for index, account in enumerate(accounts, 1):
        label = "account %d" % index
        try:
            if not isinstance(account, dict):
                raise CheckinError("invalid account entry")
            name = account.get("nickname") or account.get("user_id") or ""
            if isinstance(name, str) and name:
                label = "account %d (%s)" % (index, name[:32])
            message = daily_login(account)
        except CheckinError as error:
            failed += 1
            message = "FAILED: %s" % error
        print("%s: %s" % (label, message))
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckinError, ValueError, KeyError) as error:
        print("error: %s" % error)
        sys.exit(1)
