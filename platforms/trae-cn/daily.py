#!/usr/bin/env python3
"""Trae CN daily check-in; Python 3.11+, standard library only."""
import base64
import getpass
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

STATE = Path("trae_refresh_tokens.json")
CLIENTS = {1: "ono9krqynydwx5", 2: "en1oxy7wnw8j9n"}
EXCHANGE = "https://api.trae.com.cn/cloudide/api/v3/trae/oauth/ExchangeToken"
CHECKIN = "https://api.trae.cn/trae/api/v2/ug/checkin_credits/"
class CheckinError(Exception):
    pass

class ExpiredToken(CheckinError):
    pass

class StateWriteError(CheckinError):
    pass

class _RetryableError(Exception):
    """Mixin carrying an optional server-provided Retry-After hint (seconds)."""
    def __init__(self, message="", retry_after=0):
        super().__init__(message)
        self.retry_after = max(0, int(retry_after or 0))

class SoftLimit(CheckinError, _RetryableError):
    """Transient server-side throttling (e.g. 9074 too many participants); safe to retry later."""
    pass

class TransientError(CheckinError, _RetryableError):
    """Transient transport/server failure (timeout, 429, 5xx, mangled body); safe to retry."""
    pass

# Retry/backoff policy for transient failures. All knobs are environment-tunable
# so the schedule can be widened without touching code.
def _env_int(name, default):
    try:
        return int(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default

def _env_float(name, default):
    try:
        return float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default

MAX_CLAIM_ATTEMPTS = max(1, _env_int("TRAE_MAX_ATTEMPTS", 6))
BASE_WAIT_SECONDS = max(1, _env_int("TRAE_RETRY_BASE_SEC", 45))
MAX_WAIT_SECONDS = max(BASE_WAIT_SECONDS, _env_int("TRAE_RETRY_MAX_WAIT_SEC", 480))
JITTER_RATIO = min(0.5, max(0.0, _env_float("TRAE_RETRY_JITTER", 0.25)))
# Total wall-clock wait budget shared by ALL accounts (startup jitter, account
# stagger and retry backoff all consume it). Default 780s fits the job timeout
# with headroom; workflows with timeout-minutes: 30 can export TRAE_RETRY_BUDGET_SEC=1200.
TOTAL_WAIT_BUDGET_SECONDS = max(0, _env_int("TRAE_RETRY_BUDGET_SEC", 780))
SAFETY_MARGIN_SECONDS = 15
# Inter-account stagger and startup jitter are opt-in (default 0 keeps upstream
# start behavior unchanged); any seconds slept are still counted against the budget.
ACCOUNT_STAGGER_MIN_SECONDS = max(0, _env_int("TRAE_ACCOUNT_STAGGER_MIN_SEC", 0))
ACCOUNT_STAGGER_MAX_SECONDS = max(ACCOUNT_STAGGER_MIN_SECONDS, _env_int("TRAE_ACCOUNT_STAGGER_MAX_SEC", 0))
RUN_JITTER_MAX_SECONDS = max(0, _env_int("TRAE_RUN_JITTER_SEC", 0))
REFRESH_ATTEMPTS = max(1, _env_int("TRAE_REFRESH_ATTEMPTS", 3))
CONFIRM_ATTEMPTS = max(1, _env_int("TRAE_CONFIRM_ATTEMPTS", 3))
CONFIRM_DELAY_SECONDS = max(0, _env_int("TRAE_CONFIRM_DELAY_SEC", 3))

def retry_wait(attempt, retry_after=0):
    """Exponential backoff with full-jitter up to JITTER_RATIO, capped by MAX_WAIT_SECONDS.
    attempt is 0-based; a server Retry-After hint (seconds) acts as a floor."""
    ceiling = min(MAX_WAIT_SECONDS, BASE_WAIT_SECONDS * (2 ** attempt))
    jitter = ceiling * JITTER_RATIO
    computed = int(ceiling - jitter + random.uniform(0, jitter))
    return max(1, int(retry_after or 0), computed)

def claims(token):
    try:
        raw = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}

def uid_from(token):
    obj = claims(token)
    obj = obj.get("data", obj)
    if isinstance(obj, dict):
        return str(next((obj[k] for k in ("id", "UserID", "userId", "uid") if obj.get(k)), ""))
    return ""

def timestamp(value):
    try:
        if isinstance(value, bool):
            return 0
        number = int(value)
        return max(0, number // 1000 if number >= 10**12 else number)
    except (ValueError, TypeError, OverflowError):
        return 0

def expiry(account):
    candidates = (timestamp(account.get("expiresAt")),
                  timestamp(claims(account["accessToken"]).get("exp")))
    return min((value for value in candidates if value > 0), default=0)

def validate(accounts):
    if not isinstance(accounts, list) or not accounts:
        raise CheckinError("账号配置必须是非空 JSON 数组")
    uids, devices = set(), set()
    for account in accounts:
        if not isinstance(account, dict):
            raise CheckinError("账号格式错误")
        for key in ("uid", "deviceId", "accessToken", "refreshToken"):
            if not isinstance(account.get(key), str) or not account[key].strip():
                raise CheckinError("缺少账号字段 " + key)
        if not re.fullmatch(r"[0-9]{12,20}", account["deviceId"]):
            raise CheckinError("deviceId 必须是真实注册的 Aha 设备号")
        if type(account.get("req_source")) is not int or account["req_source"] not in CLIENTS:
            raise CheckinError("req_source 必须为 1 或 2")
        if account["uid"] in uids or account["deviceId"] in devices:
            raise CheckinError("UID 或设备号重复，请按实际账号配置")
        uids.add(account["uid"])
        devices.add(account["deviceId"])
    return accounts

def load_accounts():
    if STATE.exists():
        return validate(json.loads(STATE.read_text(encoding="utf-8")))
    raw = os.getenv("TRAE_ACCOUNTS", "").strip()
    if raw.startswith("["):
        return validate(json.loads(raw))
    accounts = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        fields = line.strip().split(":")
        if len(fields) != 5 or fields[4] not in ("1", "2"):
            raise CheckinError("Secret 格式应为 UID:AT:RT:DeviceID:ReqSource")
        uid, at, rt, device, source = fields
        accounts.append({"uid": uid, "accessToken": at, "refreshToken": rt,
                         "deviceId": device, "req_source": int(source)})
    return validate(accounts)


_LAST_HEADERS = {}

def _retry_after_seconds(headers):
    raw = headers.get("Retry-After") if headers else None
    if raw is None:
        return 0
    text = str(raw).strip()
    try:
        value = int(text)
        return min(MAX_WAIT_SECONDS, max(0, value))
    except (ValueError, TypeError):
        pass
    try:
        from email.utils import parsedate_to_datetime
        from datetime import datetime, timezone
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = int((dt - datetime.now(timezone.utc)).total_seconds())
        return min(MAX_WAIT_SECONDS, max(0, delta))
    except Exception:
        return 0

def post(url, body, headers=None):
    request = Request(url, data=json.dumps(body).encode(), method="POST",
                      headers={"Content-Type": "application/json", "Accept": "application/json",
                               **(headers or {})})
    try:
        with urlopen(request, timeout=30) as response:
            _LAST_HEADERS.clear()
            if getattr(response, "headers", None) is not None:
                _LAST_HEADERS.update({k: v for k, v in response.headers.items()})
            result = json.load(response)
    except HTTPError as error:
        hint = _retry_after_seconds(getattr(error, "headers", None))
        if error.code == 401:
            raise ExpiredToken("AT 已失效") from None
        if error.code == 403:
            raise CheckinError("认证或访问被拒绝；请检查授权") from None
        if error.code in (408, 425, 429) or 500 <= error.code < 600:
            raise TransientError("服务端瞬态错误 HTTP " + str(error.code), retry_after=hint) from None
        raise CheckinError("HTTP " + str(error.code)) from None
    except ValueError:
        # A 2xx response with a mangled body (e.g. an HTML gateway page) is transient.
        raise TransientError("服务端响应解析失败") from None
    except Exception:
        raise TransientError("网络或响应异常") from None
    if not isinstance(result, dict):
        raise TransientError("服务端响应格式异常")
    return result

def git(*args):
    result = subprocess.run(["git", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        raise StateWriteError("凭证状态 Git 写回失败，暂停并检查仓库权限")

def save(accounts):
    try:
        _save(accounts)
    except (OSError, KeyError):
        raise StateWriteError("凭证状态写回失败，暂停并检查仓库权限") from None

def _save(accounts):
    if os.getenv("TRAE_PRIVATE_REPO") != "true" or os.getenv("GITHUB_ACTIONS") != "true":
        raise CheckinError("只允许在私有 Actions 运行仓库写入凭证")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=".", delete=False) as file:
        json.dump(accounts, file, ensure_ascii=False, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    os.replace(file.name, STATE)
    git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    git("config", "user.name", "github-actions[bot]")
    git("add", "-f", str(STATE))
    changed = subprocess.run(["git", "diff", "--cached", "--quiet", "--", str(STATE)]).returncode
    if changed == 1:
        git("commit", "-m", "chore: update Trae account state [skip ci]", "--", str(STATE))
        git("pull", "--rebase", "origin", os.environ["GITHUB_REF_NAME"])
        git("push", "origin", "HEAD:" + os.environ["GITHUB_REF"])
    elif changed != 0:
        raise StateWriteError("无法检查凭证状态变更，停止后续账号")

def refresh(account, accounts):
    result = post(EXCHANGE, {"ClientID": CLIENTS[account["req_source"]],
                             "ClientSecret": "-", "UserID": account["uid"],
                             "RefreshToken": account["refreshToken"]})
    data = result.get("Result") or result.get("data") or {}
    if not isinstance(data, dict):
        raise CheckinError("续期响应格式异常")
    token = data.get("Token") or data.get("AccessToken")
    if not isinstance(token, str) or not token:
        raise CheckinError("RT 续期失败；可能需要重新登录")
    new_uid = uid_from(token)
    if new_uid and new_uid != account["uid"]:
        raise CheckinError("续期响应账号不匹配")
    next_rt = data.get("RefreshToken") or account["refreshToken"]
    if not isinstance(next_rt, str) or not next_rt.strip():
        raise CheckinError("续期响应 RT 格式异常")
    expires_at = expiry({"accessToken": token, "expiresAt": data.get("TokenExpireAt")})
    if not expires_at:
        duration = timestamp(data.get("TokenExpireDuration"))
        if duration:
            expires_at = int(time.time()) + duration
    account.update(accessToken=token, refreshToken=next_rt, expiresAt=expires_at)
    save(accounts)
    print("Token 已续期并回写")

def refresh_with_retry(account, accounts, stats, deadline):
    """Refresh the OAuth token with bounded retry on transient failures only.

    Returns True if a new token was persisted, False when we fell back to a still-valid AT.
    RT rejections and StateWriteError are never retried here.
    """
    for attempt in range(REFRESH_ATTEMPTS):
        try:
            refresh(account, accounts)
            return True
        except StateWriteError:
            raise
        except TransientError as error:
            stats["retries"] += 1
            left_life = expiry(account) - time.time()
            if attempt == REFRESH_ATTEMPTS - 1:
                if left_life > 60 and account.get("accessToken"):
                    print("续期暂遇瞬态故障（%s），旧 AT 仍可支撑 %.0f 秒，先以旧 AT 尝试签到" % (error, left_life), flush=True)
                    return False
                raise CheckinError("续期失败（%s，已重试 %d 次）" % (error, REFRESH_ATTEMPTS)) from None
            _sleep_within(retry_wait(attempt, error.retry_after), stats, deadline,
                          "续期瞬态失败（%s），重试 %d/%d" % (error, attempt + 1, REFRESH_ATTEMPTS))

def request_checkin(account, action):
    result = post(CHECKIN + action, {"req_source": account["req_source"]},
                  {"Authorization": "Cloud-IDE-JWT " + account["accessToken"],
                   "X-User-Region": "CN", "x-device-id": account["deviceId"]})
    code = result.get("code", result.get("Code"))
    if code is not None and str(code) != "0":
        if str(code) in ("1001", "1002") and action == "status":
            raise ExpiredToken("AT 已失效")
        if str(code) in ("9074", "9095"):
            message = result.get("message") or result.get("msg") or "服务端限制"
            hint = _retry_after_seconds(_LAST_HEADERS)
            if action == "claim":
                raise SoftLimit("活动限流 (%s)：%s" % (code, str(message)[:80]), retry_after=hint)
            # Status is read-only: a throttled status query is safe to retry like a claim.
            raise SoftLimit("状态查询限流 (%s)：%s" % (code, str(message)[:80]), retry_after=hint)
        raise CheckinError("服务端拒绝签到，检查授权及账号状态")
    data = result.get("data") or result.get("Result") or result
    if not isinstance(data, dict):
        raise CheckinError("未识别签到响应")
    return data

def checked(data):
    # Only an explicit account-level flag counts as checked in.
    return next((data[k] for k in ("checked_in", "is_checked_in", "user_checked_in")
                 if type(data.get(k)) is bool), None)

def _budget_left(deadline):
    """Seconds left on the shared wall-clock wait budget, or None when unbounded."""
    return None if deadline is None else deadline - time.monotonic()

def _sleep_within(wait, stats, deadline, label):
    """Sleep only when the shared budget still allows it; otherwise fail cleanly before the runner kills us."""
    if wait <= 0:
        return
    left = _budget_left(deadline)
    if left is not None and left - SAFETY_MARGIN_SECONDS < wait:
        raise CheckinError("%s：重试等待预算不足（剩余约 %d 秒，下次需等待 %d 秒；已重试 %d 次、已等待 %d 秒），稍后再试"
                           % (label, max(0, int(left)), wait, stats["retries"], stats["waited"]))
    print("%s：等待 %d 秒（该账号累计等待 %d 秒）" % (label, wait, stats["waited"] + wait), flush=True)
    time.sleep(wait)
    stats["waited"] += wait

def _request_with_retry(account, action, stats, deadline):
    """One status/claim request with retry on throttling or transient transport failures.

    Only "status" (read-only) and "claim" (idempotent; a retry after a lost response
    surfaces as already-checked-in on the next status) go through here. A permanent
    rejection or an expired token is never retried blindly.
    """
    for attempt in range(MAX_CLAIM_ATTEMPTS):
        try:
            return request_checkin(account, action)
        except (SoftLimit, TransientError) as transient:
            stats["retries"] += 1
            if attempt == MAX_CLAIM_ATTEMPTS - 1:
                raise CheckinError("%s（已重试 %d 次，稍后再试）" % (transient, MAX_CLAIM_ATTEMPTS)) from None
            _sleep_within(retry_wait(attempt, transient.retry_after), stats, deadline,
                          "%s，重试 %d/%d" % (transient, attempt + 1, MAX_CLAIM_ATTEMPTS))

def checkin(account, accounts, deadline=None, stats=None):
    """Check one account and return the result message.

    stats (optional dict) accumulates retries/waited across both the status and claim phases,
    so callers can report it even when this raises.
    """
    if stats is None:
        stats = {"retries": 0, "waited": 0}
    expires = expiry(account)
    refreshed = False
    if expires and expires <= time.time() + 7200:
        refreshed = refresh_with_retry(account, accounts, stats, deadline)
    try:
        status = _request_with_retry(account, "status", stats, deadline)
    except ExpiredToken:
        if refreshed:
            raise CheckinError("续期后认证仍失败；停止本次请求并检查授权") from None
        refreshed = refresh_with_retry(account, accounts, stats, deadline)
        status = _request_with_retry(account, "status", stats, deadline)
    state = checked(status)
    if state is True:
        return "今日已签到"
    if state is not False:
        raise CheckinError("未识别账号签到状态；为避免误领已停止")
    if status.get("enable") is False:
        raise CheckinError("服务端未开放签到")
    if status.get("did_checked_in") is True:
        raise CheckinError("设备今日已有签到记录")
    def _already_checked_safe():
        try:
            return checked(_request_with_retry(account, "status", stats, deadline)) is True
        except CheckinError:
            return False

    for attempt in range(MAX_CLAIM_ATTEMPTS):
        try:
            request_checkin(account, "claim")
            break
        except (SoftLimit, TransientError) as transient:
            stats["retries"] += 1
            # Claim #1 may have committed server-side even when its response timed out.
            if _already_checked_safe():
                return "签到成功"
            if attempt == MAX_CLAIM_ATTEMPTS - 1:
                raise CheckinError("%s（已重试 %d 次，稍后再试）" % (transient, MAX_CLAIM_ATTEMPTS)) from None
            _sleep_within(retry_wait(attempt, transient.retry_after), stats, deadline,
                          "领取失败（%s），重试 %d/%d" % (transient, attempt + 1, MAX_CLAIM_ATTEMPTS))
        except CheckinError:
            # A business rejection right after a possibly committed claim may just be "already claimed".
            if _already_checked_safe():
                return "签到成功"
            raise
    # The claimed state may lag slightly behind the claim response: poll briefly before declaring failure.
    for attempt in range(CONFIRM_ATTEMPTS):
        if checked(_request_with_retry(account, "status", stats, deadline)) is True:
            return "签到成功"
        if attempt < CONFIRM_ATTEMPTS - 1 and CONFIRM_DELAY_SECONDS:
            left = _budget_left(deadline)
            if left is not None and left - SAFETY_MARGIN_SECONDS < CONFIRM_DELAY_SECONDS:
                break
            print("领取响应已返回，%d 秒后再次确认签到状态（%d/%d）" % (CONFIRM_DELAY_SECONDS, attempt + 2, CONFIRM_ATTEMPTS), flush=True)
            time.sleep(CONFIRM_DELAY_SECONDS)
            stats["waited"] += CONFIRM_DELAY_SECONDS
    raise CheckinError("未能确认签到成功（领取请求已发出，状态暂未确认；下次运行会以状态查询为准，已签到不会重复领取）")

def configure():
    from local_auth import select_device, CheckinError as LocalAuthError
    print("请准备自己的合法 Trae CN OAuth 凭证；设备号将自动检测。")
    accounts = []
    while True:
        source = int(input("客户端（1=TRAE CN，2=SOLO CN）：").strip())
        if source not in CLIENTS:
            raise CheckinError("客户端类型无效")
        try:
            device, _ = select_device({a["deviceId"] for a in accounts}, source)
        except LocalAuthError as error:
            raise CheckinError(str(error)) from None
        at = getpass.getpass("Access Token: ").strip()
        rt = getpass.getpass("Refresh Token: ").strip()
        uid = uid_from(at) or input("账号 UID: ").strip()
        accounts.append({"uid": uid, "accessToken": at, "refreshToken": rt,
                         "deviceId": device, "req_source": source})
        if input("继续添加账号？[y/N] ").strip().lower() != "y":
            break
    validate(accounts)
    print("以下凭证仅复制到私有仓库 Secret：")
    for account in accounts:
        fields = [account["uid"], account["accessToken"], account["refreshToken"],
                  account["deviceId"], str(account["req_source"])]
        if any(":" in field or "\n" in field or "\r" in field for field in fields):
            raise CheckinError("凭证包含不支持的分隔符")
        print(":".join(fields))

def main():
    if sys.argv[1:] == ["--configure"]:
        configure()
        return 0
    if os.getenv("TRAE_PRIVATE_REPO") != "true" or os.getenv("GITHUB_ACTIONS") != "true":
        raise CheckinError("禁止在公开仓库运行")
    accounts = load_accounts()
    if not STATE.exists():
        save(accounts)
    # One wall-clock wait budget shared by every account and every sleep below.
    deadline = (time.monotonic() + TOTAL_WAIT_BUDGET_SECONDS) if TOTAL_WAIT_BUDGET_SECONDS else None
    startup_waited = 0
    if RUN_JITTER_MAX_SECONDS:
        jitter = random.randint(0, RUN_JITTER_MAX_SECONDS)
        left = _budget_left(deadline)
        if left is not None:
            jitter = min(jitter, max(0, int(left - SAFETY_MARGIN_SECONDS)))
        if jitter > 0:
            print("启动错峰：%d 秒后开始（在调度窗口内随机抖动）" % jitter, flush=True)
            time.sleep(jitter)
            startup_waited += jitter
    rows = []
    for index, account in enumerate(accounts, 1):
        stats = {"retries": 0, "waited": startup_waited}
        startup_waited = 0
        if index > 1 and ACCOUNT_STAGGER_MAX_SECONDS:
            stagger = random.randint(ACCOUNT_STAGGER_MIN_SECONDS, ACCOUNT_STAGGER_MAX_SECONDS)
            left = _budget_left(deadline)
            if left is not None:
                stagger = min(stagger, max(0, int(left - SAFETY_MARGIN_SECONDS)))
            if stagger > 0:
                print("账号间错峰：%d 秒后处理账号 %d" % (stagger, index), flush=True)
                time.sleep(stagger)
                stats["waited"] += stagger
        account_deadline = deadline
        if deadline is not None:
            # Fair slice of the shared budget per remaining account, so one starved
            # account cannot consume all the retries budget of accounts behind it.
            # Any slice left unused by this account is redistributed automatically.
            left_now = max(0, deadline - time.monotonic())
            remaining_accounts = len(accounts) - index + 1
            share = left_now / remaining_accounts
            account_deadline = time.monotonic() + share
            print("账号 %d 等待预算：%d 秒（全局剩余 %d 秒由 %d 个账号分配）" % (index, int(share), int(left_now), remaining_accounts), flush=True)
        try:
            message = checkin(account, accounts, account_deadline, stats)
        except CheckinError as error:
            message = "失败：" + str(error)
            # Failed messages usually already carry their retry count or elapsed wait; only add what is missing.
            suffix = f"（累计等待 {stats['waited']} 秒）" if stats["waited"] and "已等待" not in message else ""
            print(f"账号 {index}: {message}{suffix}")
            rows.append((index, message, stats))
            if isinstance(error, StateWriteError):
                break
            continue
        suffix = f"（重试 {stats['retries']} 次，等待 {stats['waited']} 秒）" if stats["retries"] or stats["waited"] else ""
        print(f"账号 {index}: {message}{suffix}")
        rows.append((index, message, stats))
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as report:
            report.write("## Trae CN 每日签到\n\n")
            for index, message, stats in rows:
                suffix = f"（重试 {stats['retries']} 次，等待 {stats['waited']} 秒）" if stats["retries"] or stats["waited"] else ""
                report.write(f"- 账号 {index}: {message}{suffix}\n")
            report.write("\n重试与等待：共重试 %d 次、等待 %d 秒（%d 账号共享等待预算 %d 秒）。\n"
                         % (sum(s["retries"] for _, _, s in rows), sum(s["waited"] for _, _, s in rows),
                            len(accounts), TOTAL_WAIT_BUDGET_SECONDS))
    return int(len(rows) != len(accounts) or any(message.startswith("失败") for _, message, _ in rows))

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckinError, ValueError, OSError, KeyError) as error:
        print(str(error) if isinstance(error, CheckinError) else "配置或运行异常，请检查输入")
        sys.exit(1)
