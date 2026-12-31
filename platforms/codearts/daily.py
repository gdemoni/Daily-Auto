#!/usr/bin/env python3
"""Huawei Cloud CodeArts daily check-in.

Supports two credential shapes in CODEARTS_ACCOUNTS (JSON array):
  1. Plugin OAuth credential (dsh-get-it-for-free):
       {name, access_key_id, secret_access_key, security_token, expires_at,
        refresh_token, code_verifier, dpop_private_key_jwk}
     security_token is sent as x-security-token and signed; when the STS
     credential is within 30 minutes of expiry (or the gateway answers
     APIG.0602 expired) it is renewed through sts.cn-north-4.myhuaweicloud.com
     with a DPoP proof (ES256, pure-stdlib P-256). Rotated credentials are
     written back to codearts_refresh_tokens.json in the private repository.
  2. Static IAM access key: {ak, sk} (legacy, unchanged behaviour).
"""
import base64
import datetime as dt
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlencode

HOST = "snap-access.cn-north-4.myhuaweicloud.com"
STS_HOST = "sts.cn-north-4.myhuaweicloud.com"
STS_PATH = "/v1/oauth2/tokens"
STS_CLIENT_ID = "codearts-agent"
ALGORITHM = "SDK-HMAC-SHA256"
STATE = Path("codearts_refresh_tokens.json")
EARLY_REFRESH_SECONDS = 30 * 60


class CheckinError(Exception):
    pass


class AuthRejected(CheckinError):
    """The temporary security token is missing/expired/rejected; renew and retry."""


class StateWriteError(CheckinError):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------
# P-256 ECDSA (pure Python) for the DPoP proof
# --------------------------------------------------------------------------
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    return x3, (lam * (x1 - x3) - y1) % P256_P


def _point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_int(text):
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return int.from_bytes(raw, "big")


def _jwk_coords(jwk, field):
    raw = base64.urlsafe_b64decode(jwk[field] + "=" * (-len(jwk[field]) % 4))
    return int.from_bytes(raw, "big")


def sign_dpop(jwk, htm, htu):
    """ES256 DPoP proof, same shape as the plugin's signDpop()."""
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise CheckinError("DPoP key is not P-256")
    d = _jwk_coords(jwk, "d")
    header = {"alg": "ES256", "typ": "dpop+jwt", "jwk": {"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"]}}
    payload = {"htm": htm, "htu": htu, "iat": int(time.time()), "jti": secrets.token_hex(32)}
    signing_input = _b64url(json.dumps(header, separators=(",", ":")).encode()) + "." + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    digest = int.from_bytes(hashlib.sha256(signing_input.encode()).digest(), "big")
    while True:
        k = secrets.randbelow(P256_N - 1) + 1
        point = _point_mul(k, (P256_GX, P256_GY))
        r = point[0] % P256_N
        if r == 0:
            continue
        s = pow(k, -1, P256_N) * (digest + r * d) % P256_N
        if s == 0:
            continue
        break
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return signing_input + "." + _b64url(sig)


# --------------------------------------------------------------------------
# Huawei SNAP signed requests
# --------------------------------------------------------------------------
def _sdk_date(now=None):
    return (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")


def _canonical(method, path, query, headers, payload_hash):
    names = sorted(headers)
    lines = "\n".join("%s:%s" % (k, headers[k]) for k in names)
    uri = path if path.endswith("/") else path + "/"
    return "\n".join([method, uri, query, lines, "", ";".join(names), payload_hash])


def _sign(ak, sk, method, path, query, headers, payload_hash, date):
    canonical = _canonical(method, path, query, headers, payload_hash)
    to_sign = "\n".join((ALGORITHM, date, sha256(canonical.encode())))
    return hmac.new(sk.encode(), to_sign.encode(), hashlib.sha256).hexdigest()


def _request(method, path, query, headers, body, timeout=30):
    target = path + ("?" + query if query else "")
    conn = http.client.HTTPSConnection(HOST, timeout=timeout)
    try:
        conn.request(method, target, body=body if body else None, headers=headers)
        response = conn.getresponse()
        status = response.status
        raw = response.read(1024 * 1024 + 1)
    except (OSError, http.client.HTTPException):
        raise CheckinError("网络异常，停止本轮") from None
    finally:
        conn.close()
    if len(raw) > 1024 * 1024:
        raise CheckinError("响应过大")
    text = raw.decode("utf-8", "replace")
    return status, text


def signed_request(account, method, path, query="", payload=None, now=None):
    """Return (status, text) for a SNAP call signed per the plugin's signRequestHuawei."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") if payload is not None else b""
    date = _sdk_date(now)
    if account.get("_mode") == "oauth":
        headers = {"host": HOST, "x-sdk-date": date, "x-sdk-content-sha256": sha256(body), "x-security-token": account["security_token"]}
        if method != "GET":
            headers["content-type"] = "application/json"
        signature = _sign(account["access_key_id"], account["secret_access_key"], method, path, query, headers, headers["x-sdk-content-sha256"], date)
        names = ";".join(sorted(headers))
        send = {k: v for k, v in headers.items() if k != "host"}
        send["Authorization"] = "%s Access=%s,SignedHeaders=%s,Signature=%s" % (ALGORITHM, account["access_key_id"], names, signature)
        send["Agent-Type"] = "PromptCenter"
        send["X-Language"] = "zh-cn"
    else:
        headers = {"host": HOST, "content-type": "application/json", "x-sdk-date": date, "agent-type": "PromptCenter"}
        payload_hash = sha256(body)
        signature = _sign(account["ak"], account["sk"], method, path, query, headers, payload_hash, date)
        names = ";".join(sorted(headers))
        send = dict(headers)
        send["Authorization"] = "%s Access=%s, SignedHeaders=%s, Signature=%s" % (ALGORITHM, account["ak"], names, signature)
    return _request(method, path, query, send, body if method != "GET" else b"")


def _is_token_expired(status, text):
    return status == 400 and "APIG.0602" in text and re.search(r"expired", text, re.I) is not None


def _classify(status, text, what):
    if status in (401, 403) or _is_token_expired(status, text):
        raise AuthRejected("%s 鉴权被拒（HTTP %s）" % (what, status))
    if status != 200:
        raise CheckinError("%s HTTP %s，停止本轮" % (what, status))
    try:
        doc = json.loads(text)
    except ValueError:
        raise CheckinError("%s 响应不是 JSON" % what) from None
    if not isinstance(doc, dict):
        raise CheckinError("%s 响应格式未知" % what)
    if "code" in doc and str(doc["code"]) not in ("0", "200"):
        raise CheckinError("%s 服务端业务拒绝：%s" % (what, str(doc["code"])[:12]))
    return doc


# --------------------------------------------------------------------------
# OAuth (STS temporary credential) renewal
# --------------------------------------------------------------------------
def _expiry_epoch(value):
    if isinstance(value, str) and value:
        try:
            return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def needs_refresh(account, now=None):
    if not account.get("refresh_token"):
        return False
    if os.getenv("CODEARTS_FORCE_REFRESH", "").strip().lower() == "true":
        return True
    expires = _expiry_epoch(account.get("expires_at"))
    if expires is None:
        return True
    return expires - (now or time.time()) <= EARLY_REFRESH_SECONDS


def refresh_credential(account):
    """Exchange the refresh_token for a new STS credential (DPoP bound)."""
    jwk = account.get("dpop_private_key_jwk")
    if not isinstance(jwk, dict) or not account.get("refresh_token") or not account.get("code_verifier"):
        raise CheckinError("缺少续期材料（refresh_token/code_verifier/dpop key），需重新登录")
    dpop = sign_dpop(jwk, "POST", "https://%s%s" % (STS_HOST, STS_PATH))
    form = urlencode({
        "client_id": STS_CLIENT_ID,
        "code_verifier": account["code_verifier"],
        "grant_type": "refresh_token",
        "refresh_token": account["refresh_token"],
    }).encode()
    conn = http.client.HTTPSConnection(STS_HOST, timeout=25)
    try:
        conn.request("POST", STS_PATH, body=form, headers={"DPoP": dpop, "Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        status = response.status
        raw = response.read(1024 * 256)
    except (OSError, http.client.HTTPException):
        raise CheckinError("续期网络异常") from None
    finally:
        conn.close()
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        data = None
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("credentials"), dict):
        code = str((data or {}).get("error_code", "")) if isinstance(data, dict) else ""
        terminal = isinstance(data, dict) and (data.get("error") == "invalid_grant" or "ExpiredRefreshToken" in code or re.search(r"STS5\.1806|has been used|invalid refresh token", str(data.get("error_msg", "")), re.I) is not None)
        raise CheckinError("STS 续期失败 HTTP %s%s%s" % (status, (" " + code) if code else "", "（refresh_token 已失效，需要重新登录）" if terminal else ""))
    creds = data["credentials"]
    account.update({
        "access_key_id": creds.get("access_key_id", ""),
        "secret_access_key": creds.get("secret_access_key", ""),
        "security_token": creds.get("security_token", ""),
        "expires_at": creds.get("expiration", ""),
        "refresh_token": data.get("refresh_token") or account["refresh_token"],
        "code_verifier": account["code_verifier"],
        "dpop_private_key_jwk": jwk,
    })
    if not account["access_key_id"] or not account["secret_access_key"] or not account["security_token"]:
        raise CheckinError("STS 续期响应缺少临时凭据")
    return account


# --------------------------------------------------------------------------
# Check-in flow (same as the plugin's claimCodeArtsDailyCheckin)
# --------------------------------------------------------------------------
def _call(account, method, path, query="", payload=None):
    status, text = signed_request(account, method, path, query, payload)
    return _classify(status, text, path)


def package_info(account):
    doc = _call(account, "GET", "/snap-manager/v1/statistics/plugin")
    pkg = doc.get("package") or (doc.get("data") or {}).get("package") or {}
    return pkg if isinstance(pkg, dict) else {}


def activities(account):
    doc = _call(account, "GET", "/v1/ops/delivery", "channel=IDE")
    data = doc.get("data") if isinstance(doc.get("data"), dict) else doc
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise CheckinError("活动列表格式未知")
    return [item for item in items if isinstance(item, dict)]


def find_activity(items):
    found = [item for item in items if item.get("type") == "USER_LOGIN"]
    if len(found) != 1:
        raise CheckinError("找不到唯一每日签到活动，停止请求")
    return found[0]


def checkin(account, status_only=False):
    pkg = package_info(account)
    if str(pkg.get("is_credit_package", "")).lower() != "true":
        if str(pkg.get("is_token_package", "")).lower() == "true":
            return "Token 计费账号，不在积分活动范围"
        return "非积分计费账号，不在积分活动范围"
    item = find_activity(activities(account))
    cid = item.get("campaignId")
    state = str(item.get("status") or "")
    claimable = item.get("claimable") is True
    if not claimable:
        if state in ("CLAIMED", "CONFIRMED", "CONSUMED"):
            return "今日已签到（%s）" % state
        return "当前不可领取（status=%s）" % (state or "unknown")
    if status_only:
        return "可领取（仅查询）"
    if not isinstance(cid, (int, str)) or isinstance(cid, bool) or str(cid) == "":
        raise CheckinError("活动 ID 无效")
    claim = _call(account, "POST", "/v1/ops/claim", payload={"campaignId": cid, "channel": "IDE"})
    data = claim.get("data") if isinstance(claim.get("data"), dict) else {}
    if data.get("id") is not None or claim.get("id") is not None:
        _call(account, "POST", "/v1/ops/confirm", payload={"campaignId": cid})
    final = find_activity(activities(account))
    if str(final.get("campaignId")) != str(cid):
        raise CheckinError("活动已变化，停止本轮")
    if str(final.get("status") or "") not in ("CLAIMED", "CONFIRMED", "CONSUMED"):
        raise CheckinError("未确认签到成功（status=%s）" % (final.get("status") or "unknown"))
    amount = item.get("benefitAmount")
    return "签到成功（%s）%s" % (final.get("status"), (" +%s 积分" % amount) if amount is not None else "")


# --------------------------------------------------------------------------
# Accounts, state persistence
# --------------------------------------------------------------------------
def _valid_secret(value):
    return isinstance(value, str) and value.strip() != "" and value.isascii() and not any(c.isspace() for c in value)


def normalize_account(raw):
    if not isinstance(raw, dict):
        raise CheckinError("账号格式错误")
    if "access_key_id" in raw:
        for key in ("access_key_id", "secret_access_key", "security_token"):
            if not _valid_secret(raw.get(key)):
                raise CheckinError("OAuth 凭据字段无效：" + key)
        if not isinstance(raw.get("refresh_token", ""), str):
            raise CheckinError("OAuth 凭据字段无效：refresh_token")
        account = dict(raw)
        account["_mode"] = "oauth"
        return account
    for key in ("ak", "sk"):
        if not _valid_secret(raw.get(key)):
            raise CheckinError("密钥字段无效：" + key)
    account = {"ak": raw["ak"], "sk": raw["sk"], "_mode": "iam"}
    if raw.get("name"):
        account["name"] = str(raw["name"])
    return account


def load_accounts():
    if STATE.exists():
        data = json.loads(STATE.read_text(encoding="utf-8"))
        if not isinstance(data, list) or not data:
            raise CheckinError("状态文件损坏：需要非空账号数组")
        return [normalize_account(item) for item in data]
    try:
        raw = json.loads(os.environ.get("CODEARTS_ACCOUNTS", "[]"))
    except ValueError:
        raise CheckinError("CODEARTS_ACCOUNTS JSON 格式错误") from None
    if not isinstance(raw, list) or not raw:
        raise CheckinError("请配置非空 CODEARTS_ACCOUNTS JSON 数组")
    return [normalize_account(item) for item in raw]


def _git(*args):
    import subprocess
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode:
        raise StateWriteError("无法回写 CodeArts 令牌状态（git %s 失败）" % args[0])


def persist_state(accounts):
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("CODEARTS_PRIVATE_REPO") != "true":
        return
    data = json.dumps([{k: v for k, v in a.items() if not k.startswith("_")} for a in accounts], ensure_ascii=False, indent=2) + "\n"
    if STATE.exists() and STATE.read_text(encoding="utf-8") == data:
        return
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(data, encoding="utf-8")
    os.replace(tmp, STATE)
    _git("config", "user.name", "github-actions[bot]")
    _git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    _git("add", "-f", "--", str(STATE))
    _git("commit", "-m", "chore: update CodeArts token state [skip ci]", "--", str(STATE))
    _git("pull", "--rebase", "origin", os.environ["GITHUB_REF_NAME"])
    _git("push", "origin", "HEAD:refs/heads/" + os.environ["GITHUB_REF_NAME"])


def run_account(account, accounts, status_only):
    if account.get("_mode") != "oauth":
        return checkin(account, status_only)
    refreshed = False
    if needs_refresh(account):
        refresh_credential(account)
        persist_state(accounts)
        refreshed = True
    try:
        return checkin(account, status_only)
    except AuthRejected:
        if refreshed or not account.get("refresh_token"):
            raise CheckinError("临时令牌被拒且无法再续期，需要重新登录") from None
        refresh_credential(account)
        persist_state(accounts)
        return checkin(account, status_only)


def main():
    if os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("CODEARTS_PRIVATE_REPO") != "true":
        raise CheckinError("为保护凭据，只允许在私有 GitHub 仓库的 Actions 中运行")
    accounts = load_accounts()
    status_only = "--status" in sys.argv[1:] or os.environ.get("CODEARTS_STATUS_ONLY", "").lower() == "true"
    rows = []
    failed = 0
    for i, account in enumerate(accounts, 1):
        label = "账号 %d" % i
        name = account.get("name") or ""
        if isinstance(name, str) and name:
            label += "（%s）" % name[:32]
        try:
            message = run_account(account, accounts, status_only)
        except CheckinError as exc:
            message = "失败：" + str(exc)
            failed += 1
        line = "%s：%s" % (label, message)
        print(line)
        rows.append(line)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("## 华为码道每日签到\n\n" + "\n".join("- " + row for row in rows) + "\n")
    return int(failed > 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CheckinError as exc:
        print("error: " + str(exc))
        sys.exit(1)
