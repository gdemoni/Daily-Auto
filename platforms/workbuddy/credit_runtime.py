"""Credit-only automation. Remote task text is data, never executable code."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import os
import uuid

BASE = os.environ.get("WORKBUDDY_BASE_URL", "https://www.workbuddy.cn").rstrip("/")
BEIJING = timezone(timedelta(hours=8))


def number(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        result = Decimal(str(value))
        return result if result.is_finite() else None
    except (InvalidOperation, ValueError):
        return None


def display(value):
    value = number(value)
    if value is None:
        return "未知"
    text = format(value, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def api(session, path, payload=None):
    if payload is None:
        response = session.get(BASE + path, timeout=25)
    else:
        response = session.post(BASE + path, json=payload, timeout=25)
    try:
        result = response.json()
    except ValueError:
        # The gateway (APISIX) answers an expired/revoked session with an HTML
        # 401 page instead of JSON. Surface a readable cause instead of a bare
        # JSONDecodeError so the workflow log shows what actually happened.
        content_type = response.headers.get("Content-Type", "")
        kind = content_type.split(";")[0] or "non-JSON"
        if response.status_code in (401, 403):
            raise RuntimeError(
                "HTTP %d %s response: session expired or revoked; refresh the token or sign in again"
                % (response.status_code, kind)
            ) from None
        raise RuntimeError(
            "HTTP %d non-JSON response (%s)" % (response.status_code, kind)
        ) from None
    if not isinstance(result, dict):
        raise ValueError("invalid response")
    # The service also uses HTTP 400/403/409 for expected business outcomes,
    # including already checked-in, already redeemed and insufficient streak.
    if response.status_code not in (400, 403, 409) or result.get("code") in (None, 0, 200):
        response.raise_for_status()
    return result


def data(result):
    if result.get("code") not in (0, 200, None):
        raise ValueError("service rejected request")
    value = result.get("data")
    if not isinstance(value, dict):
        raise ValueError("missing response data")
    return value


def balance(session):
    """Missing/invalid capacities remain unknown; do not silently turn them into zero."""
    try:
        result = data(api(session, "/billing/meter/get-user-resource-summary", {}))
        packages = result.get("Packages")
        if not isinstance(packages, list) or not packages:
            raise ValueError("missing packages")
        rows = []
        for package in packages:
            if not isinstance(package, dict):
                raise ValueError("invalid package")
            # 国内版返回 credits，国际版同时出现 credit 与 credits，两者都是积分
            if package.get("CapacityUnit", "credits") not in ("credit", "credits"):
                continue
            row = {}
            for field, key in (("CycleRemainCapacity", "remaining"), ("CycleTotalCapacity", "total"), ("CycleUsedCapacity", "used")):
                row[key] = display(package.get(field))
            rows.append(row)
        remaining = [number(row["remaining"]) for row in rows]
        if not rows or any(v is None for v in remaining):
            raise ValueError("missing or invalid remaining capacity")
        total = sum(remaining, Decimal(0))
        return {"at": datetime.now(BEIJING).isoformat(), "remaining": display(total), "packages": rows}
    except Exception:
        return {"at": datetime.now(BEIJING).isoformat(), "remaining": "未知", "packages": [], "error": "余额查询失败"}


def task_list(session):
    tasks = data(api(session, "/v2/activity/growth/tasks")).get("tasks")
    if not isinstance(tasks, list):
        raise ValueError("invalid task list")
    seen = set()
    for task in tasks:
        if isinstance(task, dict):
            # 国际版任务使用 code/status 字段，统一成国内版的 task_code/accept_status
            if "task_code" not in task and isinstance(task.get("code"), str):
                task["task_code"] = task["code"]
            if "accept_status" not in task and isinstance(task.get("status"), str):
                task["accept_status"] = task["status"]
        code = task.get("task_code") if isinstance(task, dict) else None
        if not isinstance(code, str) or not code or len(code) > 100 or not code[0].isalnum() or any(not (c.isascii() and (c.isalnum() or c in "_.-")) for c in code) or code in seen:
            raise ValueError("invalid or duplicate task code")
        if not isinstance(task.get("accept_status"), str):
            raise ValueError("missing task status")
        seen.add(code)
    return tasks


def available(task):
    if task.get("locked"):
        return False
    now = datetime.now(BEIJING).timestamp()
    for field, end in (("valid_start", False), ("valid_end", True)):
        raw = task.get(field)
        if raw in (None, "", 0):
            continue
        try:
            stamp = number(raw)
            if stamp is not None:
                stamp = float(stamp)
                if stamp > 1e11:
                    stamp /= 1000
            else:
                date = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
                if date.tzinfo is None:
                    date = date.replace(tzinfo=BEIJING)
                if len(str(raw)) == 10 and end:
                    date += timedelta(days=1)
                stamp = date.timestamp()
            if (end and now >= stamp) or (not end and now < stamp):
                return False
        except (ValueError, TypeError, OverflowError):
            return False
    return True


def reward(result, field):
    value = data(result)
    amount = number(value.get(field))
    return {"status": "success", "credits": display(amount) if amount is not None and amount >= 0 else "未知"}


def sign_in(session):
    result = api(session, "/v2/billing/meter/daily-checkin", {})
    inner = result.get("data") or {}
    if isinstance(inner, dict) and (inner.get("already_checked_in") or inner.get("already_claimed")):
        return {"status": "already", "credits": "0"}
    if result.get("code") not in (0, 200) and "已签到" in str(result.get("msg", "")):
        return {"status": "already", "credits": "0"}
    return reward(result, "credit")


def has_active_buddy(session):
    """Travel needs an active Buddy. Accounts without one get HTTP 403
    "no active buddy" from /travel/depart while /travel/status still says idle."""
    result = api(session, "/v2/activity/growth/buddy/visible")
    visible = result.get("data") if isinstance(result.get("data"), dict) else {}
    if result.get("code") not in (0, 200, None):
        # Visibility endpoint failed: fall through and let travel/status decide.
        return None
    return visible.get("has_buddy") is not False and visible.get("buddy_visible") is not False


def travel(session):
    if has_active_buddy(session) is False:
        return {"status": "skipped", "credits": "0", "reason": "no active buddy"}
    status = data(api(session, "/v2/activity/growth/buddy/travel/status"))
    if status.get("state") == "arrived":
        return reward(api(session, "/v2/activity/growth/buddy/travel/claim", {}), "reward_credit")
    if status.get("state") == "traveling" or status.get("daily_limit_reached"):
        return {"status": "waiting", "credits": "0"}
    if status.get("state") != "idle":
        return {"status": "skipped", "credits": "0"}
    if status.get("buddy_id") in (0, None):
        # Idle with buddy_id 0 means no active Buddy is assigned to travel.
        return {"status": "skipped", "credits": "0", "reason": "no active buddy"}
    locations = data(api(session, "/v2/activity/growth/buddy/travel/config")).get("locations") or []
    if locations and isinstance(locations[0], dict) and locations[0].get("id"):
        result = api(session, "/v2/activity/growth/buddy/travel/depart", {"location_id": locations[0]["id"]})
        if result.get("code") in (400, 403, 409) and "buddy" in str(result.get("msg", "")).lower():
            # Buddy disappeared between status and depart (or visibility was stale).
            return {"status": "skipped", "credits": "0", "reason": "no active buddy"}
        data(result)
        return {"status": "departed", "credits": "0"}
    return {"status": "skipped", "credits": "0"}


def redeem(session):
    streak = data(api(session, "/v2/activity/growth/streak")).get("streak") or {}
    days = number(streak.get("days"))
    amount = Decimal(0)
    complete = True
    for tier, minimum in (("7d", 7), ("14d", 14), ("28d", 28)):
        if days is None or days < minimum:
            continue
        result = api(session, "/v2/activity/growth/redeem", {"tier": tier, "client_token": "redeem-" + str(uuid.uuid4())})
        if result.get("code") in (403, 409):
            continue
        value = reward(result, "credit_granted")
        credits = number(value["credits"])
        if credits is None:
            complete = False
        else:
            amount += credits
    return {"status": "success", "credits": display(amount) if complete else "未知"}


def lottery(session):
    quota = data(api(session, "/v2/activity/growth/lottery/chances"))
    count = number(quota.get("balance", quota.get("chances", quota.get("remaining"))))
    if count is None or count <= 0:
        return {"status": "skipped", "credits": "0"}
    amount, complete = Decimal(0), True
    # Only consume server-issued free chances, at most 10 per run. Never buy chances.
    for _ in range(min(10, int(count))):
        result = data(api(session, "/v2/activity/growth/lottery/draw", {"client_token": "draw-" + str(uuid.uuid4())}))
        credits = next((number(result[key]) for key in ("credit_granted", "reward_credit", "credit") if key in result), None)
        if credits is None:
            complete = False
        else:
            amount += credits
    return {"status": "success", "credits": display(amount) if complete else "未知"}


def collect_tasks(session):
    """Discover all tasks; only claim completion already confirmed by the server."""
    manual, claimed, errors = [], [], []
    for task in task_list(session):
        code, status = task["task_code"], task["accept_status"]
        if status == "claimed" or not available(task):
            continue
        if status == "completed":
            # Recheck the live state before every claim.
            current = next((t for t in task_list(session) if t["task_code"] == code), None)
            if current is None or current["accept_status"] != "completed" or not available(current):
                continue
            try:
                result = data(api(session, "/v2/activity/growth/tasks/" + code + "/claim", {}))
                amount = "0" if result.get("already_claimed") else display(result.get("credit"))
                claimed.append({"task_code": code, "credits": amount})
            except Exception:
                errors.append(code)
        elif available(task):
            manual.append({"task_code": code, "title": " ".join(str(task.get("title", "")).split())[:120],
                           "reason": "没有已验证的免对话执行器，仅发现，不执行"})
    return {"status": "partial" if errors else "success", "claimed": claimed, "manual": manual, "errors": errors,
            "credits": display(sum((number(t["credits"]) or Decimal(0) for t in claimed), Decimal(0))) if not errors and all(number(t["credits"]) is not None for t in claimed) else "未知"}


def run_cycle(session, index, log, query_only=False):
    report = {"account_index": index, "before": balance(session), "operations": []}
    log("运行前可用积分：%s" % report["before"]["remaining"])
    if not query_only:
        for name, operation in (("签到", sign_in), ("旅行", travel), ("连登兑换", redeem), ("免费抽奖", lottery), ("任务发现与领奖", collect_tasks)):
            try:
                value = operation(session)
            except Exception as exc:
                value = {"status": "failed", "credits": "未知", "error": type(exc).__name__, "detail": str(exc)[:200]}
            report["operations"].append({"name": name, **value})
            log("%s：%s，本次积分 %s%s" % (name, value["status"], value.get("credits", "未知"),
                "，错误原因 " + value["detail"] if value.get("detail") else ""))
    report["after"] = balance(session)
    before, after = number(report["before"]["remaining"]), number(report["after"]["remaining"])
    report["delta"] = display(after - before) if before is not None and after is not None else "未知"
    values = [number(item.get("credits")) for item in report["operations"]]
    report["confirmed_rewards"] = display(sum((v for v in values if v is not None), Decimal(0)))
    report["rewards_complete"] = all(v is not None for v in values)
    report["ok"] = not report["before"].get("error") and not report["after"].get("error") and all(item["status"] not in ("failed", "partial") for item in report["operations"])
    log("运行前 %s → 运行后 %s；余额变化 %s；已确认奖励 %s%s" %
        (report["before"]["remaining"], report["after"]["remaining"], report["delta"], report["confirmed_rewards"], "" if report["rewards_complete"] else "（部分奖励金额未知）"))
    log("余额变化为两个查询时点之差，可能包含过期、其他使用及异步到账，不等于本脚本收入。")
    return report
