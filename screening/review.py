"""对明确的发现作独立处置及与实际缓解效果绑定的限时例外。"""

import json

from . import detect, measures, package, policy
from .input import choose, digest, encode, fields, identifier, integer, need, text


def _package_owner(desk, scan):
    record, _ = package.load(desk, scan["package"], scan["package_revision"])
    return desk.find("SELECT * FROM members WHERE id=?", (record["owner"],), "素材维护人")


def _decision(desk, scan, finding):
    return desk.row("SELECT * FROM decisions WHERE scan=? AND finding=?", scan["id"], finding)


def review_finding(desk, actor, at, body):
    fields(body, ("scan", "finding", "decision", "rationale"))
    scan = detect.details(desk, actor, body["scan"])
    finding = detect.finding(desk, scan, body["finding"])
    actor.require_independent(_package_owner(desk, scan)["organization"])
    need(at >= scan["checked_at"], "time", "处置时点不能早于扫描")
    label = choose(body["decision"], ("must-fix", "acknowledged", "reviewed-risk"), "处置")
    reason = text(body["rationale"], "复核依据", 1500)
    if not finding["blocking"]:
        need(label == "acknowledged", "decision", "非阻断发现只能确认知悉")
    elif not finding["waivable"]:
        need(label == "must-fix", "decision", "不可例外的发现必须修复")
    else:
        need(label in {"must-fix", "reviewed-risk"}, "decision", "阻断发现必须修复或进入例外复核")
    existing = _decision(desk, scan, finding["id"])
    if existing:
        need((existing["actor"], existing["decision"], existing["rationale"]) == (actor.id, label, reason),
             "conflict", "同次扫描的复核结论不可改写")
        return {**existing, "replayed": True}
    desk.change("INSERT INTO decisions VALUES (?,?,?,?,?,?)",
                scan["id"], finding["id"], label, actor.id, reason, at)
    desk.event(actor, at, "review-finding", scan["id"], finding=finding["id"], decision=label)
    return {"scan": scan["id"], "finding": finding["id"], "decision": label, "replayed": False}


def request_exception(desk, actor, at, body):
    fields(body, ("id", "scan", "finding", "expires", "justification",
                  "package_digest", "delivery", "measures"), ("control",))
    id_value = identifier(body["id"], "例外编号")
    scan = detect.details(desk, actor, body["scan"])
    finding = detect.finding(desk, scan, body["finding"])
    owner = _package_owner(desk, scan)
    need(owner["id"] == actor.id, "permissions", "例外申请须由该版素材维护人提交")
    need(at >= scan["checked_at"], "time", "例外申请早于扫描")
    need(finding["blocking"] and finding["waivable"], "decision", "该发现没有可申请的例外")
    rule = policy.read(desk, scan["channel"], scan["policy_revision"])
    need(digest(body["package_digest"], "发行包摘要") == json.loads(scan["result"])["package_digest"],
         "integrity", "例外申请的发行包与扫描对应的内容不符")
    delivery = measures.parse_delivery(body["delivery"])
    items = measures.parse_measures(body["measures"])
    narrative = text(body["control"], "暂行管控说明", 1500) if "control" in body else None
    # 申请时即在当前准备交付的内容和启用能力上核验措施真实生效。
    measures.validate_request(desk, scan, finding, delivery, items)
    document = {
        "package_digest": body["package_digest"],
        "expires": integer(body["expires"], "例外到期"),
        "justification": text(body["justification"], "申请原因"),
        "delivery": delivery,
        "measures": items,
        "control": narrative,
    }
    previous = desk.row("SELECT * FROM exceptions WHERE id=?", id_value)
    if previous:
        need((previous["scan"], previous["finding"], previous["requested_by"], previous["request_body"]) ==
             (scan["id"], finding["id"], actor.id, encode(document)),
             "conflict", "例外编号已绑定另一次申请")
        return {"id": id_value, "replayed": True}
    integer(document["expires"], "例外到期", at + 1, at + rule["exception_limit"])
    desk.change(
        "INSERT INTO exceptions"
        "(id,scan,finding,requested_by,request_body,approved_by,approved_at,revoked_at,revoke_reason,"
        "target_scan,target_revision,target_digest,delivery_body,measures_body,surface_body,surface_digest,"
        "lapsed_at,lapse_reason) VALUES (?,?,?,?,?,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)",
        id_value, scan["id"], finding["id"], actor.id, encode(document),
    )
    desk.event(actor, at, "request-exception", id_value, scan=scan["id"],
               finding=finding["id"], expires=document["expires"], delivery=delivery)
    return {"id": id_value, "expires": document["expires"], "delivery": delivery,
            "measures": items, "replayed": False}


def _exception(desk, actor, raw):
    id_value = identifier(raw, "例外编号")
    row = desk.find("SELECT * FROM exceptions WHERE id=?", (id_value,), "例外")
    return row, detect.details(desk, actor, row["scan"]), json.loads(row["request_body"])


def _approve_freeze(desk, scan, row, request, at):
    finding = detect.finding(desk, scan, row["finding"])
    # 核准前按当前库内事实再次复算措施与残余风险，不接受过期申报。
    target_pkg, target_bundle, target_scan, measure = measures.validate_request(
        desk, scan, finding, request["delivery"], request["measures"],
    )
    rule = policy.read(desk, target_scan["channel"])
    need(rule["allow_exceptions"], "decision", "当前渠道策略已不允许临时例外")
    need(target_scan["policy_revision"] == rule["revision"], "stale", "目标审查需按当前策略重新扫描")
    feed = desk.row("SELECT sequence FROM catalogue ORDER BY sequence DESC LIMIT 1")
    need(feed is not None and target_scan["catalog_sequence"] == feed["sequence"],
         "stale", "目标审查需按当前公告基线重新扫描")
    surface, surface_digest = measures.control_surface(
        target_bundle, request["delivery"]["channel"], request["measures"],
    )
    return {
        "target_scan": target_scan["id"],
        "target_revision": request["delivery"]["revision"],
        "target_digest": target_pkg["digest"],
        "delivery_body": encode(request["delivery"]),
        "measures_body": encode(request["measures"]),
        "surface_body": encode(surface),
        "surface_digest": surface_digest,
    }


def approve_exception(desk, actor, at, body):
    fields(body, ("id",))
    row, scan, request = _exception(desk, actor, body["id"])
    owner = _package_owner(desk, scan)
    actor.require_independent(owner["organization"])
    decision = _decision(desk, scan, row["finding"])
    need(decision is not None and decision["decision"] == "reviewed-risk", "decision", "需先经独立风险复核")
    checker = desk.find("SELECT * FROM members WHERE id=?", (decision["actor"],), "风险复核人")
    need(checker["enabled"], "permissions", "风险复核人已停用")
    actor.require_independent(checker["organization"])
    need(decision["decided_at"] <= at < request["expires"], "time", "例外不在可批准时段")
    need(row["revoked_at"] is None and row["lapsed_at"] is None, "decision", "例外已撤回或已失效")
    if row["approved_by"] is not None:
        need(row["approved_by"] == actor.id, "conflict", "例外已由其他经办批准")
        return {"id": row["id"], "approved": True, "replayed": True}
    frozen = _approve_freeze(desk, scan, row, request, at)
    desk.change(
        "UPDATE exceptions SET approved_by=?,approved_at=?,target_scan=?,target_revision=?,target_digest=?,"
        "delivery_body=?,measures_body=?,surface_body=?,surface_digest=? WHERE id=?",
        actor.id, at, frozen["target_scan"], frozen["target_revision"], frozen["target_digest"],
        frozen["delivery_body"], frozen["measures_body"], frozen["surface_body"],
        frozen["surface_digest"], row["id"],
    )
    desk.event(actor, at, "approve-exception", row["id"], scan=scan["id"],
               expires=request["expires"], target_scan=frozen["target_scan"],
               surface_digest=frozen["surface_digest"])
    return {"id": row["id"], "approved": True,
            "surface_digest": frozen["surface_digest"], "replayed": False}


def revoke_exception(desk, actor, at, body):
    fields(body, ("id", "reason"))
    row, scan, _ = _exception(desk, actor, body["id"])
    reason = text(body["reason"], "撤回原因")
    if row["revoked_at"] is not None:
        need(reason == row["revoke_reason"], "conflict", "例外已按其他原因撤回")
        return {"id": row["id"], "revoked_at": row["revoked_at"], "replayed": True}
    need(row["approved_at"] is None or at >= row["approved_at"], "time", "撤回时间早于批准")
    desk.change("UPDATE exceptions SET revoked_at=?,revoke_reason=? WHERE id=?", at, reason, row["id"])
    desk.event(actor, at, "revoke-exception", row["id"], scan=scan["id"])
    return {"id": row["id"], "revoked_at": at, "replayed": False}


def lapse_exception(desk, actor, at, body):
    """登记某次改版破坏了措施前提；批准未到期也立即阻断受影响交付。"""
    fields(body, ("id", "reason"))
    row, scan, _ = _exception(desk, actor, body["id"])
    reason = choose(body["reason"], measures.LAPSE_REASONS, "失效原因")
    need(row["approved_at"] is not None and row["revoked_at"] is None and row["lapsed_at"] is None,
         "state", "只能对已批准且未撤回、未失效的例外登记失效")
    check = measures.revalidate(desk, row, at)
    need(check["state"] == reason, "decision", f"当前持续核验结论为 {check['state']}，与登记原因不符")
    desk.change("UPDATE exceptions SET lapsed_at=?,lapse_reason=? WHERE id=?", at, reason, row["id"])
    desk.event(actor, at, "lapse-exception", row["id"], scan=scan["id"],
               reason=reason, evidence=check.get("evidence"))
    return {"id": row["id"], "lapsed_at": at, "reason": reason, "evidence": check.get("evidence")}


def covers(scan, exception):
    """例外只能覆盖其申请并经核准的受限发行范围，不能放开原公开风险路径。

    作用范围（渠道、入口、组件能力、素材结构）一致的后续版次（例如只改正文
    无关字幕）可继续受同一条短期限制覆盖；结构面被破坏时持续核验会先阻断。
    """
    delivery = exception["delivery"]
    return (
        delivery["channel"] == scan["channel"]
        and delivery["revision"] <= scan["package_revision"]
    )


def status(desk, actor, _at, body):
    fields(body, ("id",))
    row, scan, request = _exception(desk, actor, body["id"])
    actor.require_scope(scan["channel"])
    finding = detect.finding(desk, scan, row["finding"])
    record = {
        "id": row["id"],
        "scan": scan["id"],
        "channel": scan["channel"],
        "finding": {
            "id": finding["id"],
            "category": finding["category"],
            "subject": finding["subject"],
            "severity": finding["severity"],
            "evidence": finding["evidence"],
        },
        "requested_by": row["requested_by"],
        "expires": request["expires"],
        "justification": request["justification"],
        "delivery": request["delivery"],
        "measures": request["measures"],
        "approved_by": row["approved_by"],
        "approved_at": row["approved_at"],
        "surface_digest": row["surface_digest"],
        "revoked_at": row["revoked_at"],
        "lapsed_at": row["lapsed_at"],
        "lapse_reason": row["lapse_reason"],
    }
    if row["approved_by"] is not None:
        record["revalidation"] = measures.revalidate(desk, row, _at)
    return record


def summary(desk, actor, _at, body):
    fields(body, ("scan",))
    scan = detect.details(desk, actor, body["scan"])
    decisions = desk.rows("SELECT * FROM decisions WHERE scan=? ORDER BY finding", scan["id"])
    rows = desk.rows("SELECT * FROM exceptions WHERE scan=? ORDER BY id", scan["id"])
    return {
        "scan": scan["id"],
        "decisions": decisions,
        "exceptions": [
            {**{key: value for key, value in row.items()
                if key not in {"request_body", "delivery_body", "measures_body", "surface_body"}},
             "request": json.loads(row["request_body"]),
             "surface": json.loads(row["surface_body"]) if row["surface_body"] else None}
            for row in rows
        ],
    }
