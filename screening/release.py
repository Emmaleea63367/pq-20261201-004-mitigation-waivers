"""裁决发行资格、生成发行件并核对内容。"""

import json

from . import catalog, detect, measures, package, policy, review
from .input import digest, encode, fields, file_name, hash_record, hash_text, identifier, integer, need, sequence, text


def _decision_state(desk, scan, finding, at):
    finding_id = finding["id"]
    if not finding["blocking"]:
        return {"finding": finding_id, "state": "notice", "exception": None, "revalidation": None}
    if not finding["waivable"]:
        return {"finding": finding_id, "state": "must-fix", "exception": None, "revalidation": None}
    disposition = desk.row("""
        SELECT d.decision,d.decided_at,m.enabled FROM decisions AS d JOIN members AS m ON m.id=d.actor
        WHERE d.scan=? AND d.finding=?
    """, scan["id"], finding_id)
    if disposition is None or not disposition["enabled"] or disposition["decided_at"] > at:
        return {"finding": finding_id, "state": "awaits-review", "exception": None, "revalidation": None}
    if disposition["decision"] != "reviewed-risk":
        return {"finding": finding_id, "state": "must-fix", "exception": None, "revalidation": None}
    rows = desk.rows("""
        SELECT e.*,m.enabled AS approver_enabled FROM exceptions AS e JOIN members AS m ON m.id=e.approved_by
        WHERE e.scan=? AND e.finding=? ORDER BY e.approved_at DESC,e.id
    """, scan["id"], finding_id)
    checks = [measures.revalidate(desk, row, at) for row in rows]
    effective = next((row for row, check in zip(rows, checks) if check["state"] == "effective"), None)
    if effective is None:
        latest = checks[0] if checks else {"state": "no-exception", "reason": None}
        return {"finding": finding_id, "state": "awaits-exception", "exception": None,
                "revalidation": latest}
    exception = {
        "id": effective["id"],
        "expires": json.loads(effective["request_body"])["expires"],
        "approved_by": effective["approved_by"],
        "delivery": json.loads(effective["delivery_body"]),
        "surface_digest": effective["surface_digest"],
    }
    if not review.covers(scan, exception):
        # 例外只覆盖申请的受限范围；原风险路径的公开件不能凭一份说明放行。
        return {"finding": finding_id, "state": "awaits-exception", "exception": None,
                "revalidation": {"state": "effective-elsewhere", "reason": "scope-mismatch",
                                 "delivery": exception["delivery"]}}
    return {"finding": finding_id, "state": "excepted", "exception": exception,
            "revalidation": next(check for row, check in zip(rows, checks) if row["id"] == effective["id"])}


def assess(desk, scan, at):
    result = json.loads(scan["result"])
    rule = policy.read(desk, scan["channel"])
    feed = catalog.head(desk)
    reasons = []
    if rule["revision"] != scan["policy_revision"]:
        reasons.append("policy-updated")
    if feed is None or feed["sequence"] != scan["catalog_sequence"]:
        reasons.append("catalogue-updated")
    if feed is None or not 0 <= at - feed["received_at"] < rule["catalog_max_age"]:
        reasons.append("catalogue-out-of-date")
    if not 0 <= at - scan["checked_at"] < rule["scan_max_age"]:
        reasons.append("scan-out-of-date")
    decisions = [_decision_state(desk, scan, item, at) for item in result["findings"]]
    active = [item["finding"] for item in decisions if item["state"] not in {"notice", "excepted"}]
    return {"scan": scan["id"], "package": scan["package"], "channel": scan["channel"],
            "eligible": not reasons and not active, "stale_reasons": reasons,
            "blocking": active, "decisions": decisions}


def status(desk, actor, at, body):
    fields(body, ("scan",))
    return assess(desk, detect.details(desk, actor, body["scan"]), at)


def _scope_exceptions(desk, scan, at):
    """找出交付范围（版次+渠道）落在本审查上的全部有效受限例外。"""
    result = []
    rows = desk.rows("SELECT * FROM exceptions WHERE approved_by IS NOT NULL ORDER BY approved_at DESC,id")
    for row in rows:
        check = measures.revalidate(desk, row, at)
        if check["state"] != "effective":
            continue
        exception = {
            "id": row["id"],
            "scan": row["scan"],
            "finding": row["finding"],
            "expires": json.loads(row["request_body"])["expires"],
            "delivery": check["delivery"],
            "measures": check["measures"],
            "surface_digest": row["surface_digest"],
        }
        if review.covers(scan, exception):
            result.append(exception)
    return result


def _emission(desk, scan, assessment, at, claimed):
    pkg, bundle = package.load(desk, scan["package"], scan["package_revision"])
    source = json.loads(scan["result"])
    covering = _scope_exceptions(desk, scan, at)
    if claimed:
        identifiers = {item["id"] for item in covering}
        need(set(claimed) == identifiers, "decision",
            "受限发行必须逐项声明覆盖该交付范围的有效例外，且不得夹带未核准例外")
    else:
        need(not covering, "decision", "该交付范围的放行依赖临时例外，发行时必须显式声明受限例外")
    allowed_names = None
    for exception in covering:
        for item in exception["measures"]:
            if item["kind"] == "restrict-assets":
                names = set(item["detail"]["allowed_assets"])
                allowed_names = names if allowed_names is None else allowed_names & names
    visible = package.visible_assets(bundle, scan["channel"])
    if allowed_names is not None:
        visible = [asset for asset in visible if asset["name"] in allowed_names]
    need(visible, "blocked", "受限范围未保留任何可发行素材")
    output = [
        {"name": asset["name"], "kind": asset["kind"], "sha256": asset["sha256"], "content": asset["content"]}
        for asset in visible
    ]
    review_entries = [
        {"finding": item["finding"], "exception": item["id"], "expires": item["expires"],
         "delivery": item["delivery"], "surface_digest": item["surface_digest"]}
        for item in covering
    ]
    return {
        "version": 1,
        "desk": desk.name,
        "package": pkg["id"],
        "revision": pkg["revision"],
        "package_digest": pkg["digest"],
        "channel": scan["channel"],
        "policy_digest": source["policy_digest"],
        "catalogue_digest": source["catalogue_digest"],
        "scan_digest": hash_record(source),
        "built_at": at,
        "restricted": bool(covering),
        "files": output,
        "review": review_entries,
    }


def issue(desk, actor, at, body):
    fields(body, ("id", "scan", "previous"), ("exceptions",))
    id_value = identifier(body["id"], "发布件")
    scan = detect.details(desk, actor, body["scan"])
    pkg, _ = package.load(desk, scan["package"], scan["package_revision"])
    owner = desk.find("SELECT organization FROM members WHERE id=?", (pkg["owner"],), "发行包维护人")
    actor.require_independent(owner["organization"])
    if body["previous"] is not None:
        digest(body["previous"], "上一个发布件摘要")
    claimed = body.get("exceptions")
    if claimed is not None:
        claimed = [identifier(item, "受限例外编号") for item in
                   sequence(claimed, "受限例外编号", minimum=1, limit=100)]
        need(len(set(claimed)) == len(claimed), "duplicate", "受限例外编号重复")
    assessment = assess(desk, scan, at)
    need(assessment["eligible"], "blocked", "当前规则下有未收口发现或审查依据失效")
    existing = desk.row("SELECT * FROM releases WHERE id=?", id_value)
    if existing:
        need(existing["scan"] == scan["id"] and existing["issued_by"] == actor.id
             and existing["retired_at"] is None, "conflict", "发布编号已用于其他或已停用的发布件")
        return {"id": id_value, "digest": existing["digest"], "replayed": True}
    old = desk.row("SELECT * FROM releases WHERE channel=? AND package=? AND retired_at IS NULL",
                   scan["channel"], scan["package"])
    need(body["previous"] == (old["digest"] if old else None), "conflict", "发布基线已被另一经办推进")
    previous_release = desk.row(
        "SELECT MAX(r.issued_at) AS latest_time,MAX(s.package_revision) AS highest_revision"
        " FROM releases r JOIN scans s ON r.scan=s.id WHERE r.channel=? AND r.package=?",
        scan["channel"], scan["package"],
    )
    if previous_release["highest_revision"] is not None:
        need(scan["package_revision"] >= previous_release["highest_revision"] and previous_release["latest_time"] <= at,
             "conflict", "不能倒退发布包版次或时点")
    if old:
        desk.change("UPDATE releases SET retired_at=?,retired_reason=? WHERE id=?", at, "superseded", old["id"])
    data = _emission(desk, scan, assessment, at, claimed)
    checksum = hash_record(data)
    need(not desk.scalar("SELECT 1 FROM releases WHERE digest=?", checksum),
         "conflict", "相同发布内容已经登记")
    desk.change("INSERT INTO releases VALUES (?,?,?,?,?,?,?,?,NULL,NULL)", id_value, scan["id"],
                scan["package"], scan["channel"], encode(data), checksum, actor.id, at)
    desk.event(actor, at, "issue-release", id_value, scan=scan["id"], channel=scan["channel"],
               digest=checksum, previous=body["previous"],
               exceptions=[entry["exception"] for entry in data["review"]])
    return {"id": id_value, "digest": checksum, "restricted": data["restricted"],
            "files": [item["name"] for item in data["files"]], "replayed": False}


def load(desk, actor, raw):
    id_value = identifier(raw, "发布件")
    row = desk.find("SELECT * FROM releases WHERE id=?", (id_value,), "发布件")
    actor.require_scope(row["channel"])
    return row


def revoke(desk, actor, at, body):
    fields(body, ("id", "reason"))
    row = load(desk, actor, body["id"])
    why = text(body["reason"], "停发依据")
    need(row["issued_at"] <= at, "time", "停发早于发件")
    if row["retired_at"] is not None:
        need(row["retired_reason"] == why, "conflict", "发布件已按不同原因停发")
        return {"id": row["id"], "retired_at": row["retired_at"], "replayed": True}
    desk.change("UPDATE releases SET retired_at=?,retired_reason=? WHERE id=?", at, why, row["id"])
    desk.event(actor, at, "revoke-release", row["id"], channel=row["channel"])
    return {"id": row["id"], "retired_at": at, "replayed": False}


def check(desk, actor, at, body):
    fields(body, ("id",))
    row = load(desk, actor, body["id"])
    scan = detect.details(desk, actor, row["scan"])
    current = assess(desk, scan, at)
    historical = json.loads(row["body"])
    # 以交付范围（版次+渠道）为准持续核验受限例外，不依赖目标审查自身是否还有发现。
    active_exceptions = {item["id"] for item in _scope_exceptions(desk, scan, at)}
    historical_ids = {item["exception"] for item in historical["review"]}
    exception_changed = any(exception_id not in active_exceptions for exception_id in historical_ids)
    # 为已发受限版本给出阻断来源：哪条例外、因哪项措施前提被破坏而失效。
    blocks = []
    for item in historical["review"]:
        exception_id = item["exception"]
        if exception_id in active_exceptions:
            continue
        ex_row = desk.find("SELECT * FROM exceptions WHERE id=?", (exception_id,), "受限例外")
        blocks.append({"exception": exception_id, "revalidation": measures.revalidate(desk, ex_row, at)})
    return {
        "id": row["id"], "digest": row["digest"], "package": row["package"], "channel": row["channel"],
        "issued_at": row["issued_at"], "retired_at": row["retired_at"], "retired_reason": row["retired_reason"],
        "restricted": historical["restricted"],
        "files": [item["name"] for item in historical["files"]],
        "exception_changed": exception_changed,
        "block_sources": blocks,
        "assessment": current,
        "active": row["retired_at"] is None and current["eligible"] and not exception_changed,
    }


def export(desk, actor, at, body):
    fields(body, ("id",))
    state = check(desk, actor, at, body)
    need(state["active"], "blocked", "发布件当前不可交付")
    row = load(desk, actor, body["id"])
    envelope = {"digest": row["digest"], "release": json.loads(row["body"])}
    verify(envelope, expected=row["digest"], channel=row["channel"])
    return envelope


def verify(body, *, expected, channel=None):
    fields(body, ("digest", "release"))
    wanted = digest(expected, "独立获得的发布件摘要")
    data = fields(body["release"], ("version", "desk", "package", "revision", "package_digest", "channel",
                                  "policy_digest", "catalogue_digest", "scan_digest", "built_at", "files",
                                  "review"), ("restricted",))
    need(type(data["version"]) is int and data["version"] == 1, "format", "发布件版本不受支持")
    need(type(data.get("restricted", False)) is bool, "format", "受限标记应为布尔值")
    for key in ("desk", "package", "channel"):
        identifier(data[key], key)
    for key in ("package_digest", "policy_digest", "catalogue_digest", "scan_digest"):
        digest(data[key], key)
    if channel is not None:
        need(identifier(channel, "预期渠道") == data["channel"], "scope", "发布件渠道不符")
    integer(data["revision"], "发行包版次", 1)
    integer(data["built_at"], "发布件生成时间")
    names = set()
    for asset in sequence(data["files"], "发布对象", limit=800, minimum=1):
        fields(asset, ("name", "kind", "sha256", "content"))
        name = file_name(asset["name"])
        need(name not in names, "duplicate", "发布件对象名重复")
        names.add(name)
        need(asset["kind"] in package.MATERIALS, "format", "发布件包含未知素材类别")
        checksum = hash_text(text(asset["content"], "发布素材", 16_000))
        need(checksum == digest(asset["sha256"], "对象摘要"), "integrity", "素材内容与对象摘要不符")
    flagged = set()
    for item in sequence(data["review"], "例外索引", limit=20_000):
        fields(item, ("finding", "exception", "expires"), ("delivery", "surface_digest"))
        finding = digest(item["finding"], "发现摘要")
        identifier(item["exception"], "例外编号")
        integer(item["expires"], "例外截止", data["built_at"] + 1)
        if item.get("surface_digest") is not None:
            digest(item["surface_digest"], "控制面摘要")
        if "delivery" in item:
            delivery = fields(item["delivery"], ("revision", "channel"))
            integer(delivery["revision"], "受限版次", 1)
            identifier(delivery["channel"], "受限渠道")
        need(finding not in flagged, "duplicate", "发现例外重复")
        flagged.add(finding)
    need(wanted == digest(body["digest"], "发布摘要") == hash_record(data),
         "integrity", "发布件摘要与外部记录不一致")
    return {"digest": wanted, "files": sorted(names), "channel": data["channel"],
            "revision": data["revision"], "restricted": data.get("restricted", False)}
