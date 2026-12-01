"""临时例外的缓解措施核验、受限发行范围与控制面比对。

措施不是一段说明文字，而是能在当前准备交付的发行包版次和启用能力上
逐项复算的约束。例外批准时冻结目标交付（版次+渠道）的控制面；后续改版
若恢复了必要能力或收回了替代件依赖的范围，控制面比对会阻断受影响交付，
即使原批准尚未到期。只改动字幕内容时，控制面结构保持一致，短期限制可继续使用。
"""

import json

from . import catalog, detect, package, policy
from .input import (
    choose,
    fields,
    file_name,
    hash_record,
    identifier,
    integer,
    need,
    sequence,
    unique_ids,
)


MEASURE_KINDS = ("disable-feature", "alternate-entry", "restrict-assets")
# 控制面失效（非到期、非撤回）的可登记原因。
LAPSE_REASONS = ("surface-changed", "finding-returned")
# 控制面结构一致、仅字幕正文变化时允许继续沿用短期限制。
CAPTION_KIND = "captions"


def parse_delivery(value):
    fields(value, ("revision", "channel"))
    return {
        "revision": integer(value["revision"], "受限发行版次", 1),
        "channel": identifier(value["channel"], "受限发行渠道"),
    }


def parse_measures(values):
    normalized = []
    seen = set()
    for item in sequence(values, "缓解措施", minimum=1, limit=10):
        fields(item, ("kind", "detail"))
        kind = choose(item["kind"], MEASURE_KINDS, "缓解措施类别")
        need(kind not in seen, "duplicate", "同类缓解措施重复申报")
        seen.add(kind)
        detail = item["detail"]
        if kind == "disable-feature":
            fields(detail, ("component", "removed_features"))
            parsed = {
                "component": identifier(detail["component"], "受管控组件"),
                "removed_features": sorted(unique_ids(detail["removed_features"], "关闭的启用能力",
                                                       minimum=1, limit=32)),
            }
        elif kind == "alternate-entry":
            fields(detail, ("entry",))
            parsed = {"entry": identifier(detail["entry"], "替代入口组件")}
        else:
            fields(detail, ("allowed_assets",))
            assets = [file_name(name) for name in
                      sequence(detail["allowed_assets"], "允许发行对象", minimum=1, limit=1000)]
            need(len(set(assets)) == len(assets), "duplicate", "允许发行对象重复")
            parsed = {"allowed_assets": sorted(assets)}
        normalized.append({"kind": kind, "detail": parsed})
    return sorted(normalized, key=lambda item: item["kind"])


def _anchor_notice(desk, finding):
    evidence = finding["evidence"]
    notice_row = desk.find(
        "SELECT body FROM advisories WHERE id=? AND revision=?",
        (evidence["advisory"], evidence["notice_revision"]), "原始公告",
    )
    return json.loads(notice_row["body"])


def _check_component_measure(desk, anchor, target_bundle, finding, measure, delivery):
    kind = measure["kind"]
    need(kind in {"disable-feature", "alternate-entry"}, "decision",
         "组件公告发现只能用关闭能力或替代入口措施缓解")
    notice = _anchor_notice(desk, finding)
    channel = delivery["channel"]
    reachable = package.reachability(target_bundle, channel)
    subject = finding["subject"]
    if kind == "disable-feature":
        detail = measure["detail"]
        need(detail["component"] == subject, "decision", "关闭能力措施必须针对原发现组件")
        original = anchor_bundle(desk, anchor)["components"][subject]
        current = target_bundle["components"].get(subject)
        need(current is not None, "repair", "目标版次缺少原发现组件")
        need(subject in reachable, "repair", "组件已不可达时应改用替代入口措施")
        need(set(detail["removed_features"]) <= set(original["features"]), "repair",
             "申报关闭的能力并非原发现时启用的能力")
        need(set(current["features"]).isdisjoint(detail["removed_features"]), "repair",
             "目标版次上拟关闭的能力仍然启用")
        need(catalog.classification(notice, current) == "feature-disabled", "repair",
             "关闭能力后原公告仍判定该组件受影响")
    else:
        entry = measure["detail"]["entry"]
        need(entry in target_bundle["routes"][channel]["entries"], "repair",
             "替代入口不在目标版次的渠道入口中")
        need(subject not in reachable, "repair", "原受影响组件仍可由替代入口到达")
        affected = [
            component["id"] for component in (target_bundle["components"][key] for key in reachable)
            if catalog.classification(notice, component) == "affected"
        ]
        need(not affected, "repair", "替代入口下仍有命中原公告的可达组件")


def _check_asset_measure(target_bundle, finding, measure, delivery):
    need(measure["kind"] == "restrict-assets", "decision",
         "素材越界发现只能用限制发行素材措施缓解")
    channel = delivery["channel"]
    route = target_bundle["routes"][channel]
    allowed = measure["detail"]["allowed_assets"]
    need(set(allowed) <= set(route["assets"]), "repair", "允许发行对象超出目标版次渠道路由")
    need(finding["subject"] not in allowed, "repair", "原越界素材仍在受限发行范围内")


def anchor_bundle(desk, anchor_scan):
    _, bundle = package.load(desk, anchor_scan["package"], anchor_scan["package_revision"])
    return bundle


def target_scan(desk, delivery, package_id):
    row = desk.row(
        "SELECT * FROM scans WHERE package=? AND package_revision=? AND channel=?",
        package_id, delivery["revision"], delivery["channel"],
    )
    need(row is not None, "missing", "受限发行范围需要一张已登记的目标审查")
    return row


def validate_request(desk, anchor_scan, finding, delivery, measures):
    """在申请与核准两个时点复算：措施必须在准备交付的版次上真实生效。"""
    package_id = anchor_scan["package"]
    target_pkg, target_bundle = package.load(desk, package_id, delivery["revision"])
    need(delivery["revision"] >= anchor_scan["package_revision"], "decision",
         "受限发行不能早于原发现所在版次")
    need(delivery["channel"] in target_bundle["routes"], "scope", "目标版次未面向该渠道")
    desk.find("SELECT id FROM channels WHERE id=?", (delivery["channel"],), "发行渠道")
    scan = target_scan(desk, delivery, package_id)
    need(scan["checked_at"] >= anchor_scan["checked_at"], "time", "目标审查不能早于原发现审查")
    category = finding["category"]
    need(len(measures) == 1, "decision", "每项例外只能绑定一项可核验措施")
    measure = measures[0]
    if category == "component-advisory":
        _check_component_measure(desk, anchor_scan, target_bundle, finding, measure, delivery)
    elif category in {"audience-exposure", "workbook-exposure"}:
        _check_asset_measure(target_bundle, finding, measure, delivery)
    else:
        need(False, "decision", "该发现类别不接受临时例外措施")
    residual = json.loads(scan["result"])["findings"]
    need(not any(item["blocking"] for item in residual), "repair",
         "目标审查仍有阻断发现，措施后的实际风险不可接受")
    return target_pkg, target_bundle, scan, measure


def _reachable_faces(bundle, channel):
    faces = []
    for key in sorted(package.reachability(bundle, channel)):
        component = bundle["components"][key]
        faces.append({field: component[field]
                      for field in ("id", "product", "version", "build", "role", "features")})
    return faces


def _asset_faces(bundle, channel):
    return [
        {"name": asset["name"], "kind": asset["kind"], "classification": asset["classification"]}
        for asset in sorted(package.visible_assets(bundle, channel), key=lambda asset: asset["name"])
    ]


def control_surface(bundle, channel, measures):
    """冻结措施实际作用的结构面；刻意不含素材正文摘要，字幕改版不必重批。"""
    route = bundle["routes"][channel]
    surface = {
        "package": bundle["id"],
        "revision": bundle["revision"],
        "channel": channel,
        "entries": sorted(route["entries"]),
        "remote_fetch": route["remote_fetch"],
        "inline_workbook": route["inline_workbook"],
        "assets": _asset_faces(bundle, channel),
        "reachable": _reachable_faces(bundle, channel),
        "measures": measures,
    }
    return surface, hash_record(surface)


def latest_revision(desk, package_id):
    row = desk.row("SELECT * FROM packages WHERE id=? ORDER BY revision DESC LIMIT 1", package_id)
    need(row is not None, "missing", "发行包没有登记版次")
    return row, json.loads(row["body"])


def _non_caption_digests(bundle, channel):
    return {
        asset["name"]: asset["sha256"]
        for asset in package.visible_assets(bundle, channel)
        if asset["kind"] != CAPTION_KIND
    }


def compare_surface(desk, approved, current_pkg, current_bundle):
    """返回 (状态, 证据)。matching/caption-only 可继续，surface-changed 必须阻断。"""
    if current_pkg["revision"] == approved["revision"]:
        return "matching", {"revision": current_pkg["revision"]}
    need(approved["channel"] in current_bundle["routes"], "scope", "最新版次已移除该受限渠道")
    channel = approved["channel"]
    route = current_bundle["routes"][channel]
    changed = []
    if approved["entries"] != sorted(route["entries"]):
        changed.append("entries")
    if approved["remote_fetch"] != route["remote_fetch"]:
        changed.append("remote_fetch")
    if approved["inline_workbook"] != route["inline_workbook"]:
        changed.append("inline_workbook")
    if approved["reachable"] != _reachable_faces(current_bundle, channel):
        changed.append("reachable")
    old_assets = {item["name"]: item for item in approved["assets"]}
    new_assets = {item["name"]: item for item in _asset_faces(current_bundle, channel)}
    if set(old_assets) != set(new_assets):
        changed.append("asset-scope")
    else:
        for name, face in old_assets.items():
            if face != new_assets[name]:
                changed.append(f"asset-classification:{name}")
    old_digests = _non_caption_digests(_bundle_of(desk, approved), channel)
    new_digests = _non_caption_digests(current_bundle, channel)
    if old_digests != new_digests:
        changed.append("asset-content")
    if changed:
        return "surface-changed", {"revision": current_pkg["revision"], "changed": sorted(set(changed))}
    return "caption-only", {"revision": current_pkg["revision"]}


def _bundle_of(desk, approved_surface):
    _, bundle = package.load(desk, approved_surface["package"], approved_surface["revision"])
    return bundle


def current_residual(desk, package_row, bundle, channel):
    """按当前策略与最新公告复算目标交付的实际阻断风险（含后续新增公告）。"""
    rule = policy.read(desk, channel)
    feed = catalog.head(desk)
    need(feed is not None, "missing", "没有可用公告基线")
    verdict = detect.evaluate(package_row, bundle, channel, rule, feed,
                              catalog.as_of(desk, feed["sequence"]))
    return [item["id"] for item in verdict["findings"] if item["blocking"]]


def revalidate(desk, row, at):
    """对一条已批准例外做持续核验，返回状态与可供经办核对的阻断来源。"""
    request = json.loads(row["request_body"])
    if row["approved_at"] is None:
        return {"state": "unapproved", "reason": None}
    if row["revoked_at"] is not None:
        return {"state": "revoked", "reason": row["revoke_reason"]}
    approver = desk.row("SELECT enabled FROM members WHERE id=?", row["approved_by"])
    if approver is None or not approver["enabled"]:
        return {"state": "approver-disabled", "reason": "approver-disabled"}
    if at < row["approved_at"]:
        return {"state": "not-active", "reason": "not-active"}
    if at >= request["expires"]:
        return {"state": "expired", "reason": "expired"}
    if row["lapsed_at"] is not None:
        return {"state": "lapsed", "reason": row["lapse_reason"]}
    delivery = json.loads(row["delivery_body"])
    measures = json.loads(row["measures_body"])
    approved_surface = json.loads(row["surface_body"])
    anchor = desk.find("SELECT * FROM scans WHERE id=?", (row["scan"],), "原发现审查")
    latest_pkg, latest_bundle = latest_revision(desk, anchor["package"])
    surface_state, surface_evidence = compare_surface(desk, approved_surface, latest_pkg, latest_bundle)
    if surface_state == "surface-changed":
        return {"state": "surface-changed", "reason": "surface-changed", "evidence": surface_evidence,
                "measures": measures, "delivery": delivery}
    target_pkg, target_bundle = package.load(desk, anchor["package"], delivery["revision"])
    blocking = current_residual(desk, target_pkg, target_bundle, delivery["channel"])
    if blocking:
        return {"state": "finding-returned", "reason": "finding-returned",
                "evidence": {"blocking": blocking}, "measures": measures, "delivery": delivery}
    return {
        "state": "effective",
        "reason": None,
        "evidence": {"surface": surface_state, "latest_revision": latest_pkg["revision"],
                     "surface_digest": row["surface_digest"]},
        "measures": measures,
        "delivery": delivery,
    }
