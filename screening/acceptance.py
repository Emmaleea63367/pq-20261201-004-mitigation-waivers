"""从全新的审查台演练漏洞检测、修复、发行与停发。"""

import argparse
import copy
import tempfile
from pathlib import Path

from .audit import verify_segment
from .cli import operation
from .input import encode, need, read_json
from .release import verify
from .state import Desk


DEFAULT_CASE = Path(__file__).resolve().parent.parent / "fixtures" / "winter-river.json"


def _ids(scan):
    return {item["category"]: item for item in scan["findings"]}


def _gate_package(case, body):
    body = copy.deepcopy(body)
    partner = next(item for item in body["routes"] if item["channel"] == "partner-review")
    gate = copy.deepcopy(partner)
    gate["channel"] = "preview-gate"
    body["routes"].append(gate)
    return body


def _exception_phase(call, case, incoming, first, findings):
    """用同一个含合成公告的包走有措施、无措施两条真实办理路径，再破坏措施前提。"""
    advisory = findings["component-advisory"]["id"]
    call("admin", "install-policy", {
        "id": "preview-gate", "revision": 1, "audience": "partner",
        "minimum_block": "high", "allow_remote": False, "allow_workbook": True,
        "allow_exceptions": True, "exception_limit": 900,
        "catalog_max_age": 7200, "scan_max_age": 3600,
    })
    # 登记一个只用于合作预审替代件的受限渠道版次（内容与原包一致，增加替代渠道路由）。
    gated = _gate_package(case, incoming)
    gated.update(revision=2, parent=first["package_digest"])
    gated_reg = call("editor", "register-package", gated, delta=1)
    call("analyst", "scan-package", {
        "id": "gate-first", "package": incoming["id"], "revision": 2, "channel": "preview-gate",
    }, delta=1)

    # 无措施路径：只填一段说明、不附可核验措施，申请进不来；公开风险路径继续阻断。
    entry = {
        "id": "bounded-partner-release",
        "scan": "public-first",
        "finding": advisory,
        "package_digest": first["package_digest"],
        "justification": "委员会同意有限度发行合作预审替代件",
        "delivery": {"revision": 2, "channel": "preview-gate"},
        "measures": [{"kind": "alternate-entry", "detail": {"entry": "safe-preview"}}],
        "expires": 1000 + 80,
    }
    call("editor", "request-exception", entry, delta=1)
    # 独立风险复核：原发现仍存在于 web-player→caption-runtime，仅替代入口不可达。
    call("analyst", "review-finding", {
        "scan": "public-first", "finding": advisory, "decision": "reviewed-risk",
        "rationale": "原公告命中仍在公开路径；替代入口 safe-preview 不可达受影响组件",
    }, delta=1)
    approval = call("admin", "approve-exception", {"id": entry["id"]}, delta=1)
    status = call("admin", "exception-status", {"id": entry["id"]}, delta=1)
    need(status["revalidation"]["state"] == "effective", "acceptance", "例外核准后未通过持续核验")
    # 锚定公开审查不能凭这份例外放行。
    anchor = call("publisher", "release-status", {"scan": "public-first"}, delta=1)
    need(not anchor["eligible"], "acceptance", "原公开风险路径被一份受限例外放开")
    # 受限发行必须显式声明例外，并只交付替代渠道核准范围内的素材。
    restricted = call("publisher", "issue-release", {
        "id": "bounded-gate-copy", "scan": "gate-first", "previous": None,
        "exceptions": [entry["id"]],
    }, delta=1)
    envelope = call("publisher", "export-release", {"id": restricted["id"]}, delta=1)
    transfer = verify(envelope, expected=restricted["digest"], channel="preview-gate")
    need(transfer["restricted"] and transfer["files"] ==
         ["captions/main.txt", "production/worksheet.txt"],
         "acceptance", "受限发行件的实际内容与核准范围不符")
    need(envelope["release"]["review"][0]["surface_digest"] == approval["surface_digest"],
         "acceptance", "受限发行件没有固化控制面摘要")

    # 改版恢复替代入口对受影响组件的依赖，破坏替代件所依赖的范围前提。
    broken = _gate_package(case, incoming)
    broken.update(revision=3, parent=gated_reg["digest"])
    safe = next(item for item in broken["components"] if item["id"] == "safe-preview")
    safe["requirements"] = ["caption-runtime"]
    call("editor", "register-package", broken, delta=2)
    call("analyst", "scan-package", {
        "id": "gate-broken", "package": incoming["id"], "revision": 3, "channel": "preview-gate",
    }, delta=2)
    lapsed_state = call("admin", "exception-status", {"id": entry["id"]}, delta=2)
    need(lapsed_state["revalidation"]["state"] == "surface-changed"
         and "reachable" in lapsed_state["revalidation"]["evidence"]["changed"],
         "acceptance", "恢复能力后没有识别出控制面被破坏")
    # 原批准尚未到期，已发受限版本先被阻断；经办可核对阻断来自哪条措施。
    check = call("publisher", "check-release", {"id": restricted["id"]}, delta=2)
    need(not check["active"] and check["block_sources"][0]["revalidation"]["state"] == "surface-changed",
         "acceptance", "措施前提被破坏后受限发行仍可交付")
    lapsed = call("admin", "lapse-exception",
                  {"id": entry["id"], "reason": "surface-changed"}, delta=2)
    return {"approval": approval, "restricted": restricted, "lapsed": lapsed,
            "restricted_files": transfer["files"], "check": check,
            "gated_digest": gated_reg["digest"], "broken_revision": 3}


def exercise(root, case):
    at = 1000
    Desk.create(root, case["desk"], at)
    with Desk(root) as desk:
        def call(user, command, data=None, *, delta=0):
            return operation(desk, user, command, data or {}, at + delta)

        for member in case["members"]:
            call("admin", "add-member", member)
        for rule in case["policies"]:
            call("admin", "install-policy", rule)
        feed = call("admin", "publish-feed", case["feed"])
        need(feed["sequence"] == 1, "acceptance", "合成公告没有登记成功")

        incoming = case["package"]
        first = call("editor", "submit-package", {
            "id": "first-submission",
            "catalogue_digest": feed["digest"],
            "package": incoming,
            "plans": [
                {"id": "public-first", "channel": "public-web", "policy": 1},
                {"id": "partner-first", "channel": "partner-review", "policy": 1},
            ],
        })
        public = call("analyst", "show-scan", {"id": "public-first"})
        partner = call("analyst", "show-scan", {"id": "partner-first"})
        findings = _ids(public)
        need(set(findings) == {"component-advisory", "audience-exposure", "workbook-exposure"},
             "acceptance", "公开渠道没有查到合成组件公告和制作素材越界")
        need(not partner["findings"],
             "acceptance", "合作预审渠道没有独立评估自己的组件和受众")
        blocked = call("publisher", "release-status", {"scan": "public-first"})
        need(not blocked["eligible"] and len(blocked["blocking"]) == 3,
             "acceptance", "公开渠道有未处理问题仍可发行")

        clear_partner = call("publisher", "issue-release", {
            "id": "partner-copy",
            "scan": "partner-first",
            "previous": None,
        })
        partner_copy = call("publisher", "export-release", {"id": "partner-copy"})
        need(verify(partner_copy, expected=clear_partner["digest"], channel="partner-review")["files"]
             == ["captions/main.txt", "production/worksheet.txt"],
             "acceptance", "合作预审发布件没有按本渠道选择内容")

        bounded = _exception_phase(call, case, incoming, first, findings)
        problem = findings["component-advisory"]["id"]
        trace = call("analyst", "trace-finding", {"scan": "public-first", "finding": problem})
        need(trace["basis"]["trail"] == ["web-player", "caption-runtime"],
             "acceptance", "漏洞证据没有保留实际可达依赖路径")
        call("analyst", "open-repair", {
            "id": "replace-reader",
            "scan": "public-first",
            "finding": problem,
            "kind": "upgrade",
            "note": "按维护公告升级公开渠道的字幕组件",
        })
        broken_row = desk.row("SELECT digest FROM packages WHERE id=? AND revision=3", incoming["id"])
        fixed = copy.deepcopy(incoming)
        fixed["revision"] = 4
        fixed["parent"] = broken_row["digest"]
        for module in fixed["components"]:
            if module["id"] == "caption-runtime":
                module.update(case["fixed_component"])
        for route in fixed["routes"]:
            if route["channel"] == "public-web":
                route["assets"] = ["captions/main.txt"]
        candidate = call("editor", "register-package", fixed, delta=3)
        call("analyst", "scan-package", {
            "id": "public-fixed",
            "package": fixed["id"],
            "revision": 4,
            "channel": "public-web",
        }, delta=4)
        call("editor", "submit-repair", {"id": "replace-reader", "candidate": "public-fixed"}, delta=5)
        closure = call("analyst", "confirm-repair", {
            "id": "replace-reader",
            "candidate": "public-fixed",
            "digest": candidate["digest"],
            "note": "已按原公告范围和新版清单核实组件升级",
        }, delta=6)
        need(closure["closed"] and closure["evidence"] == "version-outside-range",
             "acceptance", "没有据独立扫描收口修复单")

        public_release = call("publisher", "issue-release", {
            "id": "public-copy",
            "scan": "public-fixed",
            "previous": None,
        }, delta=7)
        envelope = call("publisher", "export-release", {"id": "public-copy"}, delta=7)
        transfer = verify(envelope, expected=public_release["digest"], channel="public-web")
        need(transfer["files"] == ["captions/main.txt"], "acceptance", "公开件混入其他内容")
        call("admin", "publish-feed", {
            "sequence": 2,
            "previous": feed["digest"],
            "notices": [case["later_notice"]],
        }, delta=8)
        withdrawal = call("admin", "preview-withdrawal", {
            "channel": "public-web",
            "advisory": case["later_notice"]["id"],
        }, delta=8)
        need([row["id"] for row in withdrawal["targets"]] == ["public-copy"],
             "acceptance", "后续公告不能定位实际受影响的公开件")
        withdrawn = call("admin", "withdraw-affected", {
            "id": "stop-public",
            "channel": "public-web",
            "advisory": case["later_notice"]["id"],
            "expected": withdrawal["evidence"],
            "reason": "后续公告确认该版本字幕组件也受影响",
        }, delta=9)
        status = call("publisher", "check-release", {"id": "public-copy"}, delta=9)
        need(not status["active"] and withdrawn["targets"][0]["id"] == "public-copy",
             "acceptance", "已停发的公开件仍可交付")
        audit = call("admin", "audit-segment", {"limit": 100}, delta=9)
        inspection = call("admin", "reconcile", {}, delta=9)
        need(verify_segment(audit["segment"]) == inspection["journal"] and inspection["valid"],
             "acceptance", "从发布件回查审查与审计记录失败")
        return {
            "initial_public_blockers": len(blocked["blocking"]),
            "separate_partner_release": clear_partner["id"],
            "verified_public_files": transfer["files"],
            "bounded_exception": bounded["approval"]["id"],
            "bounded_release": bounded["restricted"]["id"],
            "bounded_release_files": bounded["restricted_files"],
            "exception_lapsed": bounded["lapsed"]["reason"],
            "withdrawn": status["id"],
            "audit_entries": inspection["journal"]["number"],
        }


def main():
    parser = argparse.ArgumentParser(description="本地演练发现、修复和停发")
    parser.add_argument("--case", type=Path, default=DEFAULT_CASE)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="review-desk-") as workspace:
        print(encode(exercise(Path(workspace) / "desk", read_json(args.case))))


if __name__ == "__main__":
    main()
