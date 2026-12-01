import copy
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from screening.cli import operation
from screening.input import Rejected, hash_record, hash_text
from screening.release import verify
from screening.state import Desk
from tests.world import World


class Releases(unittest.TestCase):
    def setUp(self):
        self.w = World(self)

    def _install_preview_gate(self):
        self.w.run("admin", "install-policy", {
            "id": "preview-gate", "revision": 1, "audience": "partner",
            "minimum_block": "high", "allow_remote": False, "allow_workbook": True,
            "allow_exceptions": True, "exception_limit": 900,
            "catalog_max_age": 7200, "scan_max_age": 3600,
        })

    @staticmethod
    def _with_gate(body):
        body = copy.deepcopy(body)
        partner = next(item for item in body["routes"] if item["channel"] == "partner-review")
        gate = copy.deepcopy(partner)
        gate["channel"] = "preview-gate"
        body["routes"].append(gate)
        return body

    def _vulnerable_package(self):
        """公开入口仍走受影响字幕组件的版次，保留全部原发行素材。"""
        return self.w.register(self._with_gate(self.w.specimen(partner=True, clean=False)))

    def _exception_cycle(self, *, expires_delta=6):
        """走完整申请—独立风险复核—独立核准，限制为替代入口的合作预审范围。"""
        base = self._vulnerable_package()
        anchor = self.w.scan("public-anchor", channel="public-web")
        finding = next(item for item in anchor["findings"] if item["category"] == "component-advisory")
        self.w.scan("gate-target", channel="preview-gate")
        entry = {
            "id": "bounded-partner-release",
            "scan": "public-anchor",
            "finding": finding["id"],
            "package_digest": base["digest"],
            "justification": "合作预审需要有限发行，公开风险路径继续阻断",
            "delivery": {"revision": 1, "channel": "preview-gate"},
            "measures": [{"kind": "alternate-entry", "detail": {"entry": "safe-preview"}}],
            "expires": self.w.at + expires_delta,
        }
        self.w.run("editor", "request-exception", entry)
        # 独立风险复核与核准均不得由申请方组织承担。
        self.w.run("analyst", "review-finding", {
            "scan": "public-anchor", "finding": finding["id"],
            "decision": "reviewed-risk",
            "rationale": "原公告命中仍存在于 web-player→caption-runtime，替代入口不可达该组件",
        })
        approval = self.w.run("admin", "approve-exception", {"id": entry["id"]})
        target = self.w.run("analyst", "show-scan", {"id": "gate-target"})
        return base, anchor, finding, target, entry, approval

    def test_measured_path_issues_restricted_release_and_original_path_stays_blocked(self):
        self._install_preview_gate()
        _, anchor, finding, target, entry, approval = self._exception_cycle()
        # 原发现仍在原风险路径；锚定审查不能凭例外变成公开可发行。
        anchor_status = self.w.run("publisher", "release-status", {"scan": anchor["id"]})
        self.assertFalse(anchor_status["eligible"])
        disposition = next(item for item in anchor_status["decisions"] if item["finding"] == finding["id"])
        self.assertEqual(disposition["revalidation"]["state"], "effective-elsewhere")
        # 受限范围可发行，但必须显式声明覆盖该交付范围的例外。
        self.w.rejects("decision", "publisher", "issue-release",
                       {"id": "gate-open", "scan": target["id"], "previous": None})
        self.w.rejects("blocked", "publisher", "issue-release",
                       {"id": "open-copy", "scan": anchor["id"], "previous": None})
        issued = self.w.run("publisher", "issue-release", {
            "id": "partner-copy", "scan": target["id"], "previous": None,
            "exceptions": [entry["id"]],
        })
        self.assertTrue(issued["restricted"])
        envelope = self.w.run("publisher", "export-release", {"id": issued["id"]})
        transfer = verify(envelope, expected=issued["digest"], channel="preview-gate")
        self.assertTrue(transfer["restricted"])
        # 已发出的受限版本具体包含什么、受哪条措施约束，都可从发行件本身核对。
        self.assertEqual(transfer["files"],
                         ["captions/main.txt", "production/worksheet.txt"])
        review_entry = envelope["release"]["review"][0]
        self.assertEqual(review_entry["exception"], entry["id"])
        self.assertEqual(review_entry["surface_digest"], approval["surface_digest"])
        self.assertEqual(review_entry["delivery"], {"revision": 1, "channel": "preview-gate"})
        # 批准到期后受限发行自动不可交付；离线仍可验证其历史完整性。
        self.w.at = entry["expires"]
        self.w.reopen()
        check = self.w.run("publisher", "check-release", {"id": issued["id"]})
        self.assertFalse(check["active"])
        self.assertEqual(check["block_sources"][0]["revalidation"]["state"], "expired")
        self.w.rejects("blocked", "publisher", "export-release", {"id": issued["id"]})
        offline = verify(envelope, expected=issued["digest"], channel="preview-gate")
        self.assertEqual(offline["files"], transfer["files"])
        historical = self.w.run("auditor", "release-basis",
                                {"id": issued["id"], "digest": issued["digest"]})
        self.assertEqual(historical["reviewed_findings"][0]["exception"], entry["id"])

    def test_premise_breaking_revision_blocks_delivery_before_approval_expires(self):
        self._install_preview_gate()
        base, _, _, target, entry, _ = self._exception_cycle()
        issued = self.w.run("publisher", "issue-release", {
            "id": "partner-copy", "scan": target["id"], "previous": None,
            "exceptions": [entry["id"]],
        })
        self.w.at += 1
        # 改版把替代入口重新接到受影响组件，破坏替代件所依赖的范围前提。
        broken = self._with_gate(self.w.case["package"])
        broken.update(revision=2, parent=base["digest"])
        safe = next(item for item in broken["components"] if item["id"] == "safe-preview")
        safe["requirements"] = ["caption-runtime"]
        self.w.run("editor", "register-package", broken)
        self.w.run("analyst", "scan-package", {
            "id": "gate-broken", "package": "winter-river", "revision": 2, "channel": "preview-gate",
        })
        self.w.run("analyst", "scan-package", {
            "id": "public-reopen", "package": "winter-river", "revision": 2, "channel": "public-web",
        })
        status = self.w.run("admin", "exception-status", {"id": entry["id"]})
        self.assertEqual(status["revalidation"]["state"], "surface-changed")
        self.assertIn("reachable", status["revalidation"]["evidence"]["changed"])
        # 持续核验先阻断：原批准未到期，已发受限版本也不可继续交付。
        check = self.w.run("publisher", "check-release", {"id": issued["id"]})
        self.assertFalse(check["active"])
        self.assertEqual(check["block_sources"][0]["revalidation"]["state"], "surface-changed")
        self.w.rejects("blocked", "publisher", "export-release", {"id": issued["id"]})
        self.w.rejects("blocked", "publisher", "issue-release", {
            "id": "partner-copy-2", "scan": "gate-broken", "previous": None,
            "exceptions": [entry["id"]],
        })
        # 安全经办可把自动阻断登记为明确失效，并说明阻断来自哪条措施。
        lapsed = self.w.run("admin", "lapse-exception",
                            {"id": entry["id"], "reason": "surface-changed"})
        self.assertEqual(lapsed["evidence"]["changed"], status["revalidation"]["evidence"]["changed"])
        self.assertEqual(self.w.run("admin", "exception-status", {"id": entry["id"]})["lapse_reason"],
                         "surface-changed")

    def test_caption_only_revision_keeps_evidence_bound_limitation(self):
        self._install_preview_gate()
        base, _, _, target, entry, _ = self._exception_cycle()
        issued = self.w.run("publisher", "issue-release", {
            "id": "partner-copy", "scan": target["id"], "previous": None,
            "exceptions": [entry["id"]],
        })
        self.w.at += 1
        # 只改正文无关字幕内容；对象、分类、组件能力与入口全部保持一致。
        captions = self.w.case["package"]["assets"][0]
        revised = self._with_gate(self.w.case["package"])
        revised.update(revision=2, parent=base["digest"])
        revised["assets"][0]["content"] = "照相人把河边的旧船桨搬进了库房。"
        revised["assets"][0]["sha256"] = hash_text(revised["assets"][0]["content"])
        candidate = self.w.run("editor", "register-package", revised)
        scan = self.w.run("analyst", "scan-package", {
            "id": "gate-caption", "package": "winter-river", "revision": 2, "channel": "preview-gate",
        })
        status = self.w.run("admin", "exception-status", {"id": entry["id"]})
        self.assertEqual(status["revalidation"]["state"], "effective")
        self.assertEqual(status["revalidation"]["evidence"]["surface"], "caption-only")
        again = self.w.run("publisher", "issue-release", {
            "id": "partner-copy-caption", "scan": scan["id"], "previous": issued["digest"],
            "exceptions": [entry["id"]],
        })
        envelope = self.w.run("publisher", "export-release", {"id": again["id"]})
        self.assertEqual(verify(envelope, expected=again["digest"])["files"],
                         ["captions/main.txt", "production/worksheet.txt"])
        self.assertEqual(envelope["release"]["files"][0]["sha256"],
                         hash_text(revised["assets"][0]["content"]))
        self.assertTrue(self.w.run("publisher", "check-release", {"id": again["id"]})["active"])
        # 改动字幕以外素材（制作工作簿正文）即超出已核验作用范围。
        revised["assets"][1]["content"] = "替换过的工作簿内容"
        revised["assets"][1]["sha256"] = hash_text(revised["assets"][1]["content"])
        revised.update(revision=3, parent=candidate["digest"])
        self.w.run("editor", "register-package", revised)
        self.w.run("analyst", "scan-package", {
            "id": "gate-workbook", "package": "winter-river", "revision": 3, "channel": "preview-gate",
        })
        changed = self.w.run("admin", "exception-status", {"id": entry["id"]})
        self.assertEqual(changed["revalidation"]["state"], "surface-changed")
        self.assertIn("asset-content", changed["revalidation"]["evidence"]["changed"])

    def test_disable_feature_measure_is_reverified_on_capability_and_scope(self):
        base = self.w.register()
        anchor = self.w.scan("old")
        finding = anchor["findings"][0]
        revised = self.w.revision(base)
        revised["components"][1]["features"] = []
        candidate = self.w.register(revised)
        self.w.at += 1
        target = self.w.scan("feature-off", revision=2)
        self.assertFalse(target["findings"])
        entry = {
            "id": "feature-held", "scan": "old", "finding": finding["id"],
            "package_digest": base["digest"], "justification": "关闭定时文本能力的临时限制",
            "delivery": {"revision": 2, "channel": "public-web"},
            "measures": [{
                "kind": "disable-feature",
                "detail": {"component": "caption-runtime", "removed_features": ["timed-text"]},
            }],
            "expires": self.w.at + 6,
        }
        self.w.run("editor", "request-exception", entry)
        self.w.run("analyst", "review-finding", {
            "scan": "old", "finding": finding["id"], "decision": "reviewed-risk",
            "rationale": "能力关闭后公告命中条件不再满足，残余阻断为零",
        })
        self.w.run("admin", "approve-exception", {"id": entry["id"]})
        issued = self.w.run("publisher", "issue-release", {
            "id": "held-copy", "scan": target["id"], "previous": None,
            "exceptions": [entry["id"]],
        })
        # 恢复必要能力即破坏措施前提，即使批准尚未到期也阻断。
        reopened = copy.deepcopy(revised)
        reopened.update(revision=3, parent=candidate["digest"])
        reopened["components"][1]["features"] = ["timed-text"]
        self.w.run("editor", "register-package", reopened)
        self.w.run("analyst", "scan-package", {
            "id": "feature-back", "package": "winter-river", "revision": 3, "channel": "public-web",
        })
        status = self.w.run("admin", "exception-status", {"id": entry["id"]})
        self.assertEqual(status["revalidation"]["state"], "surface-changed")
        self.assertIn("reachable", status["revalidation"]["evidence"]["changed"])
        check = self.w.run("publisher", "check-release", {"id": issued["id"]})
        self.assertFalse(check["active"])
        self.assertEqual(check["block_sources"][0]["revalidation"]["reason"], "surface-changed")

    def test_measures_must_hold_on_current_content_at_request_and_approval(self):
        self._install_preview_gate()
        base = self._vulnerable_package()
        anchor = self.w.scan("public-anchor", channel="public-web")
        finding = next(item for item in anchor["findings"] if item["category"] == "component-advisory")
        # 没有对应目标审查时申请直接被拒，不能只交一段说明。
        self.w.rejects("missing", "editor", "request-exception", {
            "id": "no-proof", "scan": "public-anchor", "finding": finding["id"],
            "package_digest": base["digest"], "justification": "口头限制",
            "delivery": {"revision": 1, "channel": "preview-gate"},
            "measures": [{"kind": "alternate-entry", "detail": {"entry": "safe-preview"}}],
            "expires": self.w.at + 6,
        })
        self.w.scan("gate-target", channel="preview-gate")
        # 申报的替代入口仍能到达原受影响组件时，措施核验失败。
        self.w.rejects("repair", "editor", "request-exception", {
            "id": "weak-measure", "scan": "public-anchor", "finding": finding["id"],
            "package_digest": base["digest"], "justification": "无效替代",
            "delivery": {"revision": 1, "channel": "public-web"},
            "measures": [{"kind": "alternate-entry", "detail": {"entry": "web-player"}}],
            "expires": self.w.at + 6,
        })

    def test_policy_change_on_target_scope_blocks_as_finding_returned(self):
        self._install_preview_gate()
        _, _, _, target, entry, _ = self._exception_cycle()
        issued = self.w.run("publisher", "issue-release", {
            "id": "partner-copy", "scan": target["id"], "previous": None,
            "exceptions": [entry["id"]],
        })
        # 渠道策略收紧（不再允许制作工作簿），受限范围重新出现阻断发现；控制面未变。
        self.w.run("admin", "install-policy", {
            "id": "preview-gate", "revision": 2, "audience": "partner",
            "minimum_block": "high", "allow_remote": False, "allow_workbook": False,
            "allow_exceptions": True, "exception_limit": 900,
            "catalog_max_age": 7200, "scan_max_age": 3600,
        })
        status = self.w.run("admin", "exception-status", {"id": entry["id"]})
        self.assertEqual(status["revalidation"]["state"], "finding-returned")
        self.assertTrue(status["revalidation"]["evidence"]["blocking"])
        check = self.w.run("publisher", "check-release", {"id": issued["id"]})
        self.assertFalse(check["active"])
        self.assertEqual(check["block_sources"][0]["revalidation"]["state"], "finding-returned")
        self.w.rejects("blocked", "publisher", "export-release", {"id": issued["id"]})
        lapsed = self.w.run("admin", "lapse-exception",
                            {"id": entry["id"], "reason": "finding-returned"})
        self.assertEqual(lapsed["reason"], "finding-returned")
        # 失效只能登记一次；原因不符或重复登记都会被拒绝。
        self.w.rejects("state", "admin", "lapse-exception",
                       {"id": entry["id"], "reason": "surface-changed"})
        self.w.rejects("state", "admin", "lapse-exception",
                       {"id": entry["id"], "reason": "finding-returned"})

    def test_request_and_approval_are_idempotent_and_scope_guarded(self):
        self._install_preview_gate()
        base, _, finding, _, entry, approval = self._exception_cycle()
        replay = self.w.run("editor", "request-exception", entry)
        self.assertTrue(replay["replayed"])
        again = self.w.run("admin", "approve-exception", {"id": entry["id"]})
        self.assertTrue(again["replayed"])
        # 渠道经办看不到其他渠道的例外。
        self.w.run("admin", "add-member", {
            "id": "gate-admin", "role": "security", "organization": "gate-ops",
            "channel": "preview-gate",
        })
        # 锚定在公开渠道的发现对仅持受限渠道账号的经办不可见。
        self.w.rejects("scope", "gate-admin", "exception-status", {"id": entry["id"]})
        # 不可例外的远程加载类发现不接受任何措施。
        remote = self.w.specimen()
        remote["id"] = "remote-demo"
        remote["routes"][0]["remote_fetch"] = True
        remote_spec = self.w.register(remote)
        scan = self.w.run("analyst", "scan-package", {
            "id": "remote-open", "package": "remote-demo", "revision": 1, "channel": "public-web",
        })
        item = next(row for row in scan["findings"] if row["category"] == "remote-loading")
        self.assertFalse(item["waivable"])
        self.w.rejects("decision", "editor", "request-exception", {
            "id": "no-remote-waiver", "scan": "remote-open", "finding": item["id"],
            "package_digest": remote_spec["digest"], "justification": "尝试例外",
            "expires": self.w.at + 6,
            "delivery": {"revision": 1, "channel": "public-web"},
            "measures": [{"kind": "alternate-entry", "detail": {"entry": "web-player"}}],
        })
        self.assertEqual(approval["surface_digest"],
                         self.w.run("auditor", "exception-status", {"id": entry["id"]})["surface_digest"])
        self.assertEqual(finding["id"],
                         self.w.run("auditor", "exception-status", {"id": entry["id"]})["finding"]["id"])

    def test_exception_applicant_cannot_review_as_same_organization(self):
        self.w.run("admin", "add-member", {
            "id": "related", "organization": "studio", "role": "analyst",
        })
        self.w.register()
        scan = self.w.scan("same")
        operation = {
            "scan": "same",
            "finding": scan["findings"][0]["id"],
            "decision": "reviewed-risk",
            "rationale": "同组织登记的处理意见",
        }
        self.w.rejects("independence", "related", "review-finding", operation)
        self.assertFalse(self.w.run("auditor", "review-summary", {"scan": "same"})["decisions"])

    def test_security_scope_and_revocation_restrict_actual_deliveries(self):
        self._install_preview_gate()
        _, _, _, target, entry, _ = self._exception_cycle()
        issued = self.w.run("publisher", "issue-release", {
            "id": "temporary", "scan": target["id"], "previous": None,
            "exceptions": [entry["id"]],
        })
        self.w.run("admin", "add-member", {
            "id": "partner-security",
            "role": "security",
            "organization": "partner-ops",
            "channel": "preview-gate",
        })
        request = {"id": entry["id"], "reason": "收到独立限制"}
        self.w.rejects("scope", "partner-security", "revoke-exception", request)
        self.w.run("admin", "revoke-exception", request)
        self.assertTrue(self.w.run("admin", "revoke-exception", request)["replayed"])
        check = self.w.run("publisher", "check-release", {"id": issued["id"]})
        self.assertTrue(check["exception_changed"])
        self.assertEqual(check["block_sources"][0]["revalidation"]["state"], "revoked")
        self.w.rejects("blocked", "publisher", "export-release", {"id": issued["id"]})

    def test_critical_asset_exposure_cannot_be_waived(self):
        self.w.register(self.w.specimen(clean=False))
        scan = self.w.scan("unsafe")
        finding = next(item for item in scan["findings"] if item["category"] == "audience-exposure")
        fake = {
            "id": "let-it-through", "scan": "unsafe", "finding": finding["id"], "expires": 1100,
            "package_digest": scan["package_digest"], "justification": "审查用途",
            "delivery": {"revision": 1, "channel": "public-web"},
            "measures": [{"kind": "restrict-assets", "detail": {"allowed_assets": ["captions/main.txt"]}}],
        }
        self.w.rejects("decision", "editor", "request-exception", fake)
        listed = self.w.run("publisher", "finding-queue", {"scan": "unsafe", "blocking": True, "severity": "critical"})
        self.assertEqual([row["id"] for row in listed["items"]], [finding["id"]])
        self.assertEqual(listed["items"][0]["disposition"]["state"], "must-fix")

    def test_waivable_workbook_finding_accepts_only_verified_asset_restriction(self):
        base = self.w.register(self.w.specimen(clean=False))
        scan = self.w.scan("unsafe")
        finding = next(item for item in scan["findings"] if item["category"] == "workbook-exposure")
        # 限制范围仍包含越界工作簿时，措施核验失败。
        self.w.rejects("repair", "editor", "request-exception", {
            "id": "still-exposed", "scan": "unsafe", "finding": finding["id"],
            "package_digest": scan["package_digest"], "justification": "有限发行",
            "expires": self.w.at + 6,
            "delivery": {"revision": 1, "channel": "public-web"},
            "measures": [{
                "kind": "restrict-assets",
                "detail": {"allowed_assets": ["captions/main.txt", "production/worksheet.txt"]},
            }],
        })
        # 关键受众越界发现仍不可例外，整体公开范围继续阻断。
        audience = next(item for item in scan["findings"] if item["category"] == "audience-exposure")
        self.assertFalse(audience["waivable"])
        # 提供真正移除工作簿并升级受影响组件的受限版次，残余阻断为零。
        limited = copy.deepcopy(self.w.specimen(clean=True))
        limited.update(revision=2, parent=base["digest"])
        limited["components"][1].update(self.w.case["fixed_component"])
        candidate = self.w.register(limited)
        self.w.at += 1
        target = self.w.scan("restricted", revision=2)
        self.assertFalse(target["findings"])
        entry = {
            "id": "drop-workbook", "scan": "unsafe", "finding": finding["id"],
            "package_digest": base["digest"], "justification": "短期仅发行公开字幕",
            "expires": self.w.at + 6,
            "delivery": {"revision": 2, "channel": "public-web"},
            "measures": [{"kind": "restrict-assets", "detail": {"allowed_assets": ["captions/main.txt"]}}],
        }
        self.w.run("editor", "request-exception", entry)
        self.w.run("analyst", "review-finding", {
            "scan": "unsafe", "finding": finding["id"], "decision": "reviewed-risk",
            "rationale": "受限版次路由已不再呈现制作工作簿",
        })
        self.w.run("admin", "approve-exception", {"id": entry["id"]})
        issued = self.w.run("publisher", "issue-release", {
            "id": "caption-only", "scan": target["id"], "previous": None,
            "exceptions": [entry["id"]],
        })
        envelope = self.w.run("publisher", "export-release", {"id": issued["id"]})
        self.assertEqual(verify(envelope, expected=issued["digest"])["files"],
                         ["captions/main.txt"])
        self.assertTrue(envelope["release"]["restricted"])

    def test_stale_release_is_not_exportable_and_offline_bytes_can_be_verified(self):
        _, issued = self.w.released()
        id_value = issued["id"]
        envelope = self.w.run("publisher", "export-release", {"id": id_value})
        self.assertEqual(verify(envelope, expected=issued["digest"], channel="public-web")["files"], ["captions/main.txt"])
        revision = {**self.w.case["policies"][0], "revision": 2, "allow_remote": True}
        self.w.run("admin", "install-policy", revision)
        self.w.rejects("blocked", "publisher", "export-release", {"id": id_value})
        check = self.w.run("auditor", "check-release", {"id": id_value})
        self.assertEqual(check["assessment"]["stale_reasons"], ["policy-updated"])
        self.assertFalse(check["active"])
        offline = verify(envelope, expected=issued["digest"], channel="public-web")
        self.assertEqual(offline["revision"], 2)
        changed = copy.deepcopy(envelope)
        changed["release"]["desk"] = "imposter"
        changed["digest"] = hash_record(changed["release"])
        with self.assertRaises(Rejected) as caught:
            verify(changed, expected=issued["digest"])
        self.assertEqual(caught.exception.code, "integrity")

    def test_exact_expiry_of_feed_and_scan_boundaries(self):
        self.w.register(self.w.specimen(partner=True))
        self.w.scan("partner", channel="partner-review")
        bounds = self.w.case["policies"][1]
        request = {"scan": "partner"}
        self.w.at += bounds["scan_max_age"] - 1
        self.assertTrue(self.w.run("publisher", "release-status", request)["eligible"])
        self.w.at += 1
        self.assertEqual(self.w.run("publisher", "release-status", request)["stale_reasons"], ["scan-out-of-date"])
        self.w.at = 1000 + bounds["catalog_max_age"]
        self.assertEqual(self.w.run("publisher", "release-status", request)["stale_reasons"],
                         ["catalogue-out-of-date", "scan-out-of-date"])

    def test_two_concurrent_issuers_cannot_replace_same_active_baseline(self):
        self.w.candidate()
        request = {"scan": "new", "previous": None}
        gate = Barrier(2)
        at = self.w.at
        root = self.w.root

        def issue(id_value):
            with Desk(root) as desk:
                gate.wait(timeout=8)
                try:
                    return operation(desk, "publisher", "issue-release", {"id": id_value, **request}, at)
                except Rejected as error:
                    return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(issue, "first")
            b = pool.submit(issue, "second")
            outcomes = [a.result(timeout=12), b.result(timeout=12)]
        self.assertEqual(sum(item == "conflict" for item in outcomes), 1)
        published = next(item for item in outcomes if isinstance(item, dict))
        release = self.w.run("publisher", "export-release", {"id": published["id"]})
        self.assertEqual(verify(release, expected=published["digest"])["revision"], 2)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM releases WHERE retired_at IS NULL"), 1)

    def test_targeted_withdrawal_recovers_after_reopen_and_requires_current_scope(self):
        _, issued = self.w.released()
        new = self.w.case["later_notice"]
        self.w.notice_update(new)
        body = {"channel": "public-web", "advisory": new["id"]}
        preview = self.w.run("admin", "preview-withdrawal", body)
        self.assertEqual([row["id"] for row in preview["targets"]], [issued["id"]])
        request = {"id": "emergency", **body, "expected": "0" * 64, "reason": "合成公告确认"}
        self.w.rejects("conflict", "admin", "withdraw-affected", request)
        self.assertIsNone(self.w.run("publisher", "check-release", {"id": issued["id"]})["retired_at"])
        request["expected"] = preview["evidence"]
        withdrawn = self.w.run("admin", "withdraw-affected", request)
        self.w.reopen()
        self.assertEqual(self.w.run("admin", "withdraw-affected", request)["retired_at"], withdrawn["retired_at"])
        self.assertFalse(self.w.run("publisher", "check-release", {"id": issued["id"]})["active"])
        self.assertEqual(self.w.run("auditor", "withdrawal-status", {"id": "emergency"})["targets"],
                         withdrawn["targets"])
        historical = self.w.run("auditor", "release-basis", {"id": issued["id"], "digest": issued["digest"]})
        self.assertEqual(historical["retired_at"], withdrawn["retired_at"])

    def test_replacement_can_supersede_but_never_roll_back_after_withdrawal(self):
        base = self.w.register(self.w.specimen(partner=True))
        first = self.w.scan("partner-first", channel="partner-review")
        before = self.w.run("publisher", "issue-release", {"id": "before", "scan": first["id"], "previous": None})
        self.w.register(self.w.revision(base, partner=True))
        self.w.at += 1
        second = self.w.scan("partner-second", revision=2, channel="partner-review")
        after = self.w.run("publisher", "issue-release", {
            "id": "after", "scan": second["id"], "previous": before["digest"],
        })
        self.w.run("admin", "revoke-release", {"id": after["id"], "reason": "合成撤回"})
        self.w.rejects("conflict", "publisher", "issue-release", {
            "id": "backwards", "scan": first["id"], "previous": None,
        })
        page = self.w.run("publisher", "release-history", {
            "channel": "partner-review", "package": "winter-river", "limit": 1,
        })
        self.assertEqual(page["items"][0]["id"], "after")
        prior = self.w.run("publisher", "release-history", {
            "channel": "partner-review", "package": "winter-river", "before": page["before"],
        })
        self.assertEqual(prior["items"][0]["retired_reason"], "superseded")
