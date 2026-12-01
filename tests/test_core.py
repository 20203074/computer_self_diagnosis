# -*- coding: utf-8 -*-
"""핵심 엔진, JSON 데이터 로더, 보안(화이트리스트/XSS), 컨트롤러 단위 테스트."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from controller.app_controller import AppController
from core.analyzer import SystemShutdownAnalyzer
from core.data_loader import (
    load_bugcheck_database,
    load_hardware_guides,
    load_known_drivers,
)
from core.hardware_advisor import get_hardware_advice, resolve_hardware_key
from core.repair_engine import (
    ALLOWED_REPAIR_TASKS,
    build_elevated_worker_launch_spec,
    filter_progress_spam,
    format_progress_line,
    get_task_command_preview,
    parse_progress_line,
)
from core.report_generator import ReportGenerator


class TestJsonDataAndSecurity(unittest.TestCase):
    def test_json_databases_load_non_empty(self):
        bugchecks = load_bugcheck_database()
        drivers = load_known_drivers()
        guides = load_hardware_guides()
        self.assertGreaterEqual(len(bugchecks), 20)
        self.assertIn(0x116, bugchecks)
        self.assertIn("nvlddmkm.sys", drivers)
        self.assertIn("PSU_OR_POWER", guides)
        self.assertIn("GPU", guides)

    def test_whitelist_rejects_arbitrary_task(self):
        with self.assertRaises(ValueError):
            build_elevated_worker_launch_spec("rm -rf /", log_file=__import__("pathlib").Path("a.log"))

        for task_id in ALLOWED_REPAIR_TASKS:
            preview = get_task_command_preview(task_id)
            self.assertIn(ALLOWED_REPAIR_TASKS[task_id]["title"], preview)

    def test_analyzer_driver_matching_respects_time_window(self):
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-11-30 10:00:00", "BugcheckCode": "278", "PowerButtonTimestamp": "0"}
            ],
            "BugChecks": [
                # 5일 전 과거 이벤트의 드라이버는 매칭되면 안 됨
                {"Time": "2026-11-25 10:00:00", "Message": "Faulting module: nvlddmkm.sys"}
            ],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
        }
        result = analyzer.analyze(force_refresh=False)
        self.assertIsNone(result["latest_event"]["faulting_driver"])

    def test_analyzer_whea_not_overwritten_by_lower_score(self):
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-11-30 10:00:00", "BugcheckCode": "59", "PowerButtonTimestamp": "0"}
            ],
            "BugChecks": [],
            "WheaErrors": [{"Time": "2026-11-30 10:00:00", "Id": 18, "Message": "CPU error"}],
            "ThermalEvents": [{"Time": "2026-11-30 09:59:55", "Id": 86, "Message": "Thermal trip"}],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
        }
        result = analyzer.analyze(force_refresh=False)
        self.assertEqual(result["verdict"], "HARDWARE")
        self.assertEqual(result["primary_component"], "CPU_OR_MAINBOARD")

    def test_html_report_escapes_xss_payload(self):
        malicious_analysis = {
            "timestamp": "2026-11-30 10:00:00",
            "verdict": "SOFTWARE",
            "verdict_title": "<script>alert(1)</script>",
            "confidence": "높음",
            "primary_component": "GPU",
            "is_hardware_fault": False,
            "is_software_fault": True,
            "evidence_list": ["<img src=x onerror=alert(1)>"],
            "events_timeline": [
                {
                    "time": "2026-11-30 10:00:00",
                    "category": "SOFTWARE",
                    "title": "<b>bad</b>",
                    "bugcheck_code_hex": "0x0000003B",
                    "faulting_driver": "<script>bad.sys</script>",
                    "summary": "test & check",
                }
            ],
            "statistics": {"crashes_24h": 1, "crashes_7d": 1, "minidump_count": 0},
        }
        html_out = ReportGenerator.build_html_report(malicious_analysis)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertNotIn("<img src=x onerror=alert(1)>", html_out)

    def test_controller_hardware_label_sync(self):
        ctrl = AppController()
        resolved, label, guide = ctrl.get_hardware_guide_by_component("GPU")
        self.assertEqual(resolved, "GPU")
        self.assertIn("그래픽카드", label)
        self.assertEqual(guide["component_name"], get_hardware_advice("GPU")["component_name"])
        self.assertEqual(resolve_hardware_key("UNKNOWN_THING"), "PSU_OR_POWER")

    def test_dism_progress_spam_filter_and_marker(self):
        state = {}
        self.assertIsNotNone(filter_progress_spam("[====== 62.6% ======]", state))
        # 같은 5% 구간 중복 출력은 무시되어야 함
        self.assertIsNone(filter_progress_spam("[====== 62.6% ======]", state))
        self.assertIsNone(filter_progress_spam("[====== 63.8% ======]", state))
        # 다음 5% 구간(65%)은 출력되어야 함
        self.assertIn("65.0%", filter_progress_spam("[======= 65.0% ======]", state))

        marker = format_progress_line(0.42, "3/6 DISM 점검 중")
        parsed = parse_progress_line(marker)
        self.assertIsNotNone(parsed)
        self.assertAlmostEqual(parsed[0], 0.42, places=2)
        self.assertEqual(parsed[1], "3/6 DISM 점검 중")


if __name__ == "__main__":
    unittest.main()
