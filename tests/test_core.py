# -*- coding: utf-8 -*-
"""핵심 엔진, JSON 데이터 로더, HistoryStore, 보안(화이트리스트/XSS), 수리 안전성 단위 테스트."""

from datetime import datetime
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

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
    SoftwareRepairEngine,
    build_elevated_worker_launch_spec,
    filter_progress_spam,
    format_progress_line,
    get_task_command_preview,
    parse_progress_line,
)
from core.report_generator import ReportGenerator
from history.store import HistoryStore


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
            build_elevated_worker_launch_spec("rm -rf /", log_file=Path("a.log"))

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

    def test_analyzer_event_6008_and_minidump_driver_scan(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dmp_file = Path(tmpdir) / "test.dmp"
            dmp_file.write_bytes(b"PAGEDU64\x00\x00some_stack_data_nvlddmkm.sys_end")

            analyzer = SystemShutdownAnalyzer()
            analyzer.raw_data = {
                "KernelPower": [
                    {"Time": "2026-11-30 14:20:00", "BugcheckCode": "278", "PowerButtonTimestamp": "0"}
                ],
                "UnexpectedShutdowns": [{"Time": "2026-11-30 14:19:50", "Message": "Unexpected shutdown"}],
                "BugChecks": [],
                "WheaErrors": [],
                "ThermalEvents": [],
                "Disks": [],
                "Minidumps": [{"Name": "test.dmp", "FullName": str(dmp_file)}],
                "SystemInfo": {"OS": "Windows 11", "CPU": "Ryzen 7", "RAM_GB": 32.0},
                "FastStartup": 0,
            }
            result = analyzer.analyze(force_refresh=False)
            self.assertEqual(result["latest_event"]["faulting_driver"], "nvlddmkm.sys")
            self.assertEqual(result["statistics"]["unexpected_shutdown_count"], 1)
            self.assertEqual(result["system_info"]["CPU"], "Ryzen 7")

    def test_html_report_escapes_xss_payload_and_includes_system_info(self):
        malicious_analysis = {
            "timestamp": "2026-11-30 10:00:00",
            "verdict": "SOFTWARE",
            "verdict_title": "<script>alert(1)</script>",
            "confidence": "높음",
            "primary_component": "GPU",
            "is_hardware_fault": False,
            "is_software_fault": True,
            "system_info": {
                "OS": "Windows 11 <script>",
                "CPU": "Intel i7",
                "RAM_GB": 32.0,
                "Mainboard": "ASUS",
                "UptimeHours": 5.5,
                "GPUs": [{"Name": "RTX 4070", "DriverVersion": "560.0"}],
            },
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
        self.assertIn("RTX 4070", html_out)
        self.assertNotIn("<img src=x onerror=alert(1)>", html_out)

        txt_out = ReportGenerator.build_text_report(malicious_analysis)
        self.assertIn("[0. 시스템 하드웨어 및 OS 사양]", txt_out)
        self.assertIn("Intel i7", txt_out)

    def test_controller_hardware_label_sync(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ctrl = AppController(history_dir=Path(tmpdir))
            resolved, label, guide = ctrl.get_hardware_guide_by_component("GPU")
            self.assertEqual(resolved, "GPU")
            self.assertIn("그래픽카드", label)
            self.assertEqual(guide["component_name"], get_hardware_advice("GPU")["component_name"])
            self.assertEqual(resolve_hardware_key("UNKNOWN_THING"), "PSU_OR_POWER")

    def test_dism_progress_spam_filter_and_marker(self):
        state = {}
        self.assertIsNotNone(filter_progress_spam("[====== 62.6% ======]", state))
        self.assertIsNone(filter_progress_spam("[====== 62.6% ======]", state))
        self.assertIsNone(filter_progress_spam("[====== 63.8% ======]", state))
        self.assertIn("65.0%", filter_progress_spam("[======= 65.0% ======]", state))

        marker = format_progress_line(0.42, "3/6 DISM 점검 중")
        parsed = parse_progress_line(marker)
        self.assertIsNotNone(parsed)
        self.assertAlmostEqual(parsed[0], 0.42, places=2)
        self.assertEqual(parsed[1], "3/6 DISM 점검 중")

    def test_history_store_dedup_and_infographic_aggregation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = HistoryStore(history_dir=Path(tmpdir))
            sample_analysis = {
                "timestamp": "2026-12-01 09:00:00",
                "verdict": "HARDWARE",
                "verdict_title": "하드웨어 의심",
                "confidence": "높음",
                "primary_component": "PSU_OR_POWER",
                "statistics": {"crashes_24h": 2, "crashes_7d": 2, "minidump_count": 0},
                "events_timeline": [
                    {
                        "time": "2026-12-01 02:15:00",
                        "category": "HARDWARE",
                        "component": "PSU_OR_POWER",
                        "bugcheck_code_hex": "0x00000000",
                        "title": "갑작스러운 전원 중단",
                        "summary": "전원 차단",
                    },
                    {
                        "time": "2026-11-30 21:30:00",
                        "category": "SOFTWARE",
                        "component": "GPU",
                        "bugcheck_code_hex": "0x00000116",
                        "title": "VIDEO_TDR_FAILURE",
                        "summary": "드라이버 타임아웃",
                    },
                ],
            }
            # 같은 분석을 2번 기록해도 이벤트 중복은 제거되어야 함
            store.record_analysis(sample_analysis)
            store.record_analysis(sample_analysis)

            summary = store.build_infographic_summary(
                days=7, reference_now=datetime(2026, 12, 1, 12, 0, 0)
            )
            self.assertEqual(summary["total_snapshots"], 2)
            self.assertEqual(summary["total_events"], 2)
            self.assertEqual(summary["category_counts"]["HARDWARE"], 1)
            self.assertEqual(summary["category_counts"]["SOFTWARE"], 1)

            period_dict = dict(summary["period_counts"])
            self.assertEqual(period_dict["새벽 (00-05)"], 1)
            self.assertEqual(period_dict["저녁 (18-23)"], 1)

    def test_dism_smart_repair_skips_restore_when_healthy(self):
        engine = SoftwareRepairEngine()
        mock_res = MagicMock(returncode=0, stdout="No component store corruption detected.", stderr="")
        with patch("core.repair_engine.subprocess.run", return_value=mock_res), patch.object(
            engine, "run_dism_repair", return_value=True
        ) as mock_restore:
            ok = engine.run_dism_smart_repair()
            self.assertTrue(ok)
            mock_restore.assert_not_called()

    def test_dism_smart_repair_runs_restore_when_corrupted(self):
        engine = SoftwareRepairEngine()
        mock_res = MagicMock(returncode=0, stdout="The component store is repairable.", stderr="")
        with patch("core.repair_engine.subprocess.run", return_value=mock_res), patch.object(
            engine, "run_dism_repair", return_value=True
        ) as mock_restore:
            ok = engine.run_dism_smart_repair()
            self.assertTrue(ok)
            mock_restore.assert_called_once()

    def test_clean_update_cache_restarts_services_on_exception(self):
        engine = SoftwareRepairEngine()
        calls = []

        def fake_run(cmd, **_kwargs):
            calls.append(cmd)
            if cmd == ["net", "stop", "bits"]:
                raise RuntimeError("simulated stop error")
            return MagicMock(returncode=0)

        with patch("core.repair_engine.subprocess.run", side_effect=fake_run):
            ok = engine.clean_update_cache()
            self.assertFalse(ok)
            self.assertIn(["net", "start", "wuauserv"], calls)
            self.assertIn(["net", "start", "bits"], calls)

    def test_repair_engine_detects_cancel_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cancel_flag = Path(tmpdir) / "worker.cancel"
            engine = SoftwareRepairEngine(cancel_file=cancel_flag)
            self.assertFalse(engine.is_cancel_requested())
            cancel_flag.write_text("CANCEL", encoding="utf-8")
            self.assertTrue(engine.is_cancel_requested())


if __name__ == "__main__":
    unittest.main()
