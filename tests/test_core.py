# -*- coding: utf-8 -*-
"""
핵심 엔진, SQLite HistoryStore, 규칙 DB 자동 동기화, 실시간 센서,
미니덤프 구조/cdb 스택 분석, 드라이버 감사, 보안 및 회귀 단위 테스트.
"""

import codecs
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from controller.app_controller import AppController
from core.analyzer import SystemShutdownAnalyzer
from core.data_loader import (
    load_bugcheck_database,
    load_driver_policies,
    load_hardware_guides,
    load_known_drivers,
)
from core.driver_advisor import (
    DriverAdvisor,
    compare_versions,
    is_safe_https_url,
    normalize_nvidia_version,
)
from core.hardware_advisor import get_hardware_advice, resolve_hardware_key
from core.minidump_analyzer import MinidumpAnalyzer
from core.repair_engine import (
    ALLOWED_REPAIR_TASKS,
    SoftwareRepairEngine,
    _drain_log_file,
    build_elevated_worker_launch_spec,
    interrupt_risk_from_status,
    parse_applied_change,
    parse_restore_point_marker,
    filter_progress_spam,
    format_progress_line,
    get_task_command_preview,
    parse_progress_line,
)
from core.report_generator import ReportGenerator
from core.rules_sync import RulesSyncManager
from core.sensors import HardwareSensorCollector
from history.store import HistoryStore


def _make_synthetic_pagedu64(
    bugcheck_code: int = 0x116,
    os_build: int = 26100,
    params=(0x1, 0x2, 0x3, 0x4),
    extra_tail: bytes = b"",
) -> bytes:
    buf = bytearray(0x1000)
    buf[0:8] = b"PAGEDU64"
    struct.pack_into("<II", buf, 0x08, 15, os_build)
    struct.pack_into("<I", buf, 0x30, 12)
    struct.pack_into("<I", buf, 0x38, bugcheck_code)
    struct.pack_into("<QQQQ", buf, 0x40, *params)
    struct.pack_into("<I", buf, 0xF88, 4)  # Small Memory Dump
    return bytes(buf) + extra_tail


class TestJsonDataAndSecurity(unittest.TestCase):
    def test_json_databases_and_manifest_hashes(self):
        bugchecks = load_bugcheck_database()
        drivers = load_known_drivers()
        guides = load_hardware_guides()
        policies = load_driver_policies()
        self.assertGreaterEqual(len(bugchecks), 20)
        self.assertIn(0x116, bugchecks)
        self.assertIn("nvlddmkm.sys", drivers)
        self.assertIn("PSU_OR_POWER", guides)
        self.assertIn("GPU", guides)
        self.assertIn("vendors", policies)

        data_dir = Path(__file__).resolve().parent.parent / "data"
        manifest = json.loads((data_dir / "manifest.json").read_text(encoding="utf-8"))
        for fname, meta in manifest["files"].items():
            actual = hashlib.sha256((data_dir / fname).read_bytes()).hexdigest().lower()
            self.assertEqual(actual, meta["sha256"].lower())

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
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertIsNone(result["latest_event"]["faulting_driver"])

    def test_analyzer_user_forced_power_button_not_misdiagnosed_as_hardware(self):
        """회귀 테스트: bugchecks.json에 0x0이 있더라도 전원 버튼 강제 종료는 USER_ACTION이어야 함."""
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {
                    "Time": "2026-12-01 10:00:00",
                    "BugcheckCode": "0",
                    "PowerButtonTimestamp": "133700000000000000",
                }
            ],
            "UnexpectedShutdowns": [],
            "BugChecks": [],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(result["verdict"], "USER_ACTION")
        self.assertEqual(result["latest_event"]["category"], "USER_ACTION")
        self.assertTrue(result["latest_event"]["is_user_forced"])

    def test_analyzer_sudden_power_loss_does_not_double_score_over_whea(self):
        """회귀 테스트: BugCheck 0x0 전력 차단(+12)이 중복 가산되어 WHEA(+15)를 덮어쓰면 안 됨."""
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-12-01 10:00:00", "BugcheckCode": "0", "PowerButtonTimestamp": "0"}
            ],
            "BugChecks": [],
            "WheaErrors": [{"Time": "2026-12-01 10:00:00", "Id": 18, "Message": "CPU error"}],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(result["verdict"], "HARDWARE")
        self.assertEqual(result["primary_component"], "CPU_OR_MAINBOARD")
        self.assertIn("순간 종료", result["verdict_title"])
        self.assertIn("WHEA", result["verdict_title"])
        self.assertNotIn("전력 공급 결함 의심", result["verdict_title"])

    def test_corrected_whea_and_old_drivers_do_not_raise_hardware_alarm(self):
        """복구된 WHEA와 구버전 드라이버만으로는 빨간 하드웨어 결함 판정이 나면 안 된다."""
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [],
            "UnexpectedShutdowns": [],
            "BugChecks": [],
            "WheaErrors": [
                {
                    "Time": "2026-11-24 14:14:00",
                    "Id": 17,
                    "Message": "A corrected hardware error has occurred. Component: PCI Express Root Port",
                }
            ],
            "ThermalEvents": [],
            "Disks": [{"FriendlyName": "SSD", "HealthStatus": "Healthy"}],
            "Minidumps": [],
            "FastStartup": 0,
            "InstalledDrivers": [
                {
                    "DeviceClass": "DISPLAY",
                    "DeviceName": "AMD Radeon(TM) Graphics",
                    "Manufacturer": "AMD",
                    "DriverVersion": "31.0.12029.10015",
                    "DriverDate": "2022-11-30",
                }
            ],
            "SystemInfo": {},
            "Sensors": {},
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(result["verdict"], "NOTICE")
        self.assertFalse(result["is_hardware_fault"])
        self.assertNotEqual(result["confidence"], "높음")
        self.assertTrue(any("복구된 오류" in line for line in result["evidence_list"]))
        self.assertFalse(any("치명적" in line for line in result["evidence_list"]))
        self.assertFalse(result["incident_names"]["present"])

    def test_incident_names_come_only_from_the_shutdown_record(self):
        """프로세스와 드라이버 이름은 이번 꺼짐 기록에서만 가져온다."""
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-12-01 10:00:00", "BugcheckCode": "278", "PowerButtonTimestamp": "0"}
            ],
            "UnexpectedShutdowns": [],
            "BugChecks": [
                {"Time": "2026-12-01 10:00:20", "Message": "Faulting module: nvlddmkm.sys"}
            ],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
            "InstalledDrivers": [],
            "SystemInfo": {},
            "Sensors": {},
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        incident = result["incident_names"]
        self.assertTrue(incident["present"])
        self.assertEqual(incident["faulting_driver"], "nvlddmkm.sys")
        self.assertIn("NVIDIA", incident["driver_product"])
        self.assertIsNone(incident["process_name"])

        named = analyzer._build_incident_names(
            latest_event=result["latest_event"],
            minidump_analysis={
                "header": {"bugcheck_code_hex": "0x00000116"},
                "deep_analysis": {"process_name": "Cyberpunk2077.exe", "faulting_driver": "nvlddmkm.sys"},
                "faulting_driver": "nvlddmkm.sys",
            },
            unexp_list=[],
            known_drivers=load_known_drivers(),
        )
        self.assertEqual(named["process_name"], "Cyberpunk2077.exe")
        self.assertEqual(SystemShutdownAnalyzer._lookup_driver_service("../evil"), {})

        text = ReportGenerator.build_text_report(result)
        self.assertIn("이번 꺼짐에 남은 이름", text)
        self.assertIn("nvlddmkm.sys", text)
        self.assertNotIn("Cyberpunk2077.exe", text)

        html_out = ReportGenerator.build_html_report({"incident_names": named, "evidence_list": [], "statistics": {}, "events_timeline": []})
        self.assertIn("Cyberpunk2077.exe", html_out)
        self.assertIn("이번 꺼짐에 남은 이름", html_out)

    def test_verdict_follows_the_incident_not_a_power_supply_score(self):
        """같은 시각의 WHEA는 원인으로 붙고, 문장은 그 꺼짐의 코드에서 나옵니다."""
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-12-01 10:00:00", "BugcheckCode": "292", "PowerButtonTimestamp": "0"}
            ],
            "BugChecks": [],
            "WheaErrors": [{"Time": "2026-10-01 10:00:00", "Id": 18, "Message": "CPU fatal"}],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
            "SystemInfo": {},
            "Sensors": {"warnings": [{"severity": "CRITICAL", "component": "PSU_OR_POWER", "message": "지금 뜨겁습니다"}]},
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertIn("0x00000124", result["verdict_title"])
        self.assertNotIn("전력 공급 결함", result["verdict_title"])
        self.assertNotIn("같은 시각의 WHEA", result["verdict_title"])
        self.assertEqual(result["primary_component"], "CPU_OR_MAINBOARD")
        self.assertEqual(result["recommended_action"]["kind"], "hardware_check")

    def test_live_sensor_alone_does_not_become_a_hardware_fault(self):
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [],
            "UnexpectedShutdowns": [],
            "BugChecks": [],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
            "SystemInfo": {},
            "Sensors": {"warnings": [{"severity": "CRITICAL", "message": "CPU 95C"}]},
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(result["verdict"], "NOTICE")
        self.assertEqual(result["recommended_action"]["kind"], "none")
        self.assertFalse(result["is_hardware_fault"])

    def test_laptop_power_guide_does_not_describe_an_atx_supply(self):
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-12-01 10:00:00", "BugcheckCode": "0", "PowerButtonTimestamp": "0"}
            ],
            "BugChecks": [],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
            "SystemInfo": {"PCSystemType": 2, "Model": "ROG Strix"},
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(result["system_info"]["FormFactor"], "laptop")
        self.assertIn("순간 종료", result["verdict_title"])
        self.assertNotIn("전력 공급 결함", result["verdict_title"])
        guide = get_hardware_advice(result["primary_component"], "laptop")
        blob = " ".join(guide.get("replacement_steps", [])) + guide.get("why_it_happened", "")
        self.assertNotIn("나사 4개", blob)
        self.assertIn("어댑터", blob)
        joined = " ".join(ALLOWED_REPAIR_TASKS["full_repair"]["commands"]).lower()
        self.assertNotIn("winsock", joined)

    def test_verdict_uses_bugcheck_and_ignores_live_sensor_score(self):
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-12-01 10:00:00", "BugcheckCode": "292", "PowerButtonTimestamp": "0"}
            ],
            "BugChecks": [],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
            "Sensors": {"warnings": [{"severity": "CRITICAL", "component": "PSU_OR_POWER", "message": "전압 낮음"}]},
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertIn("0x00000124", result["verdict_title"])
        self.assertIn("WHEA_UNCORRECTABLE_ERROR", result["verdict_title"])
        self.assertEqual(result["primary_component"], "CPU_OR_MAINBOARD")
        self.assertNotIn("전력 공급 결함 의심", result["verdict_title"])

        analyzer.raw_data = {
            "KernelPower": [],
            "UnexpectedShutdowns": [],
            "BugChecks": [],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
            "Sensors": {"warnings": [{"severity": "CRITICAL", "message": "CPU 93도"}]},
            "InstalledDrivers": [],
            "SystemInfo": {},
        }
        quiet = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(quiet["verdict"], "NOTICE")
        self.assertFalse(quiet["is_hardware_fault"])
        self.assertEqual(quiet["recommended_action"]["kind"], "none")

    def test_laptop_power_loss_guide_and_single_next_action(self):
        analyzer = SystemShutdownAnalyzer()
        analyzer.raw_data = {
            "KernelPower": [
                {"Time": "2026-12-01 11:00:00", "BugcheckCode": "0", "PowerButtonTimestamp": "0"}
            ],
            "BugChecks": [],
            "WheaErrors": [],
            "ThermalEvents": [],
            "Disks": [],
            "Minidumps": [],
            "FastStartup": 0,
            "SystemInfo": {"PCSystemType": 2, "Manufacturer": "ASUSTeK", "Model": "ROG Strix G15"},
        }
        result = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(result["system_info"]["FormFactor"], "laptop")
        self.assertIn("순간 종료", result["verdict_title"])
        self.assertEqual(result["recommended_action"]["kind"], "hardware_check")
        guide = get_hardware_advice("PSU_OR_POWER", "laptop")
        self.assertIn("어댑터", guide["component_name"])
        self.assertNotIn("나사 4개", "\n".join(guide["replacement_steps"]))

        analyzer.raw_data["KernelPower"] = [
            {"Time": "2026-12-01 11:00:00", "BugcheckCode": "278", "PowerButtonTimestamp": "0"}
        ]
        analyzer.raw_data["BugChecks"] = [
            {"Time": "2026-12-01 11:00:10", "Message": "Faulting module: nvlddmkm.sys"}
        ]
        gpu = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(gpu["recommended_action"]["kind"], "oem_driver")
        self.assertFalse(gpu["is_hardware_fault"])
        self.assertIn("제조사", gpu["recommended_action"]["title"])

        analyzer.raw_data["KernelPower"] = [
            {"Time": "2026-12-01 11:00:00", "BugcheckCode": "26", "PowerButtonTimestamp": "0"}
        ]
        analyzer.raw_data["BugChecks"] = []
        memory = analyzer.analyze(force_refresh=False, enable_cdb=False)
        self.assertEqual(memory["recommended_action"]["kind"], "memory_diagnostic")

    def test_analyzer_thermal_query_excludes_boot_event_125(self):
        """회귀 테스트: 정상 부팅 정보 로그 Event ID 125가 과열 셧다운 필터에 포함되지 않아야 함."""
        src = (Path(__file__).resolve().parent.parent / "core" / "analyzer.py").read_text(encoding="utf-8")
        self.assertNotIn("Id=86,125", src)
        self.assertIn("Id=86}", src)

    def test_minidump_binary_header_and_no_false_positive_driver_scan(self):
        """구조적 헤더 파싱이 정확히 동작하고, 로드 모듈 문자열(nvlddmkm.sys)만으로 오탐하지 않아야 함."""
        with tempfile.TemporaryDirectory() as tmpdir:
            dmp_file = Path(tmpdir) / "test.dmp"
            dmp_file.write_bytes(
                _make_synthetic_pagedu64(
                    bugcheck_code=0x1A,
                    os_build=26100,
                    extra_tail=b"loaded_modules_nvlddmkm.sys_dxgkrnl.sys",
                )
            )
            parsed = MinidumpAnalyzer.analyze_minidump(str(dmp_file), enable_cdb=False)
            self.assertIsNotNone(parsed["header"])
            self.assertEqual(parsed["header"]["bugcheck_code_hex"], "0x0000001A")
            self.assertEqual(parsed["header"]["os_build"], 26100)
            self.assertIsNone(parsed["faulting_driver"])

    def test_minidump_cdb_analyze_output_parser(self):
        sample_cdb = """
        BUGCHECK_CODE:  116
        BUGCHECK_STR:  0x116
        PROCESS_NAME:  Cyberpunk2077.exe
        MODULE_NAME: nvlddmkm
        IMAGE_NAME:  nvlddmkm.sys
        FAILURE_BUCKET_ID:  0x116_IMAGE_nvlddmkm.sys
        STACK_TEXT:
        fffff801`11111111 fffff801`22222222 : nt!KeBugCheckEx
        fffff801`33333333 fffff801`44444444 : dxgkrnl!TdrResetFromTimeout+0x15
        fffff801`55555555 fffff801`66666666 : nvlddmkm+0x4a120
        SYMBOL_NAME: nvlddmkm+4a120
        """
        parsed = MinidumpAnalyzer.parse_cdb_output(sample_cdb)
        self.assertTrue(parsed["analyzed"])
        self.assertEqual(parsed["faulting_driver"], "nvlddmkm.sys")
        self.assertEqual(parsed["process_name"], "Cyberpunk2077.exe")
        self.assertEqual(parsed["failure_bucket_id"], "0x116_IMAGE_nvlddmkm.sys")
        self.assertEqual(len(parsed["stack_frames"]), 3)

    def test_html_report_escapes_xss_and_hides_hw_card_when_software_only(self):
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
            "sensors": {
                "available": True,
                "sources": ["nvidia-smi"],
                "gpu_temp_c": 45.2,
                "gpu_power_w": 38.5,
                "voltages": [],
                "warnings": [],
            },
            "driver_audit": {
                "warnings": [],
                "official_links": [
                    {"name": "NVIDIA", "url": "https://www.nvidia.com/ko-kr/drivers/", "reason": "GPU"},
                    {"name": "Bad", "url": "javascript:alert(1)", "reason": "XSS"},
                ],
            },
            "evidence_list": ["<img src=x onerror=alert(1)>"],
            "events_timeline": [
                {
                    "time": "2026-11-30 10:00:00",
                    "category": "USER_ACTION",
                    "title": "<b>bad</b>",
                    "bugcheck_code_hex": "0x00000000",
                    "faulting_driver": "<script>bad.sys</script>",
                    "summary": "test & check",
                }
            ],
            "statistics": {"crashes_24h": 1, "crashes_7d": 1, "minidump_count": 0},
        }
        html_out = ReportGenerator.build_html_report(malicious_analysis)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertNotIn("javascript:alert(1)", html_out)
        self.assertIn("badge-user", html_out)
        self.assertNotIn("하드웨어 부품 점검 및 교체 안내", html_out)
        self.assertIn("45.2", html_out)

        txt_out = ReportGenerator.build_text_report(malicious_analysis)
        self.assertIn("[0-1. 실시간 온도 · 전압 · 전력 센서]", txt_out)
        self.assertIn("45.2 °C", txt_out)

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

    def test_sqlite_history_store_dedup_filtering_and_before_after_comparison(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = HistoryStore(history_dir=Path(tmpdir))
            sample_analysis = {
                "timestamp": "2026-12-01 09:00:00",
                "verdict": "HARDWARE",
                "verdict_title": "하드웨어 의심",
                "confidence": "높음",
                "primary_component": "PSU_OR_POWER",
                "statistics": {"crashes_24h": 2, "crashes_7d": 3, "minidump_count": 0},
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
                        "time": "2026-11-28 21:30:00",
                        "category": "SOFTWARE",
                        "component": "GPU",
                        "bugcheck_code_hex": "0x00000116",
                        "title": "VIDEO_TDR_FAILURE",
                        "summary": "드라이버 타임아웃",
                    },
                    {
                        "time": "2026-11-10 15:00:00",
                        "category": "SOFTWARE",
                        "component": "DRIVER",
                        "bugcheck_code_hex": "0x0000003B",
                        "title": "과거 크래시",
                        "summary": "20일 전 이벤트",
                    },
                ],
            }
            store.record_analysis(sample_analysis)
            store.record_analysis(sample_analysis)

            # 14일 필터: 11-10 이벤트는 제외되어 2건만 조회되어야 함
            summary_14 = store.build_infographic_summary(
                days=14, reference_now=datetime(2026, 12, 1, 12, 0, 0)
            )
            self.assertEqual(summary_14["backend"], "sqlite3")
            self.assertEqual(summary_14["total_snapshots"], 2)
            self.assertEqual(summary_14["total_events"], 2)
            self.assertEqual(summary_14["total_all_events"], 3)

            # 원인 유형 필터: HARDWARE만 조회 시 1건
            summary_hw = store.build_infographic_summary(
                days=0, category="HARDWARE", reference_now=datetime(2026, 12, 1, 12, 0, 0)
            )
            self.assertEqual(summary_hw["total_events"], 1)

            # 수리 전/후 비교 테스트: 12-01 10:00에 수리 완료 -> 수리 전 7일 2건 vs 수리 후 0건 -> IMPROVED
            store.record_repair_action(
                task_id="full_repair",
                task_title="원클릭 통합 시스템 자동 수리",
                success=True,
                executed_at="2026-12-01 10:00:00",
            )
            comp = store.get_before_after_repair_comparison(
                window_days=7, reference_now=datetime(2026, 12, 5, 10, 0, 0)
            )
            self.assertTrue(comp["has_repair"])
            self.assertEqual(comp["before_count"], 2)
            self.assertEqual(comp["after_count"], 0)
            self.assertEqual(comp["trend"], "IMPROVED")

    def test_sqlite_history_store_migrates_legacy_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            legacy_file = tmp_path / "diagnosis_history.json"
            legacy_file.write_text(
                json.dumps({
                    "version": 1,
                    "snapshots": [{"recorded_at": "2026-11-29 10:00:00", "verdict": "SOFTWARE"}],
                    "events": [{
                        "time": "2026-11-29 09:00:00",
                        "category": "SOFTWARE",
                        "component": "GPU",
                        "bugcheck_code_hex": "0x00000116",
                        "title": "Legacy TDR",
                        "summary": "migrated",
                    }],
                }),
                encoding="utf-8",
            )
            store = HistoryStore(history_dir=tmp_path)
            loaded = store.load()
            self.assertEqual(len(loaded["snapshots"]), 1)
            self.assertEqual(len(loaded["events"]), 1)
            self.assertEqual(loaded["events"][0]["title"], "Legacy TDR")
            self.assertTrue((tmp_path / "diagnosis_history.json.migrated").is_file())

    def test_rules_sync_etag_sha256_and_integrity_rejection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            cache_dir = tmp_path / "cache"
            bundled_dir = Path(__file__).resolve().parent.parent / "data"

            new_drivers = json.loads((bundled_dir / "drivers.json").read_text(encoding="utf-8"))
            new_drivers["testdrv.sys"] = {"name": "Test Driver", "component": "GPU"}
            new_drivers_bytes = json.dumps(new_drivers, ensure_ascii=False).encode("utf-8")
            new_drivers_hash = hashlib.sha256(new_drivers_bytes).hexdigest()

            bug_bytes = (bundled_dir / "bugchecks.json").read_bytes()
            hw_bytes = (bundled_dir / "hardware_guides.json").read_bytes()
            pol_bytes = (bundled_dir / "driver_policies.json").read_bytes()

            manifest = {
                "schema_version": 1,
                "rules_version": "2026.12.99",
                "files": {
                    "bugchecks.json": {"sha256": hashlib.sha256(bug_bytes).hexdigest()},
                    "drivers.json": {"sha256": new_drivers_hash},
                    "hardware_guides.json": {"sha256": hashlib.sha256(hw_bytes).hexdigest()},
                    "driver_policies.json": {"sha256": hashlib.sha256(pol_bytes).hexdigest()},
                },
            }
            manifest_bytes = json.dumps(manifest).encode("utf-8")

            calls = []

            def fake_fetch(url: str, headers: dict, _timeout: float):
                calls.append((url, dict(headers)))
                if url.endswith("/manifest.json"):
                    if headers.get("If-None-Match") == '"etag-v99"':
                        return 304, b"", {"etag": '"etag-v99"'}
                    return 200, manifest_bytes, {"etag": '"etag-v99"'}
                if url.endswith("/drivers.json"):
                    return 200, new_drivers_bytes, {"etag": '"etag-drv"'}
                return 404, b"", {}

            mgr = RulesSyncManager(
                base_url="https://example.com/rules",
                cache_dir=cache_dir,
                bundled_dir=bundled_dir,
                fetcher=fake_fetch,
            )
            # 1차 동기화: 해시가 다른 drivers.json만 선택 다운로드해야 함
            res1 = mgr.sync()
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["status"], "updated")
            self.assertEqual(res1["updated_files"], ["drivers.json"])
            self.assertTrue((cache_dir / "drivers.json").is_file())

            # 2차 동기화: ETag 304로 추가 파일 다운로드 0건
            calls.clear()
            res2 = mgr.sync()
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["status"], "up_to_date")
            self.assertEqual(len(calls), 1)

            # SHA-256 변조 차단 테스트
            def tampered_fetch(url: str, _headers: dict, _timeout: float):
                if url.endswith("/manifest.json"):
                    return 200, manifest_bytes, {"etag": '"etag-tampered"'}
                return 200, b'{"evil.sys": {"component": "GPU"}}', {}

            mgr_bad = RulesSyncManager(
                base_url="https://example.com/rules",
                cache_dir=tmp_path / "cache_bad",
                bundled_dir=bundled_dir,
                fetcher=tampered_fetch,
            )
            res_bad = mgr_bad.sync()
            self.assertEqual(res_bad["updated_files"], [])
            self.assertFalse((tmp_path / "cache_bad" / "drivers.json").exists())

            # HTTP 비보안 URL 거부 테스트
            with self.assertRaises(ValueError):
                RulesSyncManager(base_url="http://insecure.example.com/rules")

    def test_sensors_nvidia_smi_and_lhm_voltage_thermal_warnings(self):
        nvidia_out = "NVIDIA GeForce RTX 3060, 42.38, 39.59, 0, 621.24\n"
        parsed_nv = HardwareSensorCollector.parse_nvidia_smi_output(nvidia_out)
        self.assertEqual(len(parsed_nv), 1)
        self.assertAlmostEqual(parsed_nv[0]["temp_c"], 42.38, places=2)
        self.assertEqual(parsed_nv[0]["driver_version"], "621.24")

        wmi_payload = {
            "Provider": "LibreHardwareMonitor",
            "Sensors": [
                {"Name": "CPU Package", "SensorType": "Temperature", "Value": 93.5, "HardwareType": "Cpu", "HardwareName": "Ryzen 5"},
                {"Name": "+12V", "SensorType": "Voltage", "Value": 11.10, "HardwareType": "Motherboard", "HardwareName": "B550M"},
            ],
        }
        evaluated = HardwareSensorCollector.normalize_and_evaluate(wmi_payload, parsed_nv)
        self.assertTrue(evaluated["lhm_connected"])
        self.assertEqual(evaluated["cpu_temp_c"], 93.5)
        self.assertEqual(evaluated["gpu_temp_c"], 42.4)
        comps = {w["component"] for w in evaluated["warnings"]}
        self.assertIn("CPU_OR_MAINBOARD", comps)
        self.assertIn("PSU_OR_POWER", comps)

    def test_driver_advisor_version_normalization_warnings_and_links(self):
        self.assertEqual(normalize_nvidia_version("32.0.16.2124"), "621.24")
        self.assertEqual(normalize_nvidia_version("31.0.15.4601"), "546.01")
        self.assertEqual(compare_versions("546.01", "551.86"), -1)
        self.assertEqual(compare_versions("621.24", "551.86"), 1)
        self.assertTrue(is_safe_https_url("https://www.nvidia.com/ko-kr/drivers/"))
        self.assertFalse(is_safe_https_url("javascript:alert(1)"))

        audit = DriverAdvisor.evaluate(
            installed_drivers=[
                {
                    "DeviceClass": "DISPLAY",
                    "DeviceName": "NVIDIA GeForce RTX 3060",
                    "Manufacturer": "NVIDIA",
                    "DriverVersion": "31.0.15.4601",
                    "DriverDate": "2023-10-31",
                },
                {
                    "DeviceClass": "NET",
                    "DeviceName": "Realtek PCIe GbE Family Controller",
                    "Manufacturer": "Realtek",
                    "DriverVersion": "10.63.1014.2022",
                    "DriverDate": "2022-10-14",
                },
                {
                    "DeviceClass": "MEDIA",
                    "DeviceName": "High Definition Audio Device",
                    "Manufacturer": "Microsoft",
                    "DriverVersion": "10.0.26100.1",
                    "DriverDate": "2020-01-01",
                },
            ],
            system_info={
                "CPU": "AMD Ryzen 5 5600X",
                "Mainboard": "ASUSTeK PRIME B550M-K",
                "GPUs": [{"Name": "NVIDIA GeForce RTX 3060", "DriverVersion": "31.0.15.4601"}],
            },
            disks=[{"FriendlyName": "Samsung SSD 980 PRO 1TB"}],
            reference_now=datetime(2026, 12, 2),
        )
        # GPU 구버전 + Realtek 구버전은 경고, Microsoft 기본 오디오는 스킵
        warned_names = [w["device_name"] for w in audit["warnings"]]
        self.assertIn("NVIDIA GeForce RTX 3060", warned_names)
        self.assertIn("Realtek PCIe GbE Family Controller", warned_names)
        self.assertNotIn("High Definition Audio Device", warned_names)

        vendors = {lk["vendor"] for lk in audit["official_links"]}
        self.assertTrue({"nvidia", "asus", "amd", "realtek", "samsung"}.issubset(vendors))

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

    def test_close_during_repair_stops_and_offers_restore_point_only_when_risky(self):
        """종료 중단 신호와, 위험한 단계에서만 복원 지점 번호를 기억하는지 확인합니다."""
        _exe, params, _cwd = build_elevated_worker_launch_spec("sfc", Path("worker.log"))
        self.assertIn("--parent-pid", params)
        self.assertIsNone(parse_restore_point_marker("일반 로그"))
        self.assertEqual(parse_restore_point_marker("@@RESTOREPOINT|42"), 42)
        self.assertFalse(interrupt_risk_from_status("2/6 빠른 시작 켜기 최적화 중..."))
        self.assertTrue(interrupt_risk_from_status("4/6 손상된 시스템 파일 복구 (SFC) 중..."))
        self.assertTrue(interrupt_risk_from_status("DISM /RestoreHealth"))

        with tempfile.TemporaryDirectory() as tmpdir:
            ctrl = AppController(history_dir=Path(tmpdir))
            cancel_flag = Path(tmpdir) / "worker.cancel"
            ctrl._cancel_file = cancel_flag
            ctrl.note_repair_output("@@RESTOREPOINT|42")
            ctrl.note_repair_output("@@APPLIED|fast_startup")
            ctrl.note_repair_output("4/6 손상된 시스템 파일 복구 (SFC) 중...")
            self.assertEqual(parse_applied_change("@@APPLIED|winsock"), "winsock")
            self.assertIsNone(parse_applied_change("4/6 손상된 시스템 파일 복구 (SFC) 중..."))
            self.assertEqual(ctrl.restore_point_sequence, 42)
            self.assertTrue(ctrl.can_rollback_applied_changes)
            self.assertTrue(ctrl.repair_interrupt_is_risky)
            ctrl.stop_repair_for_shutdown()
            self.assertEqual(cancel_flag.read_text(encoding="utf-8"), "CANCEL")
            self.assertTrue(ctrl._cancel_event.is_set())

    def test_repair_engine_cancel_file_and_reset_cancel(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cancel_flag = Path(tmpdir) / "worker.cancel"
            engine = SoftwareRepairEngine(cancel_file=cancel_flag)
            self.assertFalse(engine.is_cancel_requested())
            cancel_flag.write_text("CANCEL", encoding="utf-8")
            self.assertTrue(engine.is_cancel_requested())

        # 관리자 모드 재실행 시 이전 cancel 상태가 초기화되어야 함
        engine2 = SoftwareRepairEngine()
        engine2.cancel()
        self.assertTrue(engine2.is_cancel_requested())
        proc = MagicMock()
        proc.poll.return_value = None
        proc.stdout.read.side_effect = [b"running\n", b""]
        proc.wait.return_value = 0
        engine2._cancel_requested = True
        with patch("core.repair_engine.subprocess.Popen", return_value=proc):
            code = engine2.run_command_stream(["sfc.exe", "/scannow"], log_callback=lambda _m: None)
        self.assertNotEqual(code, -1)
        proc.terminate.assert_not_called()
        with patch.object(engine2, "run_sfc_repair", return_value=True) as mock_sfc:
            self.assertTrue(engine2.execute_task_sync("sfc"))
            self.assertFalse(engine2.is_cancel_requested())
            mock_sfc.assert_called_once()

    def test_schedule_memory_diagnostic_uses_runas_when_non_admin(self):
        engine = SoftwareRepairEngine()
        with patch("core.repair_engine.is_admin", return_value=False), patch(
            "core.repair_engine.ctypes.windll.shell32.ShellExecuteW", return_value=42
        ) as mock_shell:
            ok = engine.schedule_memory_diagnostic()
            self.assertTrue(ok)
            mock_shell.assert_called_once_with(None, "runas", "mdsched.exe", None, None, 1)

    def test_incremental_utf8_log_drain_and_sfc_utf16_decode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "worker.log"
            # 한글 UTF-8 3바이트 문자를 중간에서 잘라 기록해도 깨지지 않아야 함
            full_bytes = "한글 로그 완료\n@@PROGRESS:1.000|완료".encode("utf-8")
            log_file.write_bytes(full_bytes[:5])
            logs = []
            progs = []
            state = {
                "byte_offset": 0,
                "decoder": codecs.getincrementaldecoder("utf-8")(errors="replace"),
                "buffer": "",
            }
            _drain_log_file(log_file, state, logs.append, lambda r, s: progs.append((r, s)), flush_partial=False)
            self.assertEqual(logs, [])

            with log_file.open("ab") as f:
                f.write(full_bytes[5:])
            _drain_log_file(log_file, state, logs.append, lambda r, s: progs.append((r, s)), flush_partial=True)
            self.assertEqual(logs, ["한글 로그 완료"])
            self.assertEqual(progs, [(1.0, "완료")])

        # sfc.exe UTF-16LE 출력 디코딩 확인
        sfc_bytes = "Windows 리소스 보호가 무결성 위반을 발견하지 못했습니다.".encode("utf-16-le")
        decoded = SoftwareRepairEngine._decode_console_line(sfc_bytes, "cp949")
        self.assertIn("무결성 위반", decoded)


if __name__ == "__main__":
    unittest.main()
