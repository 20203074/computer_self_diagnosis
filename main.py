# -*- coding: utf-8 -*-
"""
PC 꺼짐 해결사 (ShutDown Doctor) - 프로그램 진입점 (Entrypoint)
- GUI 실행, CLI 진단 모드, 단발성 관리자 권한 수리 워커(--run-task) 지원
"""

import argparse
import os
from pathlib import Path
import sys
import threading
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.analyzer import SystemShutdownAnalyzer
from core.form_factor import classify_form_factor
from core.hardware_advisor import get_hardware_advice
from core.repair_engine import (
    ALLOWED_REPAIR_TASKS,
    SoftwareRepairEngine,
    format_progress_line,
    is_admin,
    watch_parent_and_cancel,
)
from core.report_generator import ReportGenerator
from core.rules_sync import RulesSyncManager


def run_cli_diagnosis(
    export_txt: Optional[str] = None,
    export_html: Optional[str] = None,
    use_online_symbols: bool = True,
):
    """콘솔 터미널 환경에서 진단을 수행하고 결과를 출력합니다."""
    print("=" * 65)
    print("  🩺 [PC 꺼짐 해결사] 컴퓨터 비정상 꺼짐 원인 진단 중...")
    print("=" * 65)

    analyzer = SystemShutdownAnalyzer()
    res = analyzer.analyze(use_online_symbols=use_online_symbols)

    print(f"\n[최종 진단 결과]: {res.get('verdict')} - {res.get('verdict_title')}")
    print(f" - 진단 신뢰도: {res.get('confidence')}")
    print(f" - 이번 조치 부품: {res.get('primary_component')}")
    action = res.get("recommended_action") or {}
    if action:
        print(f" - 다음 조치: {action.get('title')}")

    sensors = res.get("sensors") or {}
    if sensors.get("available"):
        print("\n[실시간 온도/전압 센서]")
        print(f" - 소스: {', '.join(sensors.get('sources') or [])}")
        if sensors.get("cpu_temp_c") is not None:
            print(f" - CPU 온도: {sensors['cpu_temp_c']} °C")
        if sensors.get("gpu_temp_c") is not None:
            print(f" - GPU 온도: {sensors['gpu_temp_c']} °C")

    stats = res.get("statistics", {})
    print("\n[종료 빈도 통계]")
    print(f" - 최근 24시간 이내 꺼짐: {stats.get('crashes_24h', 0)} 회")
    print(f" - 최근 7일 이내 꺼짐: {stats.get('crashes_7d', 0)} 회")
    print(f" - 저장된 덤프 파일 수: {stats.get('minidump_count', 0)} 개")

    print("\n[주요 감지 근거]")
    for ev in res.get("evidence_list", []):
        print(f" ✔ {ev}")

    driver_audit = res.get("driver_audit") or {}
    if driver_audit.get("warnings"):
        print("\n[드라이버 구버전 경고]")
        for dw in driver_audit["warnings"][:5]:
            print(f" ⚠ {dw.get('device_name')} (v{dw.get('display_version')}): {dw.get('reason')}")

    latest = res.get("latest_event")
    if latest:
        print("\n[가장 최근 꺼짐 세부 정보]")
        print(f" - 일시: {latest.get('time')}")
        print(f" - 코드: {latest.get('bugcheck_code_hex')} ({latest.get('name')})")
        print(f" - 명칭: {latest.get('title')}")
        if latest.get("faulting_driver"):
            print(f" - 원인 드라이버: {latest.get('faulting_driver')}")
        print(f" - 요약: {latest.get('summary')}")

    incident = res.get("incident_names") or {}
    if incident.get("present"):
        print("\n[이번 꺼짐에 남은 이름]")
        if incident.get("process_name"):
            print(f" - 프로세스: {incident.get('process_name')} (미니덤프)")
        else:
            print(" - 프로세스: 이 기록에는 없습니다")
        if incident.get("faulting_driver"):
            print(f" - 원인 드라이버: {incident.get('faulting_driver')}")
            installed = incident.get("service_display_name") or incident.get("driver_product")
            print(f" - 이 드라이버 제품: {installed or '서비스 이름을 찾지 못했습니다'}")
        else:
            print(" - 원인 드라이버: 이 기록에는 없습니다")

    if res.get("is_hardware_fault"):
        form_factor = (res.get("system_info") or {}).get("FormFactor") or classify_form_factor(res.get("system_info"))
        hw = get_hardware_advice(res.get("primary_component", "PSU_OR_POWER"), form_factor)
        print("\n[하드웨어 교체 가이드]")
        print(f" - 점검 부품: {hw.get('component_name')}")
        print(f" - 교체 긴급도: {hw.get('urgency')} | 난이도: {hw.get('difficulty')}")
        for chk in hw.get("pre_check_list", []):
            print(f"   {chk}")

    if export_txt:
        ReportGenerator.generate_text_report(res, export_txt)
        print(f"\n📄 텍스트 보고서 저장 완료: {export_txt}")

    if export_html:
        ReportGenerator.generate_html_report(res, export_html)
        print(f"🌐 HTML 보고서 저장 완료: {export_html}")


def run_isolated_task_worker(task_id: str, log_file: Optional[str], parent_pid: Optional[int] = None) -> int:
    """단발성 승격 워커: 화이트리스트에 등록된 단일 수리 작업만 실행하고 종료합니다."""
    if task_id not in ALLOWED_REPAIR_TASKS:
        print(f"❌ 허용되지 않은 작업 ID입니다: {task_id}")
        return 2

    log_path = Path(log_file) if log_file else None
    done_marker = log_path.with_suffix(".done") if log_path else None
    cancel_marker = log_path.with_suffix(".cancel") if log_path else None

    def _log(msg: str):
        if log_path:
            with log_path.open("a", encoding="utf-8") as f:
                f.write(msg + "\n")
        else:
            print(msg, flush=True)

    def _progress(ratio: float, status: str):
        if log_path:
            _log(format_progress_line(ratio, status))
        else:
            print(f"[{int(ratio * 100)}%] {status}", flush=True)

    def _write_done_atomic(status: str):
        if not done_marker:
            return
        tmp_done = done_marker.with_suffix(".done.tmp")
        tmp_done.write_text(status, encoding="utf-8")
        tmp_done.replace(done_marker)

    if not is_admin():
        _log("❌ 관리자 권한이 없어 수리 작업을 수행할 수 없습니다.")
        _write_done_atomic("FAIL")
        return 1

    engine = SoftwareRepairEngine(cancel_file=cancel_marker)
    if parent_pid:
        threading.Thread(
            target=watch_parent_and_cancel,
            args=(parent_pid, engine),
            daemon=True,
        ).start()
    ok = False
    try:
        ok = engine.execute_task_sync(task_id, log_callback=_log, progress_callback=_progress)
    except Exception as e:
        _log(f"❌ 수리 작업 중 오류 발생: {e}")
    finally:
        _write_done_atomic("OK" if ok else "FAIL")

    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description="PC 꺼짐 해결사 (ShutDown Doctor)")
    parser.add_argument("--cli", action="store_true", help="GUI 대신 콘솔 모드로 진단 실행")
    parser.add_argument("--sync-rules", action="store_true", help="원격 규칙 DB(ETag/SHA-256) 수동 동기화 실행")
    parser.add_argument("--no-cdb-symbols", action="store_true", help="cdb 미니덤프 분석 시 온라인 심볼 서버 조회 비활성화")
    parser.add_argument("--repair", action="store_true", help="소프트웨어 자동 수리 실행 (CLI 모드)")
    parser.add_argument("--run-task", type=str, default=None, help="화이트리스트 단일 수리 작업 실행 (내부 승격 워커용)")
    parser.add_argument("--log-file", type=str, default=None, help="워커 실행 로그 출력 파일 경로")
    parser.add_argument("--parent-pid", type=int, default=None, help="창 프로세스가 끝나면 수리를 멈추기 위한 부모 PID")
    parser.add_argument("--export-txt", type=str, default=None, help="진단 결과 텍스트 파일 저장 경로")
    parser.add_argument("--export-html", type=str, default=None, help="진단 결과 HTML 파일 저장 경로")

    args = parser.parse_args()

    if args.sync_rules:
        sync_res = RulesSyncManager().sync(force=False)
        print(sync_res.get("message", ""))
        sys.exit(0 if sync_res.get("ok") else 1)

    if args.run_task:
        sys.exit(run_isolated_task_worker(args.run_task, args.log_file, args.parent_pid))

    if args.repair:
        sys.exit(run_isolated_task_worker("full_repair", None))

    if args.cli or args.export_txt or args.export_html:
        run_cli_diagnosis(
            export_txt=args.export_txt,
            export_html=args.export_html,
            use_online_symbols=not args.no_cdb_symbols,
        )
        return

    try:
        from ui.app import ShutDownDoctorApp
        app = ShutDownDoctorApp()
        app.mainloop()
    except Exception as e:
        print(f"GUI 실행 중 오류 발생: {e}")
        print("콘솔 모드로 대체 실행합니다.\n")
        run_cli_diagnosis()


if __name__ == "__main__":
    main()
