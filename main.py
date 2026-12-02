# -*- coding: utf-8 -*-
"""
PC 꺼짐 해결사 (ShutDown Doctor) - 프로그램 진입점 (Entrypoint)
- GUI 실행, CLI 진단 모드, 단발성 관리자 권한 수리 워커(--run-task) 지원
"""

import argparse
import os
from pathlib import Path
import sys
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.analyzer import SystemShutdownAnalyzer
from core.hardware_advisor import get_hardware_advice
from core.repair_engine import (
    ALLOWED_REPAIR_TASKS,
    SoftwareRepairEngine,
    format_progress_line,
    is_admin,
)
from core.report_generator import ReportGenerator


def run_cli_diagnosis(export_txt: Optional[str] = None, export_html: Optional[str] = None):
    """콘솔 터미널 환경에서 진단을 수행하고 결과를 출력합니다."""
    print("=" * 65)
    print("  🩺 [PC 꺼짐 해결사] 컴퓨터 비정상 꺼짐 원인 진단 중...")
    print("=" * 65)

    analyzer = SystemShutdownAnalyzer()
    res = analyzer.analyze()

    print(f"\n[최종 진단 결과]: {res.get('verdict')} - {res.get('verdict_title')}")
    print(f" - 진단 신뢰도: {res.get('confidence')}")
    print(f" - 핵심 의심 부품/영역: {res.get('primary_component')}")

    stats = res.get("statistics", {})
    print("\n[종료 빈도 통계]")
    print(f" - 최근 24시간 이내 꺼짐: {stats.get('crashes_24h', 0)} 회")
    print(f" - 최근 7일 이내 꺼짐: {stats.get('crashes_7d', 0)} 회")
    print(f" - 저장된 덤프 파일 수: {stats.get('minidump_count', 0)} 개")

    print("\n[주요 감지 근거]")
    for ev in res.get("evidence_list", []):
        print(f" ✔ {ev}")

    latest = res.get("latest_event")
    if latest:
        print("\n[가장 최근 꺼짐 세부 정보]")
        print(f" - 일시: {latest.get('time')}")
        print(f" - 코드: {latest.get('bugcheck_code_hex')} ({latest.get('name')})")
        print(f" - 명칭: {latest.get('title')}")
        if latest.get("faulting_driver"):
            print(f" - 원인 드라이버: {latest.get('faulting_driver')}")
        print(f" - 요약: {latest.get('summary')}")

    if res.get("is_hardware_fault"):
        hw = get_hardware_advice(res.get("primary_component", "PSU_OR_POWER"))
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


def run_isolated_task_worker(task_id: str, log_file: Optional[str]) -> int:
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

    if not is_admin():
        _log("❌ 관리자 권한이 없어 수리 작업을 수행할 수 없습니다.")
        if done_marker:
            done_marker.write_text("FAIL", encoding="utf-8")
        return 1

    engine = SoftwareRepairEngine(cancel_file=cancel_marker)
    ok = False
    try:
        ok = engine.execute_task_sync(task_id, log_callback=_log, progress_callback=_progress)
    except Exception as e:
        _log(f"❌ 수리 작업 중 오류 발생: {e}")
    finally:
        if done_marker:
            done_marker.write_text("OK" if ok else "FAIL", encoding="utf-8")

    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description="PC 꺼짐 해결사 (ShutDown Doctor)")
    parser.add_argument("--cli", action="store_true", help="GUI 대신 콘솔 모드로 진단 실행")
    parser.add_argument("--repair", action="store_true", help="소프트웨어 자동 수리 실행 (CLI 모드)")
    parser.add_argument("--run-task", type=str, default=None, help="화이트리스트 단일 수리 작업 실행 (내부 승격 워커용)")
    parser.add_argument("--log-file", type=str, default=None, help="워커 실행 로그 출력 파일 경로")
    parser.add_argument("--export-txt", type=str, default=None, help="진단 결과 텍스트 파일 저장 경로")
    parser.add_argument("--export-html", type=str, default=None, help="진단 결과 HTML 파일 저장 경로")

    args = parser.parse_args()

    if args.run_task:
        sys.exit(run_isolated_task_worker(args.run_task, args.log_file))

    if args.repair:
        sys.exit(run_isolated_task_worker("full_repair", None))

    if args.cli or args.export_txt or args.export_html:
        run_cli_diagnosis(export_txt=args.export_txt, export_html=args.export_html)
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
