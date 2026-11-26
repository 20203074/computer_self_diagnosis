# -*- coding: utf-8 -*-
"""
PC 꺼짐 해결사 (ShutDown Doctor) - 프로그램 진입점 (Entrypoint)
- GUI 실행 및 CLI 모드 동시 지원
"""

import sys
import os
import argparse

# 경로 추가
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.analyzer import SystemShutdownAnalyzer
from core.hardware_advisor import get_hardware_advice
from core.repair_engine import SoftwareRepairEngine, is_admin, request_admin_elevation
from core.report_generator import ReportGenerator


def run_cli_diagnosis(export_txt: str = None, export_html: str = None):
    """콘솔 터미널 환경에서 진단을 수행하고 결과를 출력합니다."""
    print("=" * 65)
    print("  🩺 [PC 꺼짐 해결사] 컴퓨터 비정상 꺼짐 원인 진단 중...")
    print("=" * 65)

    analyzer = SystemShutdownAnalyzer()
    res = analyzer.analyze()

    verdict = res.get("verdict", "UNKNOWN")
    v_title = res.get("verdict_title", "")
    comp = res.get("primary_component", "")
    conf = res.get("confidence", "")

    print(f"\n[최종 진단 결과]: {verdict} - {v_title}")
    print(f" - 진단 신뢰도: {conf}")
    print(f" - 핵심 의심 부품/영역: {comp}")

    stats = res.get("statistics", {})
    print(f"\n[종료 빈도 통계]")
    print(f" - 최근 24시간 이내 꺼짐: {stats.get('crashes_24h', 0)} 회")
    print(f" - 최근 7일 이내 꺼짐: {stats.get('crashes_7d', 0)} 회")
    print(f" - 저장된 덤프 파일 수: {stats.get('minidump_count', 0)} 개")

    print(f"\n[주요 감지 근거]")
    for ev in res.get("evidence_list", []):
        print(f" ✔ {ev}")

    latest = res.get("latest_event")
    if latest:
        print(f"\n[가장 최근 꺼짐 세부 정보]")
        print(f" - 일시: {latest.get('time')}")
        print(f" - 코드: {latest.get('bugcheck_code_hex')} ({latest.get('name')})")
        print(f" - 명칭: {latest.get('title')}")
        if latest.get("faulting_driver"):
            print(f" - 원인 드라이버: {latest.get('faulting_driver')}")
        print(f" - 요약: {latest.get('summary')}")

    if res.get("is_hardware_fault"):
        hw = get_hardware_advice(comp)
        print(f"\n[하드웨어 교체 가이드]")
        print(f" - 점검 부품: {hw.get('component_name')}")
        print(f" - 교체 긴급도: {hw.get('urgency')} | 난이도: {hw.get('difficulty')}")
        print(f" - 발생 원인: {hw.get('why_it_happened')[:80]}...")
        print(" - 자가 점검 체크리스트:")
        for chk in hw.get("pre_check_list", []):
            print(f"   {chk}")

    if export_txt:
        ReportGenerator.generate_text_report(res, export_txt)
        print(f"\n📄 텍스트 보고서 저장 완료: {export_txt}")

    if export_html:
        ReportGenerator.generate_html_report(res, export_html)
        print(f"🌐 HTML 보고서 저장 완료: {export_html}")


def run_cli_repair():
    """CLI 모드에서 소프트웨어 수리를 실행합니다."""
    if not is_admin():
        print("❌ 소프트웨어 수리를 위해서는 관리자 권한이 필수입니다.")
        print("관리자 권한으로 터미널을 열고 다시 실행해 주세요.")
        sys.exit(1)

    print("🚀 [PC 꺼짐 해결사] 소프트웨어 자동 수리를 시작합니다...")
    engine = SoftwareRepairEngine()

    def _log(msg):
        print(msg)

    engine.run_full_repair(
        log_callback=_log,
        progress_callback=lambda r, s: print(f"[{int(r*100)}%] {s}"),
        done_callback=lambda s: print("\n🎉 모든 수리 작업이 완료되었습니다! 재부팅을 권장합니다.") if s else print("\n⚠ 수리 완료.")
    )


def main():
    parser = argparse.ArgumentParser(description="PC 꺼짐 해결사 (ShutDown Doctor)")
    parser.add_argument("--cli", action="store_true", help="GUI 대신 콘솔 모드로 진단 실행")
    parser.add_argument("--repair", action="store_true", help="소프트웨어 자동 수리 실행 (CLI 모드)")
    parser.add_argument("--export-txt", type=str, default=None, help="진단 결과 텍스트 파일 저장 경로")
    parser.add_argument("--export-html", type=str, default=None, help="진단 결과 HTML 파일 저장 경로")
    parser.add_argument("--admin", action="store_true", help="관리자 권한 승격 실행")

    args = parser.parse_args()

    if args.admin and not is_admin():
        request_admin_elevation()
        return

    if args.repair:
        run_cli_repair()
        return

    if args.cli or args.export_txt or args.export_html:
        run_cli_diagnosis(export_txt=args.export_txt, export_html=args.export_html)
        return

    # 기본 동작: 모던 GUI 애플리케이션 시작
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
