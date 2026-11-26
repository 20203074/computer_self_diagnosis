# -*- coding: utf-8 -*-
"""
진단 보고서 생성기 (Report Generator)
- AS 수리 센터(삼성/LG/동네 컴퓨터 수리점/다나와) 기사님에게 제출하거나
- 컴퓨터 커뮤니티(퀘이사존, 쿨엔조이, 네이버 카페 등)에 질문할 때 바로 첨부할 수 있는
  상세 텍스트 및 HTML 진단 보고서 생성
"""

import os
from datetime import datetime
from typing import Dict, Any
from core.hardware_advisor import get_hardware_advice


class ReportGenerator:
    @staticmethod
    def generate_text_report(analysis: Dict[str, Any], filepath: str) -> str:
        """전문가 및 커뮤니티 공유용 텍스트 보고서를 생성합니다."""
        lines = []
        lines.append("=" * 65)
        lines.append("        [PC 꺼짐 해결사] 컴퓨터 비정상 종료 정밀 진단 보고서")
        lines.append("=" * 65)
        lines.append(f"진단 일시: {analysis.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
        lines.append(f"최종 판정: [{analysis.get('verdict')}] {analysis.get('verdict_title')}")
        lines.append(f"진단 신뢰도: {analysis.get('confidence')}")
        lines.append(f"의심 핵심 영역: {analysis.get('primary_component')}")
        lines.append("-" * 65)

        stats = analysis.get("statistics", {})
        lines.append("[1. 최근 종료/크래시 통계]")
        lines.append(f" - 최근 24시간 이내 예기치 못한 종료: {stats.get('crashes_24h', 0)} 회")
        lines.append(f" - 최근 7일 이내 예기치 못한 종료: {stats.get('crashes_7d', 0)} 회")
        lines.append(f" - 저장된 윈도우 미니덤프(Minidump) 파일 수: {stats.get('minidump_count', 0)} 개")
        lines.append("")

        lines.append("[2. 주요 감지 근거 (Evidence)]")
        for ev in analysis.get("evidence_list", []):
            lines.append(f" * {ev}")
        lines.append("")

        latest = analysis.get("latest_event")
        if latest:
            lines.append("[3. 가장 최근 발생한 비정상 꺼짐 세부 분석]")
            lines.append(f" - 발생 일시: {latest.get('time')}")
            lines.append(f" - 오류 명칭: {latest.get('title')}")
            lines.append(f" - 오류 코드: {latest.get('bugcheck_code_hex')} ({latest.get('name')})")
            if latest.get("faulting_driver"):
                lines.append(f" - 원인 의심 드라이버: {latest.get('faulting_driver')}")
                if latest.get("driver_info"):
                    lines.append(f"   -> 드라이버 설명: {latest['driver_info']['name']}")
            lines.append(f" - 세부 설명: {latest.get('summary')}")
            lines.append("")

        # 하드웨어 권고 사항
        if analysis.get("is_hardware_fault"):
            hw_info = get_hardware_advice(analysis.get("primary_component", "PSU_OR_POWER"))
            lines.append("[4. 하드웨어 점검 및 부품 교체 가이드]")
            lines.append(f" - 의심 부품: {hw_info.get('component_name')}")
            lines.append(f" - 교체 긴급도: {hw_info.get('urgency')} / 교체 난이도: {hw_info.get('difficulty')}")
            lines.append(f" - 예상 비용: {hw_info.get('estimated_cost')}")
            lines.append("\n [구매 전 자가 점검 체크리스트]")
            for item in hw_info.get("pre_check_list", []):
                lines.append(f"   {item}")
            lines.append("\n [부품 교체/구매 추천 기준]")
            for spec in hw_info.get("purchase_guide", {}).get("specs", []):
                lines.append(f"   - {spec}")
            lines.append("")

        # 소프트웨어 권고 사항
        lines.append("[5. 소프트웨어 수리 권장 사항]")
        lines.append(" - Windows 시스템 파일 무결성 복구 (SFC / DISM)")
        lines.append(" - '빠른 시작 켜기' 전원 관리 기능 비활성화")
        lines.append(" - 충돌 드라이버 최신 업데이트 또는 안전모드 DDU 클린 재설치")
        lines.append("")

        lines.append("[6. 최근 발생 이력 타임라인]")
        for idx, ev in enumerate(analysis.get("events_timeline", [])[:8], 1):
            lines.append(f" {idx}. [{ev.get('time')}] {ev.get('title')} ({ev.get('bugcheck_code_hex')}) - {ev.get('summary')[:40]}...")

        lines.append("=" * 65)
        lines.append("※ 본 보고서는 [PC 꺼짐 해결사]에 의해 자동 생성되었습니다.")
        lines.append("=" * 65)

        text_content = "\n".join(lines)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(text_content)
        return filepath

    @staticmethod
    def generate_html_report(analysis: Dict[str, Any], filepath: str) -> str:
        """웹 브라우저에서 열 수 있는 반응형 HTML 보고서를 생성합니다."""
        stats = analysis.get("statistics", {})
        latest = analysis.get("latest_event") or {}
        hw_info = get_hardware_advice(analysis.get("primary_component", "PSU_OR_POWER"))

        ev_html = "".join([f"<li>{ev}</li>" for ev in analysis.get("evidence_list", [])])

        timeline_rows = ""
        for ev in analysis.get("events_timeline", [])[:10]:
            cat_badge = (
                '<span class="badge badge-hw">하드웨어</span>' if ev.get("category") == "HARDWARE"
                else '<span class="badge badge-sw">소프트웨어</span>' if ev.get("category") == "SOFTWARE"
                else '<span class="badge badge-complex">복합</span>'
            )
            timeline_rows += f"""
            <tr>
                <td>{ev.get('time')}</td>
                <td>{cat_badge}</td>
                <td><strong>{ev.get('title')}</strong><br><small style="color:#888;">{ev.get('bugcheck_code_hex')}</small></td>
                <td>{ev.get('faulting_driver') or '-'}</td>
                <td>{ev.get('summary')}</td>
            </tr>
            """

        pre_check_html = "".join([f"<li>{item}</li>" for item in hw_info.get("pre_check_list", [])])
        specs_html = "".join([f"<li>{item}</li>" for item in hw_info.get("purchase_guide", {}).get("specs", [])])

        html_content = f"""<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <title>PC 꺼짐 정밀 진단 보고서</title>
    <style>
        body {{ font-family: 'Segoe UI', Malgun Gothic, sans-serif; background-color: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
        .container {{ max-width: 900px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 32px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }}
        h1 {{ color: #38bdf8; margin-top: 0; font-size: 24px; border-bottom: 2px solid #334155; padding-bottom: 12px; }}
        .card {{ background: #0f172a; border-radius: 8px; padding: 18px; margin-bottom: 20px; border: 1px solid #334155; }}
        .badge {{ padding: 4px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }}
        .badge-hw {{ background: #ef4444; color: white; }}
        .badge-sw {{ background: #3b82f6; color: white; }}
        .badge-complex {{ background: #f59e0b; color: white; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 20px; }}
        .stat-box {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 14px; text-align: center; }}
        .stat-value {{ font-size: 26px; font-weight: bold; color: #38bdf8; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
        th, td {{ padding: 10px; border-bottom: 1px solid #334155; text-align: left; }}
        th {{ background: #0f172a; color: #94a3b8; }}
        ul {{ padding-left: 20px; line-height: 1.6; color: #cbd5e1; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🩺 PC 꺼짐 정밀 진단 보고서</h1>
        <p style="color:#94a3b8;">생성 일시: {analysis.get('timestamp')}</p>

        <div class="card" style="border-left: 6px solid #38bdf8;">
            <h2 style="margin:0 0 8px 0; font-size: 18px; color: #f1f5f9;">진단 결과: {analysis.get('verdict_title')}</h2>
            <p style="margin:4px 0; color:#cbd5e1;">판정 분류: <strong>{analysis.get('verdict')}</strong> | 신뢰도: <strong>{analysis.get('confidence')}</strong> | 핵심 원인 부품: <strong>{analysis.get('primary_component')}</strong></p>
        </div>

        <div class="stats-grid">
            <div class="stat-box">
                <div class="stat-value">{stats.get('crashes_24h', 0)} 회</div>
                <div style="color:#94a3b8; font-size:12px;">최근 24시간 꺼짐</div>
            </div>
            <div class="stat-box">
                <div class="stat-value">{stats.get('crashes_7d', 0)} 회</div>
                <div style="color:#94a3b8; font-size:12px;">최근 7일간 꺼짐</div>
            </div>
            <div class="stat-box">
                <div class="stat-value">{stats.get('minidump_count', 0)} 개</div>
                <div style="color:#94a3b8; font-size:12px;">크래시 덤프 파일</div>
            </div>
        </div>

        <div class="card">
            <h3 style="margin-top:0; color:#38bdf8;">🔍 주요 감지 근거</h3>
            <ul>{ev_html}</ul>
        </div>

        <div class="card">
            <h3 style="margin-top:0; color:#f87171;">🛠 하드웨어 부품 점검 및 교체 안내</h3>
            <p><strong>의심 부품:</strong> {hw_info.get('component_name')} ({hw_info.get('difficulty')})</p>
            <p><strong>발생 원인:</strong> {hw_info.get('why_it_happened')}</p>
            <h4>돈 쓰기 전 자가 점검 체크리스트:</h4>
            <ul>{pre_check_html}</ul>
            <h4>교체 부품 추천 기준:</h4>
            <ul>{specs_html}</ul>
        </div>

        <div class="card">
            <h3 style="margin-top:0; color:#38bdf8;">📋 최근 비정상 꺼짐 내역</h3>
            <table>
                <thead>
                    <tr><th>발생 일시</th><th>구분</th><th>오류 명칭</th><th>원인 드라이버</th><th>상세 요약</th></tr>
                </thead>
                <tbody>
                    {timeline_rows}
                </tbody>
            </table>
        </div>
    </div>
</body>
</html>
"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)
        return filepath
