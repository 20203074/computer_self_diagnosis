# -*- coding: utf-8 -*-
"""
진단 보고서 생성기 (Report Generator)
- 텍스트/HTML 문자열 생성과 파일 저장을 분리해 미리보기 시 불필요한 디스크 I/O 제거
- HTML 출력 시 모든 동적 필드에 html.escape 적용 (XSS 및 마크업 깨짐 방지)
"""

from datetime import datetime
import html
from typing import Any, Dict

from core.hardware_advisor import get_hardware_advice


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


class ReportGenerator:
    @staticmethod
    def build_text_report(analysis: Dict[str, Any]) -> str:
        """전문가 및 커뮤니티 공유용 텍스트 보고서 문자열을 생성합니다."""
        lines = [
            "=" * 65,
            "        [PC 꺼짐 해결사] 컴퓨터 비정상 종료 정밀 진단 보고서",
            "=" * 65,
            f"진단 일시: {analysis.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}",
            f"최종 판정: [{analysis.get('verdict', 'UNKNOWN')}] {analysis.get('verdict_title', '')}",
            f"진단 신뢰도: {analysis.get('confidence', '-')}",
            f"의심 핵심 영역: {analysis.get('primary_component', 'UNKNOWN')}",
            "-" * 65,
        ]

        stats = analysis.get("statistics", {})
        sys_info = analysis.get("system_info", {})
        if sys_info:
            gpus = sys_info.get("GPUs") or []
            if isinstance(gpus, dict):
                gpus = [gpus]
            gpu_str = ", ".join(
                f"{g.get('Name', '')} (Drv {g.get('DriverVersion', '-')})" for g in gpus
            ) or "확인 불가"
            ram_gb = sys_info.get("RAM_GB")
            uptime = sys_info.get("UptimeHours")
            lines.extend([
                "[0. 시스템 하드웨어 및 OS 사양]",
                f" - OS: {sys_info.get('OS', '확인 불가')}",
                f" - CPU: {sys_info.get('CPU', '확인 불가')}",
                f" - GPU: {gpu_str}",
                f" - RAM: {f'{ram_gb} GB' if ram_gb is not None else '확인 불가'}",
                f" - 메인보드: {sys_info.get('Mainboard', '확인 불가')}",
                f" - 부팅 후 경과 시간(Uptime): {f'{uptime} 시간' if uptime is not None else '확인 불가'}",
                "",
            ])

        lines.extend([
            "[1. 최근 종료/크래시 통계]",
            f" - 최근 24시간 이내 예기치 못한 종료: {stats.get('crashes_24h', 0)} 회",
            f" - 최근 7일 이내 예기치 못한 종료: {stats.get('crashes_7d', 0)} 회",
            f" - 저장된 윈도우 미니덤프(Minidump) 파일 수: {stats.get('minidump_count', 0)} 개",
            "",
            "[2. 주요 감지 근거 (Evidence)]",
        ])
        for ev in analysis.get("evidence_list", []):
            lines.append(f" * {ev}")
        lines.append("")

        latest = analysis.get("latest_event")
        if latest:
            lines.extend([
                "[3. 가장 최근 발생한 비정상 꺼짐 세부 분석]",
                f" - 발생 일시: {latest.get('time')}",
                f" - 오류 명칭: {latest.get('title')}",
                f" - 오류 코드: {latest.get('bugcheck_code_hex')} ({latest.get('name')})",
            ])
            if latest.get("faulting_driver"):
                lines.append(f" - 원인 의심 드라이버: {latest.get('faulting_driver')}")
                if latest.get("driver_info"):
                    lines.append(f"   -> 드라이버 설명: {latest['driver_info'].get('name', '')}")
            lines.append(f" - 세부 설명: {latest.get('summary')}")
            lines.append("")

        if analysis.get("is_hardware_fault"):
            hw_info = get_hardware_advice(analysis.get("primary_component", "PSU_OR_POWER"))
            lines.extend([
                "[4. 하드웨어 점검 및 부품 교체 가이드]",
                f" - 의심 부품: {hw_info.get('component_name')}",
                f" - 교체 긴급도: {hw_info.get('urgency')} / 교체 난이도: {hw_info.get('difficulty')}",
                f" - 예상 비용: {hw_info.get('estimated_cost')}",
                "\n [구매 전 자가 점검 체크리스트]",
            ])
            for item in hw_info.get("pre_check_list", []):
                lines.append(f"   {item}")
            lines.append("\n [부품 교체/구매 추천 기준]")
            for spec in hw_info.get("purchase_guide", {}).get("specs", []):
                lines.append(f"   - {spec}")
            lines.append("")

        lines.extend([
            "[5. 소프트웨어 수리 권장 사항]",
            " - Windows 시스템 파일 무결성 복구 (SFC / DISM)",
            " - '빠른 시작 켜기' 전원 관리 기능 비활성화",
            " - 충돌 드라이버 최신 업데이트 또는 안전모드 DDU 클린 재설치",
            "",
            "[6. 최근 발생 이력 타임라인]",
        ])
        for idx, ev in enumerate(analysis.get("events_timeline", [])[:8], 1):
            summary = str(ev.get("summary", ""))
            lines.append(
                f" {idx}. [{ev.get('time')}] {ev.get('title')} ({ev.get('bugcheck_code_hex')}) - {summary[:40]}..."
            )

        lines.extend([
            "=" * 65,
            "※ 본 보고서는 [PC 꺼짐 해결사]에 의해 자동 생성되었습니다.",
            "=" * 65,
        ])
        return "\n".join(lines)

    @staticmethod
    def generate_text_report(analysis: Dict[str, Any], filepath: str) -> str:
        """텍스트 보고서를 파일로 저장합니다."""
        text_content = ReportGenerator.build_text_report(analysis)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(text_content)
        return filepath

    @staticmethod
    def build_html_report(analysis: Dict[str, Any]) -> str:
        """XSS 안전하게 이스케이프된 반응형 HTML 보고서 문자열을 생성합니다."""
        stats = analysis.get("statistics", {})
        hw_info = get_hardware_advice(analysis.get("primary_component", "PSU_OR_POWER"))

        ev_html = "".join(f"<li>{_esc(ev)}</li>" for ev in analysis.get("evidence_list", []))

        timeline_rows = []
        for ev in analysis.get("events_timeline", [])[:10]:
            cat = ev.get("category")
            cat_badge = (
                '<span class="badge badge-hw">하드웨어</span>' if cat == "HARDWARE"
                else '<span class="badge badge-sw">소프트웨어</span>' if cat == "SOFTWARE"
                else '<span class="badge badge-complex">복합</span>'
            )
            timeline_rows.append(
                f"<tr>"
                f"<td>{_esc(ev.get('time'))}</td>"
                f"<td>{cat_badge}</td>"
                f"<td><strong>{_esc(ev.get('title'))}</strong><br>"
                f"<small style=\"color:#888;\">{_esc(ev.get('bugcheck_code_hex'))}</small></td>"
                f"<td>{_esc(ev.get('faulting_driver') or '-')}</td>"
                f"<td>{_esc(ev.get('summary'))}</td>"
                f"</tr>"
            )

        pre_check_html = "".join(f"<li>{_esc(item)}</li>" for item in hw_info.get("pre_check_list", []))
        specs_html = "".join(f"<li>{_esc(item)}</li>" for item in hw_info.get("purchase_guide", {}).get("specs", []))
        why_html = _esc(hw_info.get("why_it_happened", "")).replace("\n", "<br>")

        sys_info = analysis.get("system_info", {})
        sys_info_html = ""
        if sys_info:
            gpus = sys_info.get("GPUs") or []
            if isinstance(gpus, dict):
                gpus = [gpus]
            gpu_str = ", ".join(
                f"{g.get('Name', '')} (Drv {g.get('DriverVersion', '-')})" for g in gpus
            ) or "확인 불가"
            ram_val = f"{sys_info.get('RAM_GB')} GB" if sys_info.get("RAM_GB") is not None else "확인 불가"
            up_val = f"{sys_info.get('UptimeHours')} 시간" if sys_info.get("UptimeHours") is not None else "확인 불가"
            sys_info_html = f"""
        <div class="card">
            <h3 style="margin-top:0; color:#38bdf8;">💻 시스템 사양 요약</h3>
            <ul>
                <li><strong>OS:</strong> {_esc(sys_info.get('OS', '확인 불가'))}</li>
                <li><strong>CPU:</strong> {_esc(sys_info.get('CPU', '확인 불가'))}</li>
                <li><strong>GPU:</strong> {_esc(gpu_str)}</li>
                <li><strong>RAM:</strong> {_esc(ram_val)} | <strong>메인보드:</strong> {_esc(sys_info.get('Mainboard', '확인 불가'))}</li>
                <li><strong>부팅 후 경과 시간:</strong> {_esc(up_val)}</li>
            </ul>
        </div>"""

        return f"""<!DOCTYPE html>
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
        <p style="color:#94a3b8;">생성 일시: {_esc(analysis.get('timestamp'))}</p>

        <div class="card" style="border-left: 6px solid #38bdf8;">
            <h2 style="margin:0 0 8px 0; font-size: 18px; color: #f1f5f9;">진단 결과: {_esc(analysis.get('verdict_title'))}</h2>
            <p style="margin:4px 0; color:#cbd5e1;">판정 분류: <strong>{_esc(analysis.get('verdict'))}</strong> | 신뢰도: <strong>{_esc(analysis.get('confidence'))}</strong> | 핵심 원인 부품: <strong>{_esc(analysis.get('primary_component'))}</strong></p>
        </div>

        <div class="stats-grid">
            <div class="stat-box">
                <div class="stat-value">{_esc(stats.get('crashes_24h', 0))} 회</div>
                <div style="color:#94a3b8; font-size:12px;">최근 24시간 꺼짐</div>
            </div>
            <div class="stat-box">
                <div class="stat-value">{_esc(stats.get('crashes_7d', 0))} 회</div>
                <div style="color:#94a3b8; font-size:12px;">최근 7일간 꺼짐</div>
            </div>
            <div class="stat-box">
                <div class="stat-value">{_esc(stats.get('minidump_count', 0))} 개</div>
                <div style="color:#94a3b8; font-size:12px;">크래시 덤프 파일</div>
            </div>
        </div>

        <div class="card">
            <h3 style="margin-top:0; color:#38bdf8;">🔍 주요 감지 근거</h3>
            <ul>{ev_html}</ul>
        </div>
        {sys_info_html}

        <div class="card">
            <h3 style="margin-top:0; color:#f87171;">🛠 하드웨어 부품 점검 및 교체 안내</h3>
            <p><strong>의심 부품:</strong> {_esc(hw_info.get('component_name'))} ({_esc(hw_info.get('difficulty'))})</p>
            <p><strong>발생 원인:</strong> {why_html}</p>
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
                    {"".join(timeline_rows)}
                </tbody>
            </table>
        </div>
    </div>
</body>
</html>
"""

    @staticmethod
    def generate_html_report(analysis: Dict[str, Any], filepath: str) -> str:
        """HTML 보고서를 파일로 저장합니다."""
        html_content = ReportGenerator.build_html_report(analysis)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)
        return filepath
