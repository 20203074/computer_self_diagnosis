# -*- coding: utf-8 -*-
"""
진단 보고서 생성기 (Report Generator)
- 텍스트/HTML 문자열 생성과 파일 저장을 분리해 미리보기 시 불필요한 디스크 I/O 제거
- HTML 출력 시 모든 동적 필드에 html.escape 적용 및 HTTPS 공식 링크만 href로 렌더링 (XSS 방지)
- 시스템 사양, 실시간 온도·전압 센서, 미니덤프 cdb 스택 분석, 드라이버 구버전 경고 및 제조사 공식 링크 포함
"""

from datetime import datetime
import html
from typing import Any, Dict, List

from core.driver_advisor import is_safe_https_url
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

        sensors = analysis.get("sensors") or {}
        if sensors:
            lines.append("[0-1. 실시간 온도 · 전압 · 전력 센서]")
            if sensors.get("available"):
                lines.append(f" - 연동 소스: {', '.join(sensors.get('sources') or [])}")
                if sensors.get("cpu_temp_c") is not None:
                    lines.append(f" - CPU 온도: {sensors['cpu_temp_c']} °C")
                if sensors.get("gpu_temp_c") is not None:
                    p_txt = f" / 소비전력 {sensors['gpu_power_w']} W" if sensors.get("gpu_power_w") is not None else ""
                    f_txt = f" / 팬 {sensors['gpu_fan_pct']}%" if sensors.get("gpu_fan_pct") is not None else ""
                    lines.append(f" - GPU 온도: {sensors['gpu_temp_c']} °C{p_txt}{f_txt}")
                if sensors.get("storage_temp_c") is not None:
                    lines.append(f" - SSD 온도: {sensors['storage_temp_c']} °C")
                for v in sensors.get("voltages", [])[:6]:
                    lines.append(f" - 전압({v.get('name')}): {v.get('value_v')} V [{v.get('status', 'OK')}]")
                for w in sensors.get("warnings", []):
                    lines.append(f" * [경고] {w.get('message')}")
            else:
                lines.append(f" - {sensors.get('guidance', '센서 정보 없음')}")
            lines.append("")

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

        incident = analysis.get("incident_names") or {}
        if incident.get("present"):
            lines.append("[3-0. 이번 꺼짐에 남은 이름]")
            if incident.get("process_name"):
                lines.append(f" - 프로세스: {incident.get('process_name')} (미니덤프)")
            else:
                lines.append(" - 프로세스: 이 기록에는 없습니다")
            if incident.get("faulting_driver"):
                lines.append(f" - 원인 드라이버: {incident.get('faulting_driver')}")
                installed = incident.get("service_display_name") or incident.get("driver_product")
                if installed:
                    lines.append(f" - 이 드라이버 제품: {installed}")
                else:
                    lines.append(" - 이 드라이버 제품: 서비스 이름을 찾지 못했습니다")
            else:
                lines.append(" - 원인 드라이버: 이 기록에는 없습니다")
            lines.append("")

        dmp = analysis.get("minidump_analysis")
        if dmp:
            lines.append("[3-1. 미니덤프(.dmp) 구조적 헤더 및 스택 트레이스 분석]")
            lines.append(f" - 분석 상태: {dmp.get('status_message', '-')}")
            hdr = dmp.get("header") or {}
            if hdr:
                lines.append(
                    f" - 헤더 정보: {hdr.get('name')} | {hdr.get('architecture')} | "
                    f"Code {hdr.get('bugcheck_code_hex')} | OS Build {hdr.get('os_build')}"
                )
            deep = dmp.get("deep_analysis") or {}
            if deep.get("failure_bucket_id"):
                lines.append(f" - Failure Bucket: {deep['failure_bucket_id']}")
            if deep.get("process_name"):
                lines.append(f" - 충돌 프로세스: {deep['process_name']}")
            for fr in (dmp.get("stack_frames") or [])[:8]:
                lines.append(f"   {fr}")
            lines.append("")

        driver_audit = analysis.get("driver_audit") or {}
        if driver_audit.get("warnings") or driver_audit.get("official_links"):
            lines.append("[3-2. 드라이버 버전 점검 및 공식 제조사 지원 링크]")
            for dw in driver_audit.get("warnings", []):
                lines.append(
                    f" - [{dw.get('severity')}] {dw.get('device_name')} "
                    f"(v{dw.get('display_version')}, {dw.get('driver_date')}): {dw.get('reason')}"
                )
            for lk in driver_audit.get("official_links", []):
                lines.append(f" - {lk.get('name')}: {lk.get('url')} ({lk.get('reason')})")
            lines.append("")

        form_factor = (analysis.get("system_info") or {}).get("FormFactor") or "desktop"
        if analysis.get("is_hardware_fault"):
            hw_info = get_hardware_advice(analysis.get("primary_component", "PSU_OR_POWER"), form_factor)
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

        action = analysis.get("recommended_action") or {}
        lines.extend([
            "[5. 이번 기록의 다음 조치]",
            f" - {action.get('title') or '진단 결과에 다음 조치가 없습니다.'}",
            f" - {action.get('detail') or ''}",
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
        form_factor = (analysis.get("system_info") or {}).get("FormFactor") or "desktop"
        hw_info = get_hardware_advice(analysis.get("primary_component", "PSU_OR_POWER"), form_factor)
        action = analysis.get("recommended_action") or {}

        ev_html = "".join(f"<li>{_esc(ev)}</li>" for ev in analysis.get("evidence_list", []))

        incident = analysis.get("incident_names") or {}
        incident_html = ""
        if incident.get("present"):
            process_line = (
                f"프로세스: {_esc(incident.get('process_name'))} (미니덤프)"
                if incident.get("process_name")
                else "프로세스: 이 기록에는 없습니다"
            )
            if incident.get("faulting_driver"):
                installed = incident.get("service_display_name") or incident.get("driver_product")
                product_line = (
                    f"이 드라이버 제품: {_esc(installed)}"
                    if installed
                    else "이 드라이버 제품: 서비스 이름을 찾지 못했습니다"
                )
                driver_line = f"원인 드라이버: {_esc(incident.get('faulting_driver'))}<br>{product_line}"
            else:
                driver_line = "원인 드라이버: 이 기록에는 없습니다"
            incident_html = f"""
        <div class="card">
            <h3 style="margin-top:0; color:#cbd5e1;">이번 꺼짐에 남은 이름</h3>
            <p style="margin:4px 0;">{process_line}</p>
            <p style="margin:4px 0;">{driver_line}</p>
        </div>"""

        timeline_rows = []
        for ev in analysis.get("events_timeline", [])[:10]:
            cat = ev.get("category")
            cat_badge = (
                '<span class="badge badge-hw">하드웨어</span>' if cat == "HARDWARE"
                else '<span class="badge badge-sw">소프트웨어</span>' if cat == "SOFTWARE"
                else '<span class="badge badge-user">사용자 강제종료</span>' if cat == "USER_ACTION"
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

        sensors = analysis.get("sensors") or {}
        sensors_html = ""
        if sensors:
            s_items: List[str] = []
            if sensors.get("available"):
                s_items.append(f"<li><strong>연동 소스:</strong> {_esc(', '.join(sensors.get('sources') or []))}</li>")
                if sensors.get("cpu_temp_c") is not None:
                    s_items.append(f"<li><strong>CPU 온도:</strong> {_esc(sensors['cpu_temp_c'])} °C</li>")
                if sensors.get("gpu_temp_c") is not None:
                    extra = f" / 소비전력 {sensors['gpu_power_w']} W" if sensors.get("gpu_power_w") is not None else ""
                    s_items.append(f"<li><strong>GPU 온도:</strong> {_esc(sensors['gpu_temp_c'])} °C{_esc(extra)}</li>")
                if sensors.get("storage_temp_c") is not None:
                    s_items.append(f"<li><strong>SSD 온도:</strong> {_esc(sensors['storage_temp_c'])} °C</li>")
                for v in sensors.get("voltages", [])[:6]:
                    s_items.append(f"<li><strong>전압({_esc(v.get('name'))}):</strong> {_esc(v.get('value_v'))} V [{_esc(v.get('status', 'OK'))}]</li>")
                for w in sensors.get("warnings", []):
                    s_items.append(f"<li style='color:#f87171;'><strong>[경고]</strong> {_esc(w.get('message'))}</li>")
            else:
                s_items.append(f"<li>{_esc(sensors.get('guidance', '실시간 센서 정보 없음'))}</li>")
            sensors_html = f"""
        <div class="card">
            <h3 style="margin-top:0; color:#38bdf8;">🌡️ 실시간 온도 · 전압 센서</h3>
            <ul>{"".join(s_items)}</ul>
        </div>"""

        dmp = analysis.get("minidump_analysis")
        dmp_html = ""
        if dmp:
            frames = dmp.get("stack_frames") or []
            frames_pre = (
                f"<pre style='background:#020617;padding:10px;border-radius:6px;overflow-x:auto;font-size:12px;'>"
                f"{_esc(chr(10).join(frames[:8]))}</pre>"
                if frames
                else ""
            )
            dmp_html = f"""
        <div class="card">
            <h3 style="margin-top:0; color:#38bdf8;">🧪 미니덤프(.dmp) 심층 분석</h3>
            <p>{_esc(dmp.get('status_message', '-'))}</p>
            {frames_pre}
        </div>"""

        driver_audit = analysis.get("driver_audit") or {}
        driver_html = ""
        if driver_audit.get("warnings") or driver_audit.get("official_links"):
            dw_items = "".join(
                f"<li><strong>[{_esc(w.get('severity'))}] {_esc(w.get('device_name'))}</strong> "
                f"(v{_esc(w.get('display_version'))}, {_esc(w.get('driver_date'))}) — {_esc(w.get('reason'))}</li>"
                for w in driver_audit.get("warnings", [])
            )
            lk_items = "".join(
                f"<li><a href=\"{_esc(lk.get('url'))}\" target=\"_blank\" rel=\"noopener noreferrer\" style=\"color:#38bdf8;\">"
                f"{_esc(lk.get('name'))}</a> — {_esc(lk.get('reason'))}</li>"
                for lk in driver_audit.get("official_links", [])
                if is_safe_https_url(str(lk.get("url") or ""))
            )
            driver_html = f"""
        <div class="card">
            <h3 style="margin-top:0; color:#fbbf24;">🔌 드라이버 구버전 점검 및 공식 제조사 지원 링크</h3>
            {"<ul>" + dw_items + "</ul>" if dw_items else ""}
            {"<h4>공식 지원 및 다운로드 페이지</h4><ul>" + lk_items + "</ul>" if lk_items else ""}
        </div>"""

        hw_card_html = ""
        if analysis.get("is_hardware_fault"):
            hw_card_html = f"""
        <div class="card">
            <h3 style="margin-top:0; color:#f87171;">🛠 하드웨어 부품 점검 및 교체 안내</h3>
            <p><strong>의심 부품:</strong> {_esc(hw_info.get('component_name'))} ({_esc(hw_info.get('difficulty'))})</p>
            <p><strong>발생 원인:</strong> {why_html}</p>
            <h4>돈 쓰기 전 자가 점검 체크리스트:</h4>
            <ul>{pre_check_html}</ul>
            <h4>교체 부품 추천 기준:</h4>
            <ul>{specs_html}</ul>
        </div>"""

        return f"""<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <title>PC 꺼짐 정밀 진단 보고서</title>
    <style>
        body {{ font-family: 'Segoe UI', Malgun Gothic, sans-serif; background-color: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
        .container {{ max-width: 920px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 32px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }}
        h1 {{ color: #38bdf8; margin-top: 0; font-size: 24px; border-bottom: 2px solid #334155; padding-bottom: 12px; }}
        .card {{ background: #0f172a; border-radius: 8px; padding: 18px; margin-bottom: 20px; border: 1px solid #334155; }}
        .badge {{ padding: 4px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }}
        .badge-hw {{ background: #ef4444; color: white; }}
        .badge-sw {{ background: #3b82f6; color: white; }}
        .badge-user {{ background: #64748b; color: white; }}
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
            <p style="margin:4px 0; color:#cbd5e1;">판정 분류: <strong>{_esc(analysis.get('verdict'))}</strong> | 신뢰도: <strong>{_esc(analysis.get('confidence'))}</strong> | 이번 조치 부품: <strong>{_esc(analysis.get('primary_component'))}</strong></p>
            <p style="margin:4px 0; color:#e2e8f0;"><strong>다음 조치:</strong> {_esc(action.get('title'))}<br>{_esc(action.get('detail'))}</p>
        </div>
        {incident_html}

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
        {sensors_html}
        {dmp_html}
        {driver_html}
        {hw_card_html}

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
