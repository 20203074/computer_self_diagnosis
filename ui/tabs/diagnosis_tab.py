# -*- coding: utf-8 -*-
"""1번 탭: 정밀 진단 결과, 실시간 센서, 미니덤프 분석, 드라이버 구버전 경고 및 공식 지원 링크 뷰."""

from typing import Callable, Dict, List, Optional

import customtkinter as ctk

from controller.theme import COLORS, VERDICT_STYLES
from ui.tabs import set_readonly_text


class DiagnosisTab:
    def __init__(
        self,
        parent,
        fonts: Dict[str, ctk.CTkFont],
        on_go_hardware: Callable[[], None],
        on_go_repair: Callable[[], None],
        on_open_url: Optional[Callable[[str], bool]] = None,
        on_toggle_symbols: Optional[Callable[[bool], None]] = None,
        on_memory_test: Optional[Callable[[], None]] = None,
    ):
        self.parent = parent
        self.fonts = fonts
        self.on_open_url = on_open_url
        self.on_toggle_symbols = on_toggle_symbols
        self.on_memory_test = on_memory_test
        self._on_go_repair = on_go_repair
        self._on_go_hardware = on_go_hardware
        self._build(on_go_hardware, on_go_repair)

    def _build(self, on_go_hardware: Callable[[], None], on_go_repair: Callable[[], None]):
        verdict_card = ctk.CTkFrame(
            self.parent,
            fg_color=COLORS["surface"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        verdict_card.pack(fill="x", padx=10, pady=(10, 6))

        v_inner = ctk.CTkFrame(verdict_card, fg_color="transparent")
        v_inner.pack(fill="x", padx=16, pady=12)

        badge_row = ctk.CTkFrame(v_inner, fg_color="transparent")
        badge_row.pack(fill="x")

        self.lbl_v_badge = ctk.CTkLabel(
            badge_row,
            text="진단 대기 중...",
            font=self.fonts["bold"],
            fg_color=COLORS["neutral"],
            text_color=COLORS["white"],
            corner_radius=8,
            padx=12,
            pady=4,
        )
        self.lbl_v_badge.pack(side="left")

        self.var_symbols = ctk.BooleanVar(value=True)
        self.chk_symbols = ctk.CTkCheckBox(
            badge_row,
            text="미니덤프 cdb 온라인 심볼 연계",
            variable=self.var_symbols,
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
            checkbox_width=16,
            checkbox_height=16,
            command=self._on_symbol_toggle,
        )
        self.chk_symbols.pack(side="right")

        self.lbl_v_title = ctk.CTkLabel(
            v_inner,
            text="시스템 로그를 분석하고 있습니다...",
            font=self.fonts["title"],
            text_color=COLORS["text_primary"],
        )
        self.lbl_v_title.pack(anchor="w", pady=(6, 3))

        self.lbl_v_desc = ctk.CTkLabel(
            v_inner,
            text="Windows 이벤트 로그, 실시간 온도·전압 센서, 미니덤프 헤더, 드라이버 버전을 스캔하는 중입니다.",
            font=self.fonts["normal"],
            text_color=COLORS["text_muted"],
            wraplength=920,
            justify="left",
        )
        self.lbl_v_desc.pack(anchor="w", pady=(0, 3))

        self.lbl_incident = ctk.CTkLabel(
            v_inner,
            text="",
            font=self.fonts["normal"],
            text_color=COLORS["text_secondary"],
            wraplength=920,
            justify="left",
        )
        self.lbl_incident.pack(anchor="w", pady=(0, 3))

        self.lbl_action = ctk.CTkLabel(
            v_inner,
            text="",
            font=self.fonts["normal"],
            text_color=COLORS["text_primary"],
            wraplength=920,
            justify="left",
        )
        self.lbl_action.pack(anchor="w", pady=(0, 3))

        # 시스템 사양 요약 바
        self.lbl_sys_specs = ctk.CTkLabel(
            v_inner,
            text="💻 시스템 사양 조회 중...",
            font=self.fonts["small"],
            text_color=COLORS["text_secondary"],
            wraplength=920,
            justify="left",
        )
        self.lbl_sys_specs.pack(anchor="w", pady=(2, 2))

        # 실시간 센서 요약 바 (CPU/GPU 온도, 전력, 전압)
        self.lbl_sensor_bar = ctk.CTkLabel(
            v_inner,
            text="🌡️ 실시간 온도·전압 센서 스캔 중...",
            font=self.fonts["small"],
            text_color=COLORS["accent"],
            wraplength=920,
            justify="left",
        )
        self.lbl_sensor_bar.pack(anchor="w", pady=(2, 0))

        # 통계 4단 그리드 (24h / 7d / 미니덤프 / 구버전 드라이버)
        stats_frame = ctk.CTkFrame(self.parent, fg_color="transparent")
        stats_frame.pack(fill="x", padx=10, pady=4)
        stats_frame.columnconfigure((0, 1, 2, 3), weight=1)

        self.card_stat1 = self._create_stat_card(stats_frame, 0, "최근 24시간 꺼짐", "- 회", COLORS["danger_soft"])
        self.card_stat2 = self._create_stat_card(stats_frame, 1, "최근 7일간 꺼짐", "- 회", COLORS["warning"])
        self.card_stat3 = self._create_stat_card(stats_frame, 2, "미니덤프 (크래시)", "- 개", COLORS["accent"])
        self.card_stat4 = self._create_stat_card(stats_frame, 3, "드라이버 참고", "- 건", COLORS["text_muted"])

        # 세부 근거 및 공식 제조사 지원 링크
        detail_frame = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        detail_frame.pack(fill="both", expand=True, padx=10, pady=6)

        ctk.CTkLabel(
            detail_frame,
            text="🔎 주요 감지 근거 · 미니덤프 스택 분석 · 드라이버 버전 점검",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(10, 4))

        self.txt_evidence = ctk.CTkTextbox(
            detail_frame,
            fg_color=COLORS["card"],
            text_color=COLORS["text_body"],
            font=self.fonts["normal"],
            corner_radius=8,
            wrap="word",
            state="disabled",
        )
        self.txt_evidence.pack(fill="both", expand=True, padx=16, pady=4)

        # 공식 제조사 지원 링크 바
        links_container = ctk.CTkFrame(detail_frame, fg_color=COLORS["card"], corner_radius=8)
        links_container.pack(fill="x", padx=16, pady=(4, 6))

        ctk.CTkLabel(
            links_container,
            text="🔗 공식 제조사 드라이버·BIOS·진단 도구 바로가기 (HTTPS 검증):",
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=10, pady=(6, 2))

        self.links_row = ctk.CTkFrame(links_container, fg_color="transparent")
        self.links_row.pack(fill="x", padx=8, pady=(0, 8))

        action_bar = ctk.CTkFrame(detail_frame, fg_color="transparent")
        action_bar.pack(fill="x", padx=16, pady=(4, 10))

        self.btn_go_hw = ctk.CTkButton(
            action_bar,
            text="🛒 의심 하드웨어 부품 교체 가이드 보기",
            font=self.fonts["bold"],
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            height=38,
            command=on_go_hardware,
        )
        self.btn_go_hw.pack(side="left", padx=(0, 10))

        self.btn_go_repair = ctk.CTkButton(
            action_bar,
            text="🚀 소프트웨어 자동 수리 탭으로 이동",
            font=self.fonts["bold"],
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            height=38,
            command=on_go_repair,
        )
        self.btn_go_repair.pack(side="left")

    @staticmethod
    def _format_incident_names(incident: dict) -> str:
        """꺼짐 기록에 남은 이름만 보여 줍니다. 기록이 없으면 빈 문자열입니다."""
        if not incident.get("present"):
            return ""
        process_name = incident.get("process_name")
        driver = incident.get("faulting_driver")
        product = incident.get("driver_product")
        service_name = incident.get("service_display_name")
        lines = ["이번 꺼짐에 남은 이름"]
        lines.append(f"프로세스: {process_name} (미니덤프)" if process_name else "프로세스: 이 기록에는 없습니다")
        if driver:
            lines.append(f"원인 드라이버: {driver}")
            installed = service_name or product
            if installed:
                lines.append(f"이 드라이버 제품: {installed}")
            else:
                lines.append("이 드라이버 제품: 서비스 이름을 찾지 못했습니다")
        else:
            lines.append("원인 드라이버: 이 기록에는 없습니다")
        return "\n".join(lines)

    def _apply_action_buttons(self, kind: str, action: dict, comp: str):
        """기록이 없으면 수리·교체를 권하지 않고, 있으면 그 조치 하나만 강조합니다."""
        self.btn_go_hw.configure(command=self._on_go_hardware)
        self.btn_go_repair.configure(command=self._on_go_repair)
        if kind == "hardware_check":
            self.btn_go_hw.configure(
                text=f"이번 조치: {comp} 점검 안내",
                fg_color=COLORS["danger"],
                hover_color=COLORS["danger_hover"],
            )
            self.btn_go_repair.configure(
                text="통합 수리는 이번 조치가 아닙니다",
                fg_color=COLORS["secondary"],
                hover_color=COLORS["secondary_hover"],
            )
            return
        if kind == "oem_driver":
            url = action.get("support_url") or ""
            self.btn_go_hw.configure(
                text="부품 교체는 이번 조치가 아닙니다",
                fg_color=COLORS["secondary"],
                hover_color=COLORS["secondary_hover"],
            )
            self.btn_go_repair.configure(
                text="이번 조치: 제조사 드라이버 페이지",
                fg_color=COLORS["success"],
                hover_color=COLORS["success_hover"],
                command=lambda u=url: self.on_open_url(u) if u and self.on_open_url else self._on_go_repair(),
            )
            return
        if kind == "memory_diagnostic":
            self.btn_go_hw.configure(
                text="램 교체는 이번 조치가 아닙니다",
                fg_color=COLORS["secondary"],
                hover_color=COLORS["secondary_hover"],
            )
            self.btn_go_repair.configure(
                text="이번 조치: Windows 메모리 진단",
                fg_color=COLORS["success"],
                hover_color=COLORS["success_hover"],
                command=self.on_memory_test or self._on_go_repair,
            )
            return
        if kind == "system_file_check":
            self.btn_go_hw.configure(
                text="부품 교체는 이번 조치가 아닙니다",
                fg_color=COLORS["secondary"],
                hover_color=COLORS["secondary_hover"],
            )
            self.btn_go_repair.configure(
                text="이번 조치: 시스템 파일 검사",
                fg_color=COLORS["success"],
                hover_color=COLORS["success_hover"],
            )
            return
        self.btn_go_hw.configure(
            text="부품 교체 제안 없음",
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
        )
        self.btn_go_repair.configure(
            text="자동 수리 제안 없음",
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
        )

    def _on_symbol_toggle(self):
        if self.on_toggle_symbols:
            self.on_toggle_symbols(bool(self.var_symbols.get()))

    def _create_stat_card(self, parent, col: int, title: str, initial_val: str, color: str) -> ctk.CTkLabel:
        frame = ctk.CTkFrame(
            parent,
            fg_color=COLORS["surface"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        frame.grid(row=0, column=col, padx=4, sticky="ew")
        ctk.CTkLabel(frame, text=title, font=self.fonts["small"], text_color=COLORS["text_muted"]).pack(pady=(8, 2))
        lbl_v = ctk.CTkLabel(frame, text=initial_val, font=self.fonts["stat"], text_color=color)
        lbl_v.pack(pady=(0, 8))
        return lbl_v

    def set_scanning_state(self):
        self.lbl_v_title.configure(text="시스템 정밀 진단을 수행하고 있습니다... 잠시만 기다려주세요.")

    def _render_official_links(self, links: List[Dict[str, str]]):
        for w in self.links_row.winfo_children():
            w.destroy()

        if not links:
            ctk.CTkLabel(
                self.links_row,
                text="진단 완료 후 장착된 하드웨어 제조사 공식 지원 링크가 자동으로 표시됩니다.",
                font=self.fonts["small"],
                text_color=COLORS["text_muted"],
            ).pack(side="left", padx=4)
            return

        for link in links[:6]:
            url = link.get("url", "")
            label = link.get("name", link.get("vendor", "지원 페이지"))
            short_label = label if len(label) <= 24 else label[:23] + "…"
            btn = ctk.CTkButton(
                self.links_row,
                text=f"↗ {short_label}",
                font=self.fonts["small"],
                height=26,
                fg_color=COLORS["secondary"],
                hover_color=COLORS["primary"],
                command=lambda u=url: self.on_open_url(u) if self.on_open_url else None,
            )
            btn.pack(side="left", padx=3, pady=2)

    def update(self, data: dict, from_cache: bool = False):
        verdict = data.get("verdict", "COMPLEX")
        v_title = data.get("verdict_title", "진단 완료")
        conf = data.get("confidence", "보통")
        comp = data.get("primary_component", "UNKNOWN")

        badge_tpl, badge_color = VERDICT_STYLES.get(verdict, VERDICT_STYLES["COMPLEX"])
        self.lbl_v_badge.configure(text=badge_tpl.format(conf=conf), fg_color=badge_color)
        self.lbl_v_title.configure(text=f"{v_title} (캐시 불러옴)" if from_cache else v_title)

        action = data.get("recommended_action") or {}
        kind = action.get("kind") or "none"
        self.lbl_action.configure(text=f"다음 조치: {action.get('title', '')}\n{action.get('detail', '')}".strip())
        self._apply_action_buttons(kind, action, comp)

        self.card_stat4.configure(text_color=COLORS["text_muted"])

        latest = data.get("latest_event")
        if latest:
            latest_str = (
                f"가장 최근 꺼짐: {latest.get('time')} | 오류: {latest.get('title')} ({latest.get('bugcheck_code_hex')})\n"
                f"{latest.get('summary')}"
            )
            if latest.get("faulting_driver"):
                latest_str += f"\n👉 감지된 원인 드라이버: {latest.get('faulting_driver')}"
            self.lbl_v_desc.configure(text=latest_str)
        else:
            self.lbl_v_desc.configure(text="최근 기록된 비정상 종료 이벤트가 없습니다.")

        self.lbl_incident.configure(text=self._format_incident_names(data.get("incident_names") or {}))

        sys_info = data.get("system_info") or {}
        if sys_info:
            gpus = sys_info.get("GPUs") or []
            if isinstance(gpus, dict):
                gpus = [gpus]
            gpu_name = gpus[0].get("Name", "확인 불가") if gpus else "확인 불가"
            ram_val = f"{sys_info.get('RAM_GB')}GB" if sys_info.get("RAM_GB") is not None else "-"
            up_val = f"업타임 {sys_info.get('UptimeHours')}시간" if sys_info.get("UptimeHours") is not None else ""
            self.lbl_sys_specs.configure(
                text=f"💻 {sys_info.get('OS', '-')}  |  CPU: {sys_info.get('CPU', '-')}  |  GPU: {gpu_name}  |  RAM: {ram_val}  {up_val}"
            )
        else:
            self.lbl_sys_specs.configure(text="")

        # 실시간 센서 요약 표시
        sensors = data.get("sensors") or {}
        sensor_parts: List[str] = []
        if sensors.get("cpu_temp_c") is not None:
            sensor_parts.append(f"CPU {sensors['cpu_temp_c']}°C")
        if sensors.get("gpu_temp_c") is not None:
            gpu_txt = f"GPU {sensors['gpu_temp_c']}°C"
            if sensors.get("gpu_power_w") is not None:
                gpu_txt += f" ({sensors['gpu_power_w']}W)"
            sensor_parts.append(gpu_txt)
        if sensors.get("storage_temp_c") is not None:
            sensor_parts.append(f"SSD {sensors['storage_temp_c']}°C")
        rails = [v for v in sensors.get("voltages", []) if v.get("rail")]
        if rails:
            sensor_parts.append(" / ".join(f"{r['rail']} {r['value_v']}V" for r in rails[:3]))

        if sensor_parts:
            src_txt = ", ".join(sensors.get("sources") or [])
            sensor_line = f"🌡️ 실시간 센서 [{src_txt}]: " + "  |  ".join(sensor_parts)
            if not sensors.get("lhm_connected"):
                sensor_line += "  (CPU/전압 정밀 측정: LibreHardwareMonitor 자동 연동)"
            self.lbl_sensor_bar.configure(
                text=sensor_line,
                text_color=COLORS["danger_soft"] if sensors.get("warnings") else COLORS["accent"],
            )
        else:
            self.lbl_sensor_bar.configure(
                text=f"🌡️ {sensors.get('guidance', 'LibreHardwareMonitor 실행 시 실시간 CPU/GPU 온도·전압이 자동 연동됩니다.')}",
                text_color=COLORS["text_muted"],
            )

        stats = data.get("statistics", {})
        driver_audit = data.get("driver_audit") or {}
        self.card_stat1.configure(text=f"{stats.get('crashes_24h', 0)} 회")
        self.card_stat2.configure(text=f"{stats.get('crashes_7d', 0)} 회")
        self.card_stat3.configure(text=f"{stats.get('minidump_count', 0)} 개")
        self.card_stat4.configure(text=f"{driver_audit.get('outdated_count', 0)} 건")

        # 본문: 감지 근거 + 미니덤프 스택 트레이스 + 드라이버 버전 점검
        sections: List[str] = []
        evidence_lines = [f"✔ {ev}" for ev in data.get("evidence_list", [])]
        if evidence_lines:
            sections.append("\n".join(evidence_lines))

        dmp = data.get("minidump_analysis")
        if dmp:
            dmp_lines = ["\n[미니덤프 심층 분석]"]
            dmp_lines.append(f" • 상태: {dmp.get('status_message', '-')}")
            deep = dmp.get("deep_analysis") or {}
            if deep.get("failure_bucket_id"):
                dmp_lines.append(f" • Failure Bucket: {deep['failure_bucket_id']}")
            if deep.get("process_name"):
                dmp_lines.append(f" • 충돌 프로세스: {deep['process_name']}")
            frames = dmp.get("stack_frames") or []
            if frames:
                dmp_lines.append(" • 스택 트레이스 (상위 프레임):")
                for fr in frames[:6]:
                    dmp_lines.append(f"    {fr}")
            sections.append("\n".join(dmp_lines))

        drv_warnings = driver_audit.get("warnings") or []
        if drv_warnings:
            drv_lines = ["\n[드라이버 버전 점검 및 구버전 경고]"]
            for w in drv_warnings[:6]:
                tag = "⚠ 경고" if w.get("severity") == "WARNING" else "ℹ 참고"
                drv_lines.append(
                    f" • [{tag}] {w.get('device_name')} (v{w.get('display_version')}, {w.get('driver_date')}) — {w.get('reason')}"
                )
            sections.append("\n".join(drv_lines))

        set_readonly_text(self.txt_evidence, "\n".join(sections))
        self._render_official_links(driver_audit.get("official_links") or [])
