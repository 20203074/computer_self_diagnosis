# -*- coding: utf-8 -*-
"""1번 탭: 정밀 진단 결과 및 시스템 사양 요약 뷰."""

from typing import Callable, Dict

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
    ):
        self.parent = parent
        self.fonts = fonts
        self._build(on_go_hardware, on_go_repair)

    def _build(self, on_go_hardware: Callable[[], None], on_go_repair: Callable[[], None]):
        verdict_card = ctk.CTkFrame(
            self.parent,
            fg_color=COLORS["surface"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        verdict_card.pack(fill="x", padx=10, pady=(10, 8))

        v_inner = ctk.CTkFrame(verdict_card, fg_color="transparent")
        v_inner.pack(fill="x", padx=16, pady=14)

        self.lbl_v_badge = ctk.CTkLabel(
            v_inner,
            text="진단 대기 중...",
            font=self.fonts["bold"],
            fg_color=COLORS["neutral"],
            text_color=COLORS["white"],
            corner_radius=8,
            padx=12,
            pady=4,
        )
        self.lbl_v_badge.pack(anchor="w")

        self.lbl_v_title = ctk.CTkLabel(
            v_inner,
            text="시스템 로그를 분석하고 있습니다...",
            font=self.fonts["title"],
            text_color=COLORS["text_primary"],
        )
        self.lbl_v_title.pack(anchor="w", pady=(8, 4))

        self.lbl_v_desc = ctk.CTkLabel(
            v_inner,
            text="Windows 이벤트 로그, Kernel-Power, 블루스크린 덤프, 하드웨어 사양을 스캔하는 중입니다.",
            font=self.fonts["normal"],
            text_color=COLORS["text_muted"],
            wraplength=820,
            justify="left",
        )
        self.lbl_v_desc.pack(anchor="w", pady=(0, 4))

        # 시스템 사양 요약 바
        self.lbl_sys_specs = ctk.CTkLabel(
            v_inner,
            text="💻 시스템 사양 조회 중...",
            font=self.fonts["small"],
            text_color=COLORS["text_secondary"],
            wraplength=820,
            justify="left",
        )
        self.lbl_sys_specs.pack(anchor="w", pady=(2, 2))

        # 통계 3단 그리드
        stats_frame = ctk.CTkFrame(self.parent, fg_color="transparent")
        stats_frame.pack(fill="x", padx=10, pady=4)
        stats_frame.columnconfigure((0, 1, 2), weight=1)

        self.card_stat1 = self._create_stat_card(stats_frame, 0, "최근 24시간 꺼짐", "- 회", COLORS["danger_soft"])
        self.card_stat2 = self._create_stat_card(stats_frame, 1, "최근 7일간 꺼짐", "- 회", COLORS["warning"])
        self.card_stat3 = self._create_stat_card(stats_frame, 2, "미니덤프 (크래시)", "- 개", COLORS["accent"])

        # 세부 근거 및 빠른 조치
        detail_frame = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        detail_frame.pack(fill="both", expand=True, padx=10, pady=8)

        ctk.CTkLabel(
            detail_frame,
            text="🔎 주요 감지 근거 및 세부 내역",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(12, 6))

        self.txt_evidence = ctk.CTkTextbox(
            detail_frame,
            fg_color=COLORS["card"],
            text_color=COLORS["text_body"],
            font=self.fonts["normal"],
            corner_radius=8,
            wrap="word",
            state="disabled",
        )
        self.txt_evidence.pack(fill="both", expand=True, padx=16, pady=6)

        action_bar = ctk.CTkFrame(detail_frame, fg_color="transparent")
        action_bar.pack(fill="x", padx=16, pady=12)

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

        ctk.CTkButton(
            action_bar,
            text="🚀 소프트웨어 자동 수리 탭으로 이동",
            font=self.fonts["bold"],
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            height=38,
            command=on_go_repair,
        ).pack(side="left")

    def _create_stat_card(self, parent, col: int, title: str, initial_val: str, color: str) -> ctk.CTkLabel:
        frame = ctk.CTkFrame(
            parent,
            fg_color=COLORS["surface"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        frame.grid(row=0, column=col, padx=5, sticky="ew")
        ctk.CTkLabel(frame, text=title, font=self.fonts["small"], text_color=COLORS["text_muted"]).pack(pady=(10, 2))
        lbl_v = ctk.CTkLabel(frame, text=initial_val, font=self.fonts["stat"], text_color=color)
        lbl_v.pack(pady=(0, 10))
        return lbl_v

    def set_scanning_state(self):
        self.lbl_v_title.configure(text="시스템 진단을 수행하고 있습니다... 잠시만 기다려주세요.")

    def update(self, data: dict, from_cache: bool = False):
        verdict = data.get("verdict", "COMPLEX")
        v_title = data.get("verdict_title", "진단 완료")
        conf = data.get("confidence", "보통")
        comp = data.get("primary_component", "UNKNOWN")

        badge_tpl, badge_color = VERDICT_STYLES.get(verdict, VERDICT_STYLES["COMPLEX"])
        self.lbl_v_badge.configure(text=badge_tpl.format(conf=conf), fg_color=badge_color)
        self.lbl_v_title.configure(text=f"{v_title} (캐시 불러옴)" if from_cache else v_title)

        if verdict == "HARDWARE":
            self.btn_go_hw.configure(text=f"🛒 의심 부품 [{comp}] 교체 가이드 보기 ->")
        else:
            self.btn_go_hw.configure(text="🛒 의심 하드웨어 부품 교체 가이드 보기")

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

        stats = data.get("statistics", {})
        self.card_stat1.configure(text=f"{stats.get('crashes_24h', 0)} 회")
        self.card_stat2.configure(text=f"{stats.get('crashes_7d', 0)} 회")
        self.card_stat3.configure(text=f"{stats.get('minidump_count', 0)} 개")

        evidence_text = "\n\n".join(f"✔ {ev}" for ev in data.get("evidence_list", []))
        set_readonly_text(self.txt_evidence, evidence_text)
