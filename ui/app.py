# -*- coding: utf-8 -*-
"""
PC 꺼짐 해결사 (ShutDown Doctor) - Modern CustomTkinter GUI View
- 디자인 토큰(controller.theme)과 중앙 컨트롤러(controller.app_controller)로 UI/UX를 통일 관리합니다.
"""

from datetime import datetime
from tkinter import filedialog, messagebox
from typing import Dict, List

import customtkinter as ctk

from controller.app_controller import AppController
from controller.theme import CATEGORY_STYLES, COLORS, FONTS, TABS, VERDICT_STYLES

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class ShutDownDoctorApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("PC 꺼짐 해결사 (ShutDown Doctor) - 원인 진단 및 하드웨어 교체 · 소프트웨어 자동 수리")
        self.geometry("1100x780")
        self.minsize(960, 660)

        self.controller = AppController()
        self._repair_buttons: List[ctk.CTkButton] = []

        # 통일된 폰트 초기화
        self.fonts: Dict[str, ctk.CTkFont] = {
            name: ctk.CTkFont(family=fam, size=size, weight=weight)
            for name, (fam, size, weight) in FONTS.items()
        }

        self._build_top_bar()
        self._build_main_tabs()

        # 이전 캐시가 있으면 즉시 화면에 표시해 빈 화면/캐시 유실 방지
        cached = self.controller.get_cached_analysis()
        if cached:
            self._apply_diagnosis_results(cached, from_cache=True)

        # 최초 실행 시 비동기 자동 정밀 진단
        self.after(150, self.run_diagnosis_async)

    # ------------------------------------------------------------------
    # 읽기 전용 Textbox 헬퍼
    # ------------------------------------------------------------------
    @staticmethod
    def _set_readonly_text(textbox: ctk.CTkTextbox, content: str) -> None:
        textbox.configure(state="normal")
        textbox.delete("1.0", "end")
        textbox.insert("end", content)
        textbox.configure(state="disabled")

    @staticmethod
    def _append_readonly_text(textbox: ctk.CTkTextbox, line: str) -> None:
        textbox.configure(state="normal")
        textbox.insert("end", line + "\n")
        textbox.see("end")
        textbox.configure(state="disabled")

    # ------------------------------------------------------------------
    # 상단 헤더 바
    # ------------------------------------------------------------------
    def _build_top_bar(self):
        top_frame = ctk.CTkFrame(self, height=65, corner_radius=0, fg_color=COLORS["top_bar"])
        top_frame.pack(fill="x", side="top")

        title_box = ctk.CTkFrame(top_frame, fg_color="transparent")
        title_box.pack(side="left", padx=20, pady=10)

        ctk.CTkLabel(title_box, text="🩺", font=ctk.CTkFont(size=28)).pack(side="left", padx=(0, 10))

        text_box = ctk.CTkFrame(title_box, fg_color="transparent")
        text_box.pack(side="left")

        ctk.CTkLabel(
            text_box,
            text="PC 꺼짐 해결사 (ShutDown Doctor)",
            font=self.fonts["title"],
            text_color=COLORS["accent"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            text_box,
            text="비정상 종료 원인 정밀 진단 · 부품 교체 가이드 · 최소 권한 소프트웨어 수리",
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w")

        right_box = ctk.CTkFrame(top_frame, fg_color="transparent")
        right_box.pack(side="right", padx=20, pady=10)

        if self.controller.is_admin_mode:
            badge_text = "🛡️ 관리자 권한 실행 중"
            badge_bg = COLORS["success_badge_bg"]
            badge_fg = COLORS["success_badge_fg"]
        else:
            badge_text = "🔒 일반 권한 보안 모드 (수리 시 작업별 승인)"
            badge_bg = COLORS["secondary"]
            badge_fg = COLORS["text_secondary"]

        ctk.CTkLabel(
            right_box,
            text=badge_text,
            fg_color=badge_bg,
            text_color=badge_fg,
            corner_radius=8,
            padx=12,
            pady=6,
            font=self.fonts["small"],
        ).pack(side="left", padx=8)

        self.btn_rescan = ctk.CTkButton(
            right_box,
            text="🔄 정밀 재진단",
            font=self.fonts["bold"],
            width=115,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self.run_diagnosis_async,
        )
        self.btn_rescan.pack(side="left", padx=4)

    # ------------------------------------------------------------------
    # 메인 탭 뷰
    # ------------------------------------------------------------------
    def _build_main_tabs(self):
        self.tabview = ctk.CTkTabview(self, corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=16, pady=(10, 16))

        self.tab_diag = self.tabview.add(TABS["diagnosis"])
        self.tab_repair = self.tabview.add(TABS["repair"])
        self.tab_hw = self.tabview.add(TABS["hardware"])
        self.tab_history = self.tabview.add(TABS["history"])
        self.tab_export = self.tabview.add(TABS["export"])

        self._build_diagnosis_tab()
        self._build_repair_tab()
        self._build_hardware_tab()
        self._build_history_tab()
        self._build_export_tab()

    # ==========================================
    # 1. 정밀 진단 결과 탭
    # ==========================================
    def _build_diagnosis_tab(self):
        self.verdict_card = ctk.CTkFrame(
            self.tab_diag,
            fg_color=COLORS["surface"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        self.verdict_card.pack(fill="x", padx=10, pady=10)

        v_inner = ctk.CTkFrame(self.verdict_card, fg_color="transparent")
        v_inner.pack(fill="x", padx=16, pady=16)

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
            text="Windows 이벤트 로그, Kernel-Power, 블루스크린 덤프, 디스크 상태를 스캔하는 중입니다.",
            font=self.fonts["normal"],
            text_color=COLORS["text_muted"],
            wraplength=820,
            justify="left",
        )
        self.lbl_v_desc.pack(anchor="w", pady=(0, 8))

        stats_frame = ctk.CTkFrame(self.tab_diag, fg_color="transparent")
        stats_frame.pack(fill="x", padx=10, pady=5)
        stats_frame.columnconfigure((0, 1, 2), weight=1)

        self.card_stat1 = self._create_stat_card(stats_frame, 0, "최근 24시간 꺼짐", "- 회", COLORS["danger_soft"])
        self.card_stat2 = self._create_stat_card(stats_frame, 1, "최근 7일간 꺼짐", "- 회", COLORS["warning"])
        self.card_stat3 = self._create_stat_card(stats_frame, 2, "미니덤프 (크래시)", "- 개", COLORS["accent"])

        detail_frame = ctk.CTkFrame(self.tab_diag, fg_color=COLORS["surface"], corner_radius=10)
        detail_frame.pack(fill="both", expand=True, padx=10, pady=10)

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
            command=lambda: self.tabview.set(TABS["hardware"]),
        )
        self.btn_go_hw.pack(side="left", padx=(0, 10))

        self.btn_go_sw = ctk.CTkButton(
            action_bar,
            text="🚀 소프트웨어 자동 수리 탭으로 이동",
            font=self.fonts["bold"],
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            height=38,
            command=lambda: self.tabview.set(TABS["repair"]),
        )
        self.btn_go_sw.pack(side="left")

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

    # ==========================================
    # 2. 소프트웨어 자동 수리 탭
    # ==========================================
    def _build_repair_tab(self):
        banner = ctk.CTkFrame(self.tab_repair, fg_color=COLORS["surface"], corner_radius=10)
        banner.pack(fill="x", padx=10, pady=(10, 8))

        ctk.CTkLabel(
            banner,
            text="⚡ 최소 권한 기반 소프트웨어 수리 센터",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(12, 4))

        ctk.CTkLabel(
            banner,
            text="각 수리 실행 전 실행될 시스템 명령을 먼저 안내하며, 승인한 단일 작업만 단발성 관리자 권한으로 실행합니다.",
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=16, pady=(0, 12))

        action_box = ctk.CTkFrame(
            self.tab_repair,
            fg_color=COLORS["card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        action_box.pack(fill="x", padx=10, pady=6)

        btn_row = ctk.CTkFrame(action_box, fg_color="transparent")
        btn_row.pack(fill="x", padx=16, pady=(12, 8))

        self.btn_full_repair = ctk.CTkButton(
            btn_row,
            text="🚀 원클릭 통합 시스템 자동 수리 시작 (추천)",
            font=self.fonts["header"],
            fg_color=COLORS["action_blue"],
            hover_color=COLORS["action_blue_hover"],
            height=44,
            command=lambda: self._trigger_repair_task("full_repair"),
        )
        self.btn_full_repair.pack(side="left", padx=(0, 10))
        self._repair_buttons.append(self.btn_full_repair)

        self.btn_cancel_repair = ctk.CTkButton(
            btn_row,
            text="중단",
            font=self.fonts["bold"],
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            height=44,
            width=80,
            state="disabled",
            command=self._cancel_repair,
        )
        self.btn_cancel_repair.pack(side="left")

        self.lbl_progress_status = ctk.CTkLabel(
            action_box,
            text="수리 대기 중 (버튼을 누르면 실행 명령을 확인한 뒤 안전하게 수리가 진행됩니다)",
            font=self.fonts["small"],
            text_color=COLORS["text_secondary"],
        )
        self.lbl_progress_status.pack(anchor="w", padx=16, pady=(0, 4))

        self.repair_progress = ctk.CTkProgressBar(action_box, height=12)
        self.repair_progress.pack(fill="x", padx=16, pady=(0, 14))
        self.repair_progress.set(0.0)

        tools_frame = ctk.CTkFrame(self.tab_repair, fg_color=COLORS["surface"], corner_radius=10)
        tools_frame.pack(fill="x", padx=10, pady=6)

        ctk.CTkLabel(
            tools_frame,
            text="🔧 개별 맞춤 수리 도구",
            font=self.fonts["header"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=16, pady=(10, 6))

        grid = ctk.CTkFrame(tools_frame, fg_color="transparent")
        grid.pack(fill="x", padx=12, pady=(0, 12))
        grid.columnconfigure((0, 1, 2), weight=1)

        self.btn_fast_toggle = ctk.CTkButton(
            grid,
            text="빠른 시작 켜기 끄기 (버그 방지)",
            font=self.fonts["small"],
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            command=self._do_toggle_fast_startup,
        )
        self.btn_fast_toggle.grid(row=0, column=0, padx=4, pady=4, sticky="ew")
        self._repair_buttons.append(self.btn_fast_toggle)

        single_tools = [
            (0, 1, "SFC 시스템 파일 복구만 실행", "sfc"),
            (0, 2, "DISM 이미지 복구만 실행", "dism"),
            (1, 0, "디스크 파일시스템 검사 (CHKDSK)", "chkdsk"),
            (1, 2, "Windows 업데이트 임시 캐시 청소", "clean_update_cache"),
        ]
        for row, col, label, task_id in single_tools:
            btn = ctk.CTkButton(
                grid,
                text=label,
                font=self.fonts["small"],
                fg_color=COLORS["secondary"],
                hover_color=COLORS["secondary_hover"],
                command=lambda tid=task_id: self._trigger_repair_task(tid),
            )
            btn.grid(row=row, column=col, padx=4, pady=4, sticky="ew")
            self._repair_buttons.append(btn)

        btn_memtest = ctk.CTkButton(
            grid,
            text="Windows 메모리 진단 도구 예약",
            font=self.fonts["small"],
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            command=self._do_schedule_memtest,
        )
        btn_memtest.grid(row=1, column=1, padx=4, pady=4, sticky="ew")

        log_frame = ctk.CTkFrame(self.tab_repair, fg_color=COLORS["surface"], corner_radius=10)
        log_frame.pack(fill="both", expand=True, padx=10, pady=6)

        ctk.CTkLabel(
            log_frame,
            text="📜 실시간 수리 진행 로그 콘솔 (읽기 전용)",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(10, 4))

        self.txt_repair_log = ctk.CTkTextbox(
            log_frame,
            fg_color=COLORS["console_bg"],
            text_color=COLORS["console_fg"],
            font=self.fonts["mono"],
            corner_radius=8,
            wrap="word",
            state="disabled",
        )
        self.txt_repair_log.pack(fill="both", expand=True, padx=16, pady=(0, 10))

    # ==========================================
    # 3. 하드웨어 교체 가이드 탭
    # ==========================================
    def _build_hardware_tab(self):
        selector_frame = ctk.CTkFrame(self.tab_hw, fg_color=COLORS["surface"], corner_radius=10)
        selector_frame.pack(fill="x", padx=10, pady=(10, 8))

        ctk.CTkLabel(
            selector_frame,
            text="점검 및 교체 대상 부품 선택:",
            font=self.fonts["bold"],
            text_color=COLORS["text_primary"],
        ).pack(side="left", padx=(16, 10), pady=12)

        labels = self.controller.get_hardware_dropdown_labels()
        self.hw_menu = ctk.CTkOptionMenu(
            selector_frame,
            values=labels or ["파워서플라이"],
            font=self.fonts["normal"],
            width=280,
            command=self._on_hw_selection_changed,
        )
        self.hw_menu.pack(side="left", padx=4, pady=12)

        self.hw_scroll = ctk.CTkScrollableFrame(self.tab_hw, fg_color=COLORS["surface"], corner_radius=10)
        self.hw_scroll.pack(fill="both", expand=True, padx=10, pady=6)

        hw_head = ctk.CTkFrame(self.hw_scroll, fg_color=COLORS["card"], corner_radius=8)
        hw_head.pack(fill="x", padx=12, pady=10)

        self.lbl_hw_name = ctk.CTkLabel(hw_head, text="부품 이름", font=self.fonts["title"], text_color=COLORS["accent"])
        self.lbl_hw_name.pack(anchor="w", padx=14, pady=(10, 4))

        self.lbl_hw_badges = ctk.CTkLabel(hw_head, text="", font=self.fonts["small"], text_color=COLORS["text_muted"])
        self.lbl_hw_badges.pack(anchor="w", padx=14, pady=(0, 10))

        self.hw_box_why = self._create_hw_section("❓ 왜 이 부품 때문에 컴퓨터가 꺼졌을까요?")
        self.hw_box_pre = self._create_hw_section("💡 돈 쓰기 전 필수 무료 자가 점검 체크리스트")
        self.hw_box_buy = self._create_hw_section("🛒 어떤 제품/사양으로 교체해야 하나요?")
        self.hw_box_steps = self._create_hw_section("🔧 초보자를 위한 단계별 교체 방법")

        self._hw_wrap_labels = [self.hw_box_why, self.hw_box_pre, self.hw_box_buy, self.hw_box_steps]
        self.hw_scroll.bind("<Configure>", self._on_hw_scroll_resize)

    def _on_hw_scroll_resize(self, event):
        target_wrap = max(480, event.width - 70)
        for lbl in self._hw_wrap_labels:
            lbl.configure(wraplength=target_wrap)

    def _create_hw_section(self, title: str) -> ctk.CTkLabel:
        box = ctk.CTkFrame(self.hw_scroll, fg_color=COLORS["card"], corner_radius=8)
        box.pack(fill="x", padx=12, pady=6)

        ctk.CTkLabel(box, text=title, font=self.fonts["header"], text_color=COLORS["text_primary"]).pack(
            anchor="w", padx=14, pady=(10, 4)
        )
        content_lbl = ctk.CTkLabel(
            box,
            text="",
            font=self.fonts["normal"],
            text_color=COLORS["text_secondary"],
            justify="left",
            wraplength=820,
        )
        content_lbl.pack(anchor="w", padx=14, pady=(0, 12))
        return content_lbl

    def _on_hw_selection_changed(self, selected_label: str):
        _, info = self.controller.get_hardware_guide_by_label(selected_label)
        self._apply_hardware_guide(info)

    def _render_hardware_for_component(self, component_key: str):
        _, label, info = self.controller.get_hardware_guide_by_component(component_key)
        self.hw_menu.set(label)
        self._apply_hardware_guide(info)

    def _apply_hardware_guide(self, info: dict):
        self.lbl_hw_name.configure(text=f"{info.get('icon', '🔧')} {info.get('component_name')}")
        self.lbl_hw_badges.configure(
            text=(
                f"교체 긴급도: {info.get('urgency')}  |  교체 난이도: {info.get('difficulty')}  |  "
                f"예상 소요시간: {info.get('estimated_time')}  |  예상 비용: {info.get('estimated_cost')}"
            )
        )
        self.hw_box_why.configure(text=info.get("why_it_happened", ""))
        self.hw_box_pre.configure(text="\n".join(info.get("pre_check_list", [])))
        self.hw_box_buy.configure(text="\n".join(f"• {s}" for s in info.get("purchase_guide", {}).get("specs", [])))
        self.hw_box_steps.configure(text="\n".join(info.get("replacement_steps", [])))

    # ==========================================
    # 4. 꺼짐 이력 타임라인 탭
    # ==========================================
    def _build_history_tab(self):
        ctk.CTkLabel(
            self.tab_history,
            text="📜 최근 비정상 종료 및 블루스크린 기록 내역",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(12, 6))

        self.history_scroll = ctk.CTkScrollableFrame(self.tab_history, fg_color=COLORS["surface"], corner_radius=10)
        self.history_scroll.pack(fill="both", expand=True, padx=10, pady=6)

    def _render_history_items(self, timeline: list):
        for widget in self.history_scroll.winfo_children():
            widget.destroy()

        if not timeline:
            ctk.CTkLabel(
                self.history_scroll,
                text="최근 기록된 비정상 종료 이벤트가 없습니다.",
                font=self.fonts["normal"],
                text_color=COLORS["text_muted"],
            ).pack(pady=30)
            return

        for idx, item in enumerate(timeline, 1):
            item_frame = ctk.CTkFrame(self.history_scroll, fg_color=COLORS["card"], corner_radius=8)
            item_frame.pack(fill="x", padx=8, pady=5)

            row1 = ctk.CTkFrame(item_frame, fg_color="transparent")
            row1.pack(fill="x", padx=12, pady=(8, 2))

            ctk.CTkLabel(
                row1, text=f"[{idx}] 🕒 {item.get('time')}", font=self.fonts["bold"], text_color=COLORS["text_primary"]
            ).pack(side="left")

            cat_label, cat_color = CATEGORY_STYLES.get(item.get("category", ""), ("복합/강제종료", COLORS["warning"]))
            ctk.CTkLabel(
                row1,
                text=cat_label,
                fg_color=cat_color,
                text_color=COLORS["white"],
                corner_radius=6,
                font=self.fonts["small"],
                padx=8,
                pady=2,
            ).pack(side="right")

            ctk.CTkLabel(
                item_frame,
                text=f"{item.get('title')} ({item.get('bugcheck_code_hex')})",
                font=self.fonts["bold"],
                text_color=COLORS["accent"],
            ).pack(anchor="w", padx=12, pady=1)

            if item.get("faulting_driver"):
                d_text = f"충돌 원인 드라이버: {item.get('faulting_driver')}"
                if item.get("driver_info"):
                    d_text += f" ({item['driver_info'].get('name', '')})"
                ctk.CTkLabel(
                    item_frame, text=d_text, font=self.fonts["small"], text_color=COLORS["warning_text"]
                ).pack(anchor="w", padx=12, pady=1)

            ctk.CTkLabel(
                item_frame,
                text=item.get("summary", ""),
                font=self.fonts["normal"],
                text_color=COLORS["text_muted"],
                wraplength=820,
                justify="left",
            ).pack(anchor="w", padx=12, pady=(2, 8))

    # ==========================================
    # 5. 보고서 내보내기 탭
    # ==========================================
    def _build_export_tab(self):
        panel = ctk.CTkFrame(self.tab_export, fg_color=COLORS["surface"], corner_radius=10)
        panel.pack(fill="both", expand=True, padx=10, pady=10)

        ctk.CTkLabel(
            panel,
            text="📑 전문가 및 커뮤니티 공유용 진단 보고서",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=20, pady=(16, 6))

        ctk.CTkLabel(
            panel,
            text=(
                "AS 센터 방문 전 기사님께 제출하거나, 커뮤니티 질문 글에 첨부할 수 있는 진단 보고서입니다."
            ),
            font=self.fonts["normal"],
            text_color=COLORS["text_muted"],
            justify="left",
        ).pack(anchor="w", padx=20, pady=(0, 16))

        btn_box = ctk.CTkFrame(panel, fg_color="transparent")
        btn_box.pack(fill="x", padx=20, pady=8)

        ctk.CTkButton(
            btn_box,
            text="📄 텍스트 보고서 저장 (.txt)",
            font=self.fonts["bold"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            height=40,
            command=self._export_text_report,
        ).pack(side="left", padx=(0, 12))

        ctk.CTkButton(
            btn_box,
            text="🌐 웹 브라우저용 HTML 보고서 저장 (.html)",
            font=self.fonts["bold"],
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            height=40,
            command=self._export_html_report,
        ).pack(side="left", padx=(0, 12))

        ctk.CTkButton(
            btn_box,
            text="📋 클립보드에 요약 복사",
            font=self.fonts["bold"],
            fg_color=COLORS["neutral"],
            hover_color=COLORS["neutral_hover"],
            height=40,
            command=self._copy_summary_to_clipboard,
        ).pack(side="left")

        ctk.CTkLabel(
            panel, text="보고서 내용 미리보기 (읽기 전용):", font=self.fonts["bold"], text_color=COLORS["text_primary"]
        ).pack(anchor="w", padx=20, pady=(16, 4))

        self.txt_report_preview = ctk.CTkTextbox(
            panel,
            fg_color=COLORS["console_bg"],
            text_color=COLORS["text_secondary"],
            font=self.fonts["mono"],
            corner_radius=8,
            wrap="word",
            state="disabled",
        )
        self.txt_report_preview.pack(fill="both", expand=True, padx=20, pady=(0, 20))

    # ==========================================
    # 컨트롤러 연동 및 UI 상태 갱신
    # ==========================================
    def run_diagnosis_async(self):
        self.btn_rescan.configure(state="disabled", text="진단 중...")
        self.lbl_v_title.configure(text="시스템 진단을 수행하고 있습니다... 잠시만 기다려주세요.")
        self.controller.run_diagnosis_async(
            on_complete=lambda data: self.after(0, lambda: self._apply_diagnosis_results(data, from_cache=False))
        )

    def _apply_diagnosis_results(self, data: dict, from_cache: bool = False):
        if not from_cache:
            self.btn_rescan.configure(state="normal", text="🔄 정밀 재진단")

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

        stats = data.get("statistics", {})
        self.card_stat1.configure(text=f"{stats.get('crashes_24h', 0)} 회")
        self.card_stat2.configure(text=f"{stats.get('crashes_7d', 0)} 회")
        self.card_stat3.configure(text=f"{stats.get('minidump_count', 0)} 개")

        evidence_text = "\n\n".join(f"✔ {ev}" for ev in data.get("evidence_list", []))
        self._set_readonly_text(self.txt_evidence, evidence_text)

        # 빠른 시작 버튼 라벨을 실제 상태와 동기화
        if self.controller.is_fast_startup_enabled():
            self.btn_fast_toggle.configure(text="빠른 시작 켜기 끄기 (현재: 켜짐)")
        else:
            self.btn_fast_toggle.configure(text="빠른 시작 켜기 원복 (현재: 꺼짐)")

        # 하드웨어 탭 내용 및 드롭다운 동시 갱신
        self._render_hardware_for_component(comp)
        self._render_history_items(data.get("events_timeline", []))
        self._set_readonly_text(self.txt_report_preview, self.controller.build_preview_text())

    def _set_repair_controls_enabled(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        for btn in self._repair_buttons:
            btn.configure(state=state)
        self.btn_cancel_repair.configure(state="disabled" if enabled else "normal")

    def _trigger_repair_task(self, task_id: str):
        if self.controller.is_repair_busy:
            messagebox.showwarning("작업 진행 중", "현재 다른 수리 작업이 실행 중입니다. 완료 후 시도해 주세요.")
            return

        # 실행 전 명령어 투명성 안내 및 승인
        preview = self.controller.get_elevation_preview(task_id)
        if not messagebox.askyesno("수리 명령 실행 확인", f"{preview}\n\n이 작업을 실행하시겠습니까?"):
            return

        self._set_repair_controls_enabled(False)
        if task_id == "full_repair":
            self._set_readonly_text(self.txt_repair_log, "")

        def _on_done(success: bool):
            self._set_repair_controls_enabled(True)
            if task_id in ("disable_fast_startup", "enable_fast_startup") and success:
                self.run_diagnosis_async()
            if task_id == "full_repair":
                if success:
                    messagebox.showinfo(
                        "수리 완료",
                        "핵심 시스템 복구 작업이 완료되었습니다!\n변경 사항을 반영하려면 PC를 1회 재부팅해 주세요.",
                    )
                else:
                    messagebox.showwarning(
                        "수리 일부 실패 또는 중단",
                        "수리 작업이 중단되었거나 일부 항목에서 오류가 발생했습니다. 로그를 확인해 주세요.",
                    )

        started = self.controller.run_repair_task_async(
            task_id=task_id,
            log_callback=lambda msg: self.after(0, lambda m=msg: self._append_readonly_text(self.txt_repair_log, m)),
            progress_callback=lambda r, s: self.after(
                0, lambda ratio=r, status=s: (self.repair_progress.set(ratio), self.lbl_progress_status.configure(text=status))
            ),
            done_callback=lambda ok: self.after(0, lambda res=ok: _on_done(res)),
        )
        if not started:
            self._set_repair_controls_enabled(True)

    def _cancel_repair(self):
        self.controller.cancel_repair()
        self.btn_cancel_repair.configure(state="disabled")

    def _do_toggle_fast_startup(self):
        task_id = self.controller.get_fast_startup_task_id()
        self._trigger_repair_task(task_id)

    def _do_schedule_memtest(self):
        self.controller.schedule_memory_diagnostic(
            log_callback=lambda msg: self._append_readonly_text(self.txt_repair_log, msg)
        )

    # ==========================================
    # 보고서 내보내기
    # ==========================================
    def _export_text_report(self):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=f"PC_Shutdown_Report_{ts}.txt",
            filetypes=[("텍스트 파일", "*.txt"), ("모든 파일", "*.*")],
        )
        if path:
            self.controller.export_text_report(path)
            messagebox.showinfo("저장 완료", f"보고서가 성공적으로 저장되었습니다:\n{path}")

    def _export_html_report(self):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialfile=f"PC_Shutdown_Report_{ts}.html",
            filetypes=[("HTML 웹 파일", "*.html"), ("모든 파일", "*.*")],
        )
        if path:
            self.controller.export_html_report(path, open_in_browser=True)
            messagebox.showinfo("저장 완료", f"HTML 보고서가 성공적으로 저장되었습니다:\n{path}")

    def _copy_summary_to_clipboard(self):
        self.clipboard_clear()
        self.clipboard_append(self.controller.build_preview_text())
        messagebox.showinfo("복사 완료", "진단 보고서 내용이 클립보드에 복사되었습니다!\n(Ctrl + V 로 붙여넣기 하세요)")
