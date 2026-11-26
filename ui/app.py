# -*- coding: utf-8 -*-
"""
PC 꺼짐 해결사 (ShutDown Doctor) - Modern CustomTkinter GUI Application
"""

import os
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
from datetime import datetime

import customtkinter as ctk

from core.analyzer import SystemShutdownAnalyzer
from core.hardware_advisor import HARDWARE_GUIDES, get_hardware_advice
from core.repair_engine import SoftwareRepairEngine, is_admin, request_admin_elevation
from core.report_generator import ReportGenerator

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class ShutDownDoctorApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("PC 꺼짐 해결사 (ShutDown Doctor) - 원인 진단 및 하드웨어 교체 · 소프트웨어 원클릭 수리")
        self.geometry("1100, 780")
        self.minsize(980, 680)

        # 코어 엔진 초기화
        self.analyzer = SystemShutdownAnalyzer()
        self.repair_engine = SoftwareRepairEngine()
        self.current_analysis = {}

        # 폰트 설정
        self.font_title = ctk.CTkFont(family="Malgun Gothic", size=18, weight="bold")
        self.font_header = ctk.CTkFont(family="Malgun Gothic", size=15, weight="bold")
        self.font_bold = ctk.CTkFont(family="Malgun Gothic", size=13, weight="bold")
        self.font_normal = ctk.CTkFont(family="Malgun Gothic", size=12)
        self.font_small = ctk.CTkFont(family="Malgun Gothic", size=11)

        # UI 레이아웃 구성
        self._build_top_bar()
        self._build_main_tabs()

        # 최초 실행 시 비동기 자동 정밀 진단
        self.after(150, self.run_diagnosis_async)

    def _build_top_bar(self):
        """상단 헤더 바 구성"""
        top_frame = ctk.CTkFrame(self, height=65, corner_radius=0, fg_color="#182234")
        top_frame.pack(fill="x", side="top")

        # 로고 및 타이틀
        title_box = ctk.CTkFrame(top_frame, fg_color="transparent")
        title_box.pack(side="left", padx=20, pady=10)

        icon_lbl = ctk.CTkLabel(title_box, text="🩺", font=ctk.CTkFont(size=28))
        icon_lbl.pack(side="left", padx=(0, 10))

        text_box = ctk.CTkFrame(title_box, fg_color="transparent")
        text_box.pack(side="left")

        app_name = ctk.CTkLabel(
            text_box,
            text="PC 꺼짐 해결사 (ShutDown Doctor)",
            font=self.font_title,
            text_color="#38bdf8"
        )
        app_name.pack(anchor="w")

        app_sub = ctk.CTkLabel(
            text_box,
            text="비정상 종료 원인 정밀 진단 · 부품 교체 가이드 · 소프트웨어 원클릭 자동 수리",
            font=self.font_small,
            text_color="#94a3b8"
        )
        app_sub.pack(anchor="w")

        # 우측 상태 배지 및 버튼
        right_box = ctk.CTkFrame(top_frame, fg_color="transparent")
        right_box.pack(side="right", padx=20, pady=10)

        # 관리자 권한 배지
        admin_active = is_admin()
        if admin_active:
            self.admin_badge = ctk.CTkLabel(
                right_box,
                text="🛡️ 관리자 권한 실행 중",
                fg_color="#065f46",
                text_color="#34d399",
                corner_radius=8,
                padx=12,
                pady=6,
                font=self.font_small
            )
            self.admin_badge.pack(side="left", padx=8)
        else:
            self.admin_btn = ctk.CTkButton(
                right_box,
                text="⚠️ 관리자 권한으로 승격 실행",
                fg_color="#b45309",
                hover_color="#d97706",
                text_color="#ffffff",
                font=self.font_small,
                command=request_admin_elevation
            )
            self.admin_btn.pack(side="left", padx=8)

        # 재진단 버튼
        self.btn_rescan = ctk.CTkButton(
            right_box,
            text="🔄 정밀 재진단",
            font=self.font_bold,
            width=110,
            fg_color="#0284c7",
            hover_color="#0369a1",
            command=self.run_diagnosis_async
        )
        self.btn_rescan.pack(side="left", padx=4)

    def _build_main_tabs(self):
        """메인 탭 뷰 구성"""
        self.tabview = ctk.CTkTabview(self, corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=16, pady=(10, 16))

        self.tab_diag = self.tabview.add("🔍 정밀 진단 결과")
        self.tab_repair = self.tabview.add("🛠️ 소프트웨어 자동 수리")
        self.tab_hw = self.tabview.add("🛒 하드웨어 교체 가이드")
        self.tab_history = self.tabview.add("📋 꺼짐 이력 타임라인")
        self.tab_export = self.tabview.add("💾 보고서 내보내기")

        self._build_diagnosis_tab()
        self._build_repair_tab()
        self._build_hardware_tab()
        self._build_history_tab()
        self._build_export_tab()

    # ==========================================
    # 1. 정밀 진단 결과 탭
    # ==========================================
    def _build_diagnosis_tab(self):
        # 상단 진단 판정 카드
        self.verdict_card = ctk.CTkFrame(self.tab_diag, fg_color="#1e293b", corner_radius=12, border_width=1, border_color="#334155")
        self.verdict_card.pack(fill="x", padx=10, pady=(10, 10))

        v_inner = ctk.CTkFrame(self.verdict_card, fg_color="transparent")
        v_inner.pack(fill="x", padx=16, pady=16)

        self.lbl_v_badge = ctk.CTkLabel(
            v_inner,
            text="진단 대기 중...",
            font=self.font_bold,
            fg_color="#475569",
            text_color="#ffffff",
            corner_radius=8,
            padx=12,
            pady=4
        )
        self.lbl_v_badge.pack(anchor="w")

        self.lbl_v_title = ctk.CTkLabel(
            v_inner,
            text="시스템 로그를 분석하고 있습니다...",
            font=ctk.CTkFont(family="Malgun Gothic", size=18, weight="bold"),
            text_color="#f8fafc"
        )
        self.lbl_v_title.pack(anchor="w", pady=(8, 4))

        self.lbl_v_desc = ctk.CTkLabel(
            v_inner,
            text="Windows 이벤트 로그, Kernel-Power, 블루스크린 덤프, 하드웨어 센서를 스캔하는 중입니다.",
            font=self.font_normal,
            text_color="#94a3b8",
            wraplength=850,
            justify="left"
        )
        self.lbl_v_desc.pack(anchor="w", pady=(0, 8))

        # 통계 3단 그리드
        stats_frame = ctk.CTkFrame(self.tab_diag, fg_color="transparent")
        stats_frame.pack(fill="x", padx=10, pady=5)
        stats_frame.columnconfigure((0, 1, 2), weight=1)

        self.card_stat1 = self._create_stat_card(stats_frame, 0, "최근 24시간 꺼짐", "- 회", "#ef4444")
        self.card_stat2 = self._create_stat_card(stats_frame, 1, "최근 7일간 꺼짐", "- 회", "#f59e0b")
        self.card_stat3 = self._create_stat_card(stats_frame, 2, "미니덤프 (크래시)", "- 개", "#38bdf8")

        # 세부 분석 및 빠른 조치 버튼 카드
        detail_frame = ctk.CTkFrame(self.tab_diag, fg_color="#1e293b", corner_radius=10)
        detail_frame.pack(fill="both", expand=True, padx=10, pady=10)

        lbl_ev_head = ctk.CTkLabel(detail_frame, text="🔎 주요 감지 근거 및 세부 내역", font=self.font_header, text_color="#38bdf8")
        lbl_ev_head.pack(anchor="w", padx=16, pady=(12, 6))

        self.txt_evidence = ctk.CTkTextbox(
            detail_frame,
            fg_color="#0f172a",
            text_color="#e2e8f0",
            font=self.font_normal,
            corner_radius=8,
            wrap="word"
        )
        self.txt_evidence.pack(fill="both", expand=True, padx=16, pady=6)

        # 하단 추천 액션 버튼 바
        action_bar = ctk.CTkFrame(detail_frame, fg_color="transparent")
        action_bar.pack(fill="x", padx=16, pady=12)

        self.btn_go_hw = ctk.CTkButton(
            action_bar,
            text="🛒 의심 하드웨어 부품 교체 가이드 보기",
            font=self.font_bold,
            fg_color="#dc2626",
            hover_color="#b91c1c",
            height=38,
            command=lambda: self.tabview.set("🛒 하드웨어 교체 가이드")
        )
        self.btn_go_hw.pack(side="left", padx=(0, 10))

        self.btn_go_sw = ctk.CTkButton(
            action_bar,
            text="🚀 소프트웨어 원클릭 자동 수리 탭으로 이동",
            font=self.font_bold,
            fg_color="#059669",
            hover_color="#047857",
            height=38,
            command=lambda: self.tabview.set("🛠️ 소프트웨어 자동 수리")
        )
        self.btn_go_sw.pack(side="left")

    def _create_stat_card(self, parent, col, title, initial_val, color):
        frame = ctk.CTkFrame(parent, fg_color="#1e293b", corner_radius=10, border_width=1, border_color="#334155")
        frame.grid(row=0, column=col, padx=5, sticky="ew")

        lbl_t = ctk.CTkLabel(frame, text=title, font=self.font_small, text_color="#94a3b8")
        lbl_t.pack(pady=(10, 2))

        lbl_v = ctk.CTkLabel(frame, text=initial_val, font=ctk.CTkFont(family="Malgun Gothic", size=22, weight="bold"), text_color=color)
        lbl_v.pack(pady=(0, 10))
        return lbl_v

    # ==========================================
    # 2. 소프트웨어 자동 수리 탭
    # ==========================================
    def _build_repair_tab(self):
        # 상단 안내 배너
        banner = ctk.CTkFrame(self.tab_repair, fg_color="#1e293b", corner_radius=10)
        banner.pack(fill="x", padx=10, pady=(10, 8))

        b_title = ctk.CTkLabel(
            banner,
            text="⚡ 비전문가를 위한 원클릭 자동 수리 센터",
            font=self.font_header,
            text_color="#38bdf8"
        )
        b_title.pack(anchor="w", padx=16, pady=(12, 4))

        b_desc = ctk.CTkLabel(
            banner,
            text="손상된 시스템 파일 복원(SFC/DISM), 절전 버그(빠른 시작) 차단, 디스크 오류 검사, 윈도우 업데이트 캐시 초기화를 클릭 한 번으로 수행합니다.",
            font=self.font_small,
            text_color="#94a3b8"
        )
        b_desc.pack(anchor="w", padx=16, pady=(0, 12))

        # 통합 원클릭 수리 버튼 및 진행률 바
        action_box = ctk.CTkFrame(self.tab_repair, fg_color="#0f172a", corner_radius=10, border_width=1, border_color="#334155")
        action_box.pack(fill="x", padx=10, pady=6)

        btn_row = ctk.CTkFrame(action_box, fg_color="transparent")
        btn_row.pack(fill="x", padx=16, pady=(12, 8))

        self.btn_full_repair = ctk.CTkButton(
            btn_row,
            text="🚀 원클릭 통합 시스템 자동 수리 시작 (추천)",
            font=ctk.CTkFont(family="Malgun Gothic", size=15, weight="bold"),
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            height=44,
            command=self.start_full_repair_async
        )
        self.btn_full_repair.pack(side="left", padx=(0, 10))

        self.btn_cancel_repair = ctk.CTkButton(
            btn_row,
            text="중단",
            font=self.font_bold,
            fg_color="#dc2626",
            hover_color="#b91c1c",
            height=44,
            width=80,
            state="disabled",
            command=self.cancel_repair
        )
        self.btn_cancel_repair.pack(side="left")

        self.lbl_progress_status = ctk.CTkLabel(
            action_box,
            text="수리 대기 중 (버튼을 누르면 안전하게 자동 수리가 진행됩니다)",
            font=self.font_small,
            text_color="#cbd5e1"
        )
        self.lbl_progress_status.pack(anchor="w", padx=16, pady=(0, 4))

        self.repair_progress = ctk.CTkProgressBar(action_box, height=12)
        self.repair_progress.pack(fill="x", padx=16, pady=(0, 14))
        self.repair_progress.set(0.0)

        # 개별 수리 도구 모음 (버튼 그리드)
        tools_frame = ctk.CTkFrame(self.tab_repair, fg_color="#1e293b", corner_radius=10)
        tools_frame.pack(fill="x", padx=10, pady=6)

        tools_title = ctk.CTkLabel(tools_frame, text="🔧 개별 맞춤 수리 도구", font=self.font_header, text_color="#f8fafc")
        tools_title.pack(anchor="w", padx=16, pady=(10, 6))

        grid = ctk.CTkFrame(tools_frame, fg_color="transparent")
        grid.pack(fill="x", padx=12, pady=(0, 12))
        grid.columnconfigure((0, 1, 2), weight=1)

        self.btn_fast_off = ctk.CTkButton(
            grid,
            text="빠른 시작 켜기 끄기 (버그 방지)",
            font=self.font_small,
            fg_color="#334155",
            hover_color="#475569",
            command=self._do_toggle_fast_startup
        )
        self.btn_fast_off.grid(row=0, column=0, padx=4, pady=4, sticky="ew")

        self.btn_sfc = ctk.CTkButton(
            grid,
            text="SFC 시스템 파일 복구만 실행",
            font=self.font_small,
            fg_color="#334155",
            hover_color="#475569",
            command=lambda: self._run_single_tool(self.repair_engine.run_sfc_repair, "SFC 시스템 파일 복구")
        )
        self.btn_sfc.grid(row=0, column=1, padx=4, pady=4, sticky="ew")

        self.btn_dism = ctk.CTkButton(
            grid,
            text="DISM 이미지 복구만 실행",
            font=self.font_small,
            fg_color="#334155",
            hover_color="#475569",
            command=lambda: self._run_single_tool(self.repair_engine.run_dism_repair, "DISM 저장소 복구")
        )
        self.btn_dism.grid(row=0, column=2, padx=4, pady=4, sticky="ew")

        self.btn_chkdsk = ctk.CTkButton(
            grid,
            text="디스크 파일시스템 검사 (CHKDSK)",
            font=self.font_small,
            fg_color="#334155",
            hover_color="#475569",
            command=lambda: self._run_single_tool(self.repair_engine.run_chkdsk_scan, "CHKDSK 디스크 검사")
        )
        self.btn_chkdsk.grid(row=1, column=0, padx=4, pady=4, sticky="ew")

        self.btn_memtest = ctk.CTkButton(
            grid,
            text="Windows 메모리 진단 도구 예약",
            font=self.font_small,
            fg_color="#334155",
            hover_color="#475569",
            command=self._do_schedule_memtest
        )
        self.btn_memtest.grid(row=1, column=1, padx=4, pady=4, sticky="ew")

        self.btn_clean_cache = ctk.CTkButton(
            grid,
            text="Windows 업데이트 임시 캐시 청소",
            font=self.font_small,
            fg_color="#334155",
            hover_color="#475569",
            command=lambda: self._run_single_tool(self.repair_engine.clean_update_cache, "업데이트 캐시 정리")
        )
        self.btn_clean_cache.grid(row=1, column=2, padx=4, pady=4, sticky="ew")

        # 실시간 작업 로그 창
        log_frame = ctk.CTkFrame(self.tab_repair, fg_color="#1e293b", corner_radius=10)
        log_frame.pack(fill="both", expand=True, padx=10, pady=6)

        log_lbl = ctk.CTkLabel(log_frame, text="📜 실시간 수리 진행 로그 콘솔", font=self.font_header, text_color="#38bdf8")
        log_lbl.pack(anchor="w", padx=16, pady=(10, 4))

        self.txt_repair_log = ctk.CTkTextbox(
            log_frame,
            fg_color="#090d16",
            text_color="#10b981",
            font=ctk.CTkFont(family="Consolas", size=11),
            corner_radius=8,
            wrap="word"
        )
        self.txt_repair_log.pack(fill="both", expand=True, padx=16, pady=(0, 10))

    # ==========================================
    # 3. 하드웨어 교체 가이드 탭
    # ==========================================
    def _build_hardware_tab(self):
        # 상단 부품 선택 셀렉터 바
        selector_frame = ctk.CTkFrame(self.tab_hw, fg_color="#1e293b", corner_radius=10)
        selector_frame.pack(fill="x", padx=10, pady=(10, 8))

        lbl_sel = ctk.CTkLabel(selector_frame, text="점검 및 교체 대상 부품 선택:", font=self.font_bold, text_color="#f8fafc")
        lbl_sel.pack(side="left", padx=(16, 10), pady=12)

        self.hw_menu = ctk.CTkOptionMenu(
            selector_frame,
            values=[
                "⚡ 파워서플라이 (PSU) 및 전원선",
                "🎮 그래픽카드 (GPU / VGA)",
                "🧠 메모리 (RAM)",
                "🌡️ CPU / 쿨러 및 메인보드",
                "💾 SSD / 하드디스크 (저장장치)"
            ],
            font=self.font_normal,
            width=260,
            command=self._on_hw_selection_changed
        )
        self.hw_menu.pack(side="left", padx=4, pady=12)

        # 세부 정보 스크롤 뷰
        self.hw_scroll = ctk.CTkScrollableFrame(self.tab_hw, fg_color="#1e293b", corner_radius=10)
        self.hw_scroll.pack(fill="both", expand=True, padx=10, pady=6)

        # 헤더 카드
        self.hw_card_head = ctk.CTkFrame(self.hw_scroll, fg_color="#0f172a", corner_radius=8)
        self.hw_card_head.pack(fill="x", padx=12, pady=10)

        self.lbl_hw_name = ctk.CTkLabel(self.hw_card_head, text="부품 이름", font=self.font_title, text_color="#38bdf8")
        self.lbl_hw_name.pack(anchor="w", padx=14, pady=(10, 4))

        self.lbl_hw_badges = ctk.CTkLabel(self.hw_card_head, text="난이도 | 소요시간 | 예상비용", font=self.font_small, text_color="#94a3b8")
        self.lbl_hw_badges.pack(anchor="w", padx=14, pady=(0, 10))

        # 발생 원인 설명
        self.hw_box_why = self._create_hw_section("❓ 왜 이 부품 때문에 컴퓨터가 꺼졌을까요?", "")
        # 자가 점검 체크리스트
        self.hw_box_pre = self._create_hw_section("💡 돈 쓰기 전 필수 무료 자가 점검 체크리스트", "")
        # 부품 구매 추천 가이드
        self.hw_box_buy = self._create_hw_section("🛒 어떤 제품/사양으로 교체해야 하나요?", "")
        # 교체 단계 가이드
        self.hw_box_steps = self._create_hw_section("🔧 초보자를 위한 단계별 교체 방법", "")

    def _create_hw_section(self, title: str, initial_text: str):
        box = ctk.CTkFrame(self.hw_scroll, fg_color="#0f172a", corner_radius=8)
        box.pack(fill="x", padx=12, pady=6)

        lbl = ctk.CTkLabel(box, text=title, font=self.font_header, text_color="#f1f5f9")
        lbl.pack(anchor="w", padx=14, pady=(10, 4))

        content_lbl = ctk.CTkLabel(
            box,
            text=initial_text,
            font=self.font_normal,
            text_color="#cbd5e1",
            justify="left",
            wraplength=880
        )
        content_lbl.pack(anchor="w", padx=14, pady=(0, 12))
        return content_lbl

    def _on_hw_selection_changed(self, choice: str):
        key = "PSU_OR_POWER"
        if "파워서플라이" in choice:
            key = "PSU_OR_POWER"
        elif "그래픽카드" in choice:
            key = "GPU"
        elif "메모리" in choice:
            key = "RAM"
        elif "CPU" in choice:
            key = "CPU_OR_MAINBOARD"
        elif "SSD" in choice:
            key = "STORAGE"
        self._render_hardware_details(key)

    def _render_hardware_details(self, key: str):
        info = get_hardware_advice(key)
        self.lbl_hw_name.configure(text=f"{info.get('icon', '🔧')} {info.get('component_name')}")
        self.lbl_hw_badges.configure(
            text=f"교체 긴급도: {info.get('urgency')}  |  교체 난이도: {info.get('difficulty')}  |  예상 소요시간: {info.get('estimated_time')}  |  예상 비용: {info.get('estimated_cost')}"
        )

        self.hw_box_why.configure(text=info.get("why_it_happened", ""))

        pre_checks = "\n".join(info.get("pre_check_list", []))
        self.hw_box_pre.configure(text=pre_checks)

        specs = "\n".join([f"• {s}" for s in info.get("purchase_guide", {}).get("specs", [])])
        self.hw_box_buy.configure(text=specs)

        steps = "\n".join(info.get("replacement_steps", []))
        self.hw_box_steps.configure(text=steps)

    # ==========================================
    # 4. 꺼짐 이력 타임라인 탭
    # ==========================================
    def _build_history_tab(self):
        lbl = ctk.CTkLabel(self.tab_history, text="📜 최근 비정상 종료 및 블루스크린 기록 내역", font=self.font_header, text_color="#38bdf8")
        lbl.pack(anchor="w", padx=16, pady=(12, 6))

        self.history_scroll = ctk.CTkScrollableFrame(self.tab_history, fg_color="#1e293b", corner_radius=10)
        self.history_scroll.pack(fill="both", expand=True, padx=10, pady=6)

    def _render_history_items(self, timeline: list):
        # 기존 아이템 제거
        for widget in self.history_scroll.winfo_children():
            widget.destroy()

        if not timeline:
            empty_lbl = ctk.CTkLabel(self.history_scroll, text="최근 기록된 비정상 종료 이벤트가 없습니다.", font=self.font_normal, text_color="#94a3b8")
            empty_lbl.pack(pady=30)
            return

        for idx, item in enumerate(timeline, 1):
            item_frame = ctk.CTkFrame(self.history_scroll, fg_color="#0f172a", corner_radius=8)
            item_frame.pack(fill="x", padx=8, pady=5)

            row1 = ctk.CTkFrame(item_frame, fg_color="transparent")
            row1.pack(fill="x", padx=12, pady=(8, 2))

            time_lbl = ctk.CTkLabel(row1, text=f"[{idx}] 🕒 {item.get('time')}", font=self.font_bold, text_color="#f8fafc")
            time_lbl.pack(side="left")

            cat = item.get("category", "")
            cat_color = "#ef4444" if cat == "HARDWARE" else "#3b82f6" if cat == "SOFTWARE" else "#f59e0b"
            cat_badge = ctk.CTkLabel(
                row1,
                text="하드웨어" if cat == "HARDWARE" else "소프트웨어" if cat == "SOFTWARE" else "복합/강제종료",
                fg_color=cat_color,
                text_color="#ffffff",
                corner_radius=6,
                font=self.font_small,
                padx=8,
                pady=2
            )
            cat_badge.pack(side="right")

            title_lbl = ctk.CTkLabel(
                item_frame,
                text=f"{item.get('title')} ({item.get('bugcheck_code_hex')})",
                font=self.font_bold,
                text_color="#38bdf8"
            )
            title_lbl.pack(anchor="w", padx=12, pady=1)

            if item.get("faulting_driver"):
                d_text = f"충돌 원인 드라이버: {item.get('faulting_driver')}"
                if item.get("driver_info"):
                    d_text += f" ({item['driver_info']['name']})"
                driver_lbl = ctk.CTkLabel(item_frame, text=d_text, font=self.font_small, text_color="#fbbf24")
                driver_lbl.pack(anchor="w", padx=12, pady=1)

            desc_lbl = ctk.CTkLabel(
                item_frame,
                text=item.get("summary"),
                font=self.font_normal,
                text_color="#94a3b8",
                wraplength=850,
                justify="left"
            )
            desc_lbl.pack(anchor="w", padx=12, pady=(2, 8))

    # ==========================================
    # 5. 보고서 내보내기 탭
    # ==========================================
    def _build_export_tab(self):
        panel = ctk.CTkFrame(self.tab_export, fg_color="#1e293b", corner_radius=10)
        panel.pack(fill="both", expand=True, padx=10, pady=10)

        lbl_head = ctk.CTkLabel(
            panel,
            text="📑 전문가 및 커뮤니티 공유용 진단 보고서",
            font=self.font_header,
            text_color="#38bdf8"
        )
        lbl_head.pack(anchor="w", padx=20, pady=(16, 6))

        lbl_sub = ctk.CTkLabel(
            panel,
            text=(
                "AS 센터(삼성, LG, 동네 수리점, 다나와) 방문 전 기사님께 제출하거나,\n"
                "퀘이사존, 쿨엔조이, 네이버 지식iN/카페 등에 질문 글을 올릴 때 첨부할 수 있는 전문적인 보고서입니다."
            ),
            font=self.font_normal,
            text_color="#94a3b8",
            justify="left"
        )
        lbl_sub.pack(anchor="w", padx=20, pady=(0, 16))

        btn_box = ctk.CTkFrame(panel, fg_color="transparent")
        btn_box.pack(fill="x", padx=20, pady=8)

        self.btn_save_txt = ctk.CTkButton(
            btn_box,
            text="📄 텍스트 보고서 저장 (.txt)",
            font=self.font_bold,
            fg_color="#0284c7",
            hover_color="#0369a1",
            height=40,
            command=self._export_text_report
        )
        self.btn_save_txt.pack(side="left", padx=(0, 12))

        self.btn_save_html = ctk.CTkButton(
            btn_box,
            text="🌐 웹 브라우저용 HTML 보고서 저장 (.html)",
            font=self.font_bold,
            fg_color="#059669",
            hover_color="#047857",
            height=40,
            command=self._export_html_report
        )
        self.btn_save_html.pack(side="left", padx=(0, 12))

        self.btn_copy_clipboard = ctk.CTkButton(
            btn_box,
            text="📋 클립보드에 요약 복사",
            font=self.font_bold,
            fg_color="#475569",
            hover_color="#64748b",
            height=40,
            command=self._copy_summary_to_clipboard
        )
        self.btn_copy_clipboard.pack(side="left")

        # 미리보기 텍스트 박스
        lbl_prev = ctk.CTkLabel(panel, text="보고서 내용 미리보기:", font=self.font_bold, text_color="#f8fafc")
        lbl_prev.pack(anchor="w", padx=20, pady=(16, 4))

        self.txt_report_preview = ctk.CTkTextbox(
            panel,
            fg_color="#090d16",
            text_color="#cbd5e1",
            font=ctk.CTkFont(family="Consolas", size=11),
            corner_radius=8,
            wrap="word"
        )
        self.txt_report_preview.pack(fill="both", expand=True, padx=20, pady=(0, 20))

    # ==========================================
    # 백그라운드 진단 및 UI 갱신 로직
    # ==========================================
    def run_diagnosis_async(self):
        """별도 스레드에서 시스템 진단을 수행하고 UI를 갱신합니다."""
        self.btn_rescan.configure(state="disabled", text="진단 중...")
        self.lbl_v_title.configure(text="시스템 진단을 수행하고 있습니다... 잠시만 기다려주세요.")

        def _worker():
            data = self.analyzer.analyze()
            self.after(0, lambda: self._apply_diagnosis_results(data))

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_diagnosis_results(self, data: dict):
        self.btn_rescan.configure(state="normal", text="🔄 정밀 재진단")
        self.current_analysis = data

        # 1. 상단 판정 카드 갱신
        verdict = data.get("verdict", "UNKNOWN")
        v_title = data.get("verdict_title", "진단 완료")
        conf = data.get("confidence", "보통")
        comp = data.get("primary_component", "UNKNOWN")

        if verdict == "HARDWARE":
            self.lbl_v_badge.configure(text=f"🔴 하드웨어 결함 의심 (신뢰도: {conf})", fg_color="#b91c1c")
            self.btn_go_hw.configure(text=f"🛒 의심 부품 [{comp}] 교체 가이드 보기 ->")
        elif verdict == "SOFTWARE":
            self.lbl_v_badge.configure(text=f"🟡 소프트웨어/드라이버 오류 (신뢰도: {conf})", fg_color="#2563eb")
        elif verdict == "USER_ACTION":
            self.lbl_v_badge.configure(text="⚪ 사용자 전원 버튼 강제 종료 감지", fg_color="#475569")
        else:
            self.lbl_v_badge.configure(text=f"🟠 복합 요인 (신뢰도: {conf})", fg_color="#d97706")

        self.lbl_v_title.configure(text=v_title)

        latest = data.get("latest_event")
        if latest:
            latest_str = f"가장 최근 꺼짐: {latest.get('time')} | 오류: {latest.get('title')} ({latest.get('bugcheck_code_hex')})\n{latest.get('summary')}"
            if latest.get("faulting_driver"):
                latest_str += f"\n👉 감지된 원인 드라이버: {latest.get('faulting_driver')}"
            self.lbl_v_desc.configure(text=latest_str)

        # 2. 통계 카드 갱신
        stats = data.get("statistics", {})
        self.card_stat1.configure(text=f"{stats.get('crashes_24h', 0)} 회")
        self.card_stat2.configure(text=f"{stats.get('crashes_7d', 0)} 회")
        self.card_stat3.configure(text=f"{stats.get('minidump_count', 0)} 개")

        # 3. 감지 근거 텍스트박스
        self.txt_evidence.delete("1.0", "end")
        for ev in data.get("evidence_list", []):
            self.txt_evidence.insert("end", f"✔ {ev}\n\n")

        # 4. 하드웨어 탭 자동 선택
        if comp in ("PSU_OR_POWER", "GPU", "RAM", "CPU_OR_MAINBOARD", "STORAGE"):
            self._render_hardware_details(comp)
        else:
            self._render_hardware_details("PSU_OR_POWER")

        # 5. 이력 타임라인 렌더링
        self._render_history_items(data.get("events_timeline", []))

        # 6. 보고서 미리보기 갱신
        self._update_preview()

    def _update_preview(self):
        tmp_txt = os.path.join(os.environ.get("TEMP", "."), "preview_report.txt")
        ReportGenerator.generate_text_report(self.current_analysis, tmp_txt)
        if os.path.exists(tmp_txt):
            with open(tmp_txt, "r", encoding="utf-8") as f:
                content = f.read()
            self.txt_report_preview.delete("1.0", "end")
            self.txt_report_preview.insert("end", content)
            try:
                os.remove(tmp_txt)
            except Exception:
                pass

    # ==========================================
    # 수리 실행 액션
    # ==========================================
    def append_repair_log(self, text: str):
        self.txt_repair_log.insert("end", text + "\n")
        self.txt_repair_log.see("end")

    def update_repair_progress(self, ratio: float, status_text: str):
        self.repair_progress.set(ratio)
        self.lbl_progress_status.configure(text=status_text)

    def start_full_repair_async(self):
        if not is_admin():
            res = messagebox.askyesno(
                "관리자 권한 필요",
                "시스템 파일 수리(SFC/DISM) 및 전원 설정 변경을 위해서는 '관리자 권한'이 필수입니다.\n\n"
                "지금 관리자 권한으로 프로그램을 다시 실행하시겠습니까?"
            )
            if res:
                request_admin_elevation()
            return

        self.btn_full_repair.configure(state="disabled")
        self.btn_cancel_repair.configure(state="normal")
        self.txt_repair_log.delete("1.0", "end")

        def _on_done(success: bool):
            self.btn_full_repair.configure(state="normal")
            self.btn_cancel_repair.configure(state="disabled")
            if success:
                messagebox.showinfo(
                    "수리 완료",
                    "시스템 복구 작업이 성공적으로 완료되었습니다!\n\n"
                    "복원된 시스템 파일과 드라이버 변경 사항을 반영하기 위해 PC를 한 번 재부팅해 주시기 바랍니다."
                )

        self.repair_engine.run_full_repair(
            log_callback=lambda msg: self.after(0, lambda: self.append_repair_log(msg)),
            progress_callback=lambda r, s: self.after(0, lambda: self.update_repair_progress(r, s)),
            done_callback=lambda s: self.after(0, lambda: _on_done(s))
        )

    def cancel_repair(self):
        self.repair_engine.cancel()
        self.btn_cancel_repair.configure(state="disabled")

    def _run_single_tool(self, tool_func, tool_name: str):
        if not is_admin():
            if messagebox.askyesno("관리자 권한 필요", f"{tool_name}을(를) 실행하려면 관리자 권한이 필요합니다. 승격 재실행할까요?"):
                request_admin_elevation()
            return

        self.append_repair_log(f"\n▶ [{tool_name}] 실행 시작...")
        def _worker():
            tool_func(log_callback=lambda msg: self.after(0, lambda: self.append_repair_log(msg)))
            self.after(0, lambda: self.append_repair_log(f"✔ [{tool_name}] 작업이 종료되었습니다."))
        threading.Thread(target=_worker, daemon=True).start()

    def _do_toggle_fast_startup(self):
        if not is_admin():
            if messagebox.askyesno("관리자 권한 필요", "전원 설정을 변경하려면 관리자 권한이 필요합니다. 승격 재실행할까요?"):
                request_admin_elevation()
            return

        success = self.repair_engine.disable_fast_startup(
            log_callback=lambda msg: self.append_repair_log(msg)
        )
        if success:
            messagebox.showinfo(
                "빠른 시작 켜기 비활성화 완료",
                "Windows의 '빠른 시작 켜기' 기능이 비활성화되었습니다.\n"
                "이제 절전 모드 복귀 시 드라이버 충돌로 인한 꺼짐 현상이 방지됩니다."
            )

    def _do_schedule_memtest(self):
        self.repair_engine.schedule_memory_diagnostic(
            log_callback=lambda msg: self.append_repair_log(msg)
        )

    # ==========================================
    # 보고서 내보내기 액션
    # ==========================================
    def _export_text_report(self):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"PC_Shutdown_Report_{ts}.txt"
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("텍스트 파일", "*.txt"), ("모든 파일", "*.*")]
        )
        if path:
            ReportGenerator.generate_text_report(self.current_analysis, path)
            messagebox.showinfo("저장 완료", f"보고서가 성공적으로 저장되었습니다:\n{path}")

    def _export_html_report(self):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"PC_Shutdown_Report_{ts}.html"
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialfile=default_name,
            filetypes=[("HTML 웹 파일", "*.html"), ("모든 파일", "*.*")]
        )
        if path:
            ReportGenerator.generate_html_report(self.current_analysis, path)
            messagebox.showinfo("저장 완료", f"HTML 보고서가 성공적으로 저장되었습니다:\n{path}")
            os.system(f'start "" "{path}"')

    def _copy_summary_to_clipboard(self):
        self.clipboard_clear()
        content = self.txt_report_preview.get("1.0", "end")
        self.clipboard_append(content)
        messagebox.showinfo("복사 완료", "진단 보고서 내용이 클립보드에 복사되었습니다!\n(Ctrl + V 로 붙여넣기 하세요)")
