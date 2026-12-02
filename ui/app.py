# -*- coding: utf-8 -*-
"""
PC 꺼짐 해결사 (ShutDown Doctor) - 메인 GUI 셸 윈도우
- 디자인 토큰(controller.theme), 중앙 컨트롤러(controller.app_controller),
  탭별 컴포넌트(ui.tabs.*)를 조립하는 경량 컨테이너입니다.
- 시작 시 비차단 백그라운드 규칙 DB 동기화(ETag/SHA-256) 및 정밀 진단을 자동 수행합니다.
"""

from tkinter import messagebox
from typing import Dict

import customtkinter as ctk

from controller.app_controller import AppController
from controller.theme import COLORS, FONTS, TABS
from ui.tabs.diagnosis_tab import DiagnosisTab
from ui.tabs.export_tab import ExportTab
from ui.tabs.hardware_tab import HardwareTab
from ui.tabs.history_tab import HistoryTab
from ui.tabs.repair_tab import RepairTab

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class ShutDownDoctorApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("PC 꺼짐 해결사 (ShutDown Doctor) - 정밀 진단 · SQLite 이력 · 규칙 DB 자동 동기화 · 최소 권한 수리")
        self.geometry("1160x840")
        self.minsize(980, 700)

        self.controller = AppController()
        self.fonts: Dict[str, ctk.CTkFont] = {
            name: ctk.CTkFont(family=fam, size=size, weight=weight)
            for name, (fam, size, weight) in FONTS.items()
        }

        self._build_top_bar()
        self._build_tabs()

        cached = self.controller.get_cached_analysis()
        if cached:
            self._apply_diagnosis_results(cached, from_cache=True)
        self.history_tab.refresh()
        self._refresh_rules_badge()

        # 시작 시 비차단 규칙 DB 동기화 + 정밀 진단 실행
        self.after(120, lambda: self.sync_rules_async(silent=True))
        self.after(200, self.run_diagnosis_async)

    def _build_top_bar(self):
        top_frame = ctk.CTkFrame(self, height=68, corner_radius=0, fg_color=COLORS["top_bar"])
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

        self.lbl_rules_status = ctk.CTkLabel(
            text_box,
            text="규칙 DB 확인 중...  ·  로컬 SQLite 이력  ·  실시간 센서/드라이버 정밀 진단",
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
        )
        self.lbl_rules_status.pack(anchor="w")

        right_box = ctk.CTkFrame(top_frame, fg_color="transparent")
        right_box.pack(side="right", padx=18, pady=10)

        if self.controller.is_admin_mode:
            badge_text, badge_bg, badge_fg = (
                "🛡️ 관리자 권한 실행 중",
                COLORS["success_badge_bg"],
                COLORS["success_badge_fg"],
            )
        else:
            badge_text, badge_bg, badge_fg = (
                "🔒 일반 권한 보안 모드",
                COLORS["secondary"],
                COLORS["text_secondary"],
            )

        ctk.CTkLabel(
            right_box,
            text=badge_text,
            fg_color=badge_bg,
            text_color=badge_fg,
            corner_radius=8,
            padx=10,
            pady=6,
            font=self.fonts["small"],
        ).pack(side="left", padx=4)

        self.btn_sync_rules = ctk.CTkButton(
            right_box,
            text="☁️ 규칙 DB 동기화",
            font=self.fonts["small"],
            width=118,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            command=lambda: self.sync_rules_async(silent=False, force=False),
        )
        self.btn_sync_rules.pack(side="left", padx=4)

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

    def _build_tabs(self):
        self.tabview = ctk.CTkTabview(self, corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=16, pady=(10, 16))

        tab_diag = self.tabview.add(TABS["diagnosis"])
        tab_repair = self.tabview.add(TABS["repair"])
        tab_hw = self.tabview.add(TABS["hardware"])
        tab_history = self.tabview.add(TABS["history"])
        tab_export = self.tabview.add(TABS["export"])

        self.diagnosis_tab = DiagnosisTab(
            tab_diag,
            self.fonts,
            on_go_hardware=lambda: self.tabview.set(TABS["hardware"]),
            on_go_repair=lambda: self.tabview.set(TABS["repair"]),
            on_open_url=self.controller.open_support_url,
            on_toggle_symbols=self.controller.set_online_symbols_enabled,
        )
        self.repair_tab = RepairTab(
            tab_repair,
            self.fonts,
            self.controller,
            schedule_ui=lambda fn: self.after(0, fn),
            on_rescan_needed=self._on_after_repair,
        )
        self.hardware_tab = HardwareTab(tab_hw, self.fonts, self.controller)
        self.history_tab = HistoryTab(tab_history, self.fonts, self.controller)
        self.export_tab = ExportTab(tab_export, self.fonts, self.controller, copy_to_clipboard=self._copy_text)

    def _copy_text(self, text: str):
        self.clipboard_clear()
        self.clipboard_append(text)

    def _refresh_rules_badge(self):
        st = self.controller.get_rules_sync_status()
        ver = st.get("rules_version", "bundled")
        src = st.get("source", "내장 기본 규칙 DB")
        self.lbl_rules_status.configure(
            text=f"규칙 DB: {ver} ({src})  ·  로컬 SQLite 이력  ·  실시간 센서/미니덤프/드라이버 정밀 진단"
        )

    def sync_rules_async(self, silent: bool = False, force: bool = False):
        self.btn_sync_rules.configure(state="disabled", text="동기화 중...")

        def _done(res: dict):
            self.btn_sync_rules.configure(state="normal", text="☁️ 규칙 DB 동기화")
            self._refresh_rules_badge()
            if res.get("updated_files"):
                self.run_diagnosis_async()
            if not silent:
                if res.get("ok"):
                    messagebox.showinfo("규칙 DB 동기화", res.get("message", "동기화가 완료되었습니다."))
                else:
                    messagebox.showwarning("규칙 DB 동기화 안내", res.get("message", "오프라인 상태이므로 내장 규칙을 유지합니다."))

        self.controller.sync_rules_async(
            on_complete=lambda r: self.after(0, lambda: _done(r)),
            force=force,
        )

    def _on_after_repair(self):
        self.history_tab.refresh()
        self.run_diagnosis_async()

    def run_diagnosis_async(self):
        self.btn_rescan.configure(state="disabled", text="진단 중...")
        self.diagnosis_tab.set_scanning_state()
        self.controller.run_diagnosis_async(
            on_complete=lambda data: self.after(0, lambda: self._apply_diagnosis_results(data, from_cache=False))
        )

    def _apply_diagnosis_results(self, data: dict, from_cache: bool = False):
        if not from_cache:
            self.btn_rescan.configure(state="normal", text="🔄 정밀 재진단")

        self.diagnosis_tab.update(data, from_cache=from_cache)
        self.repair_tab.sync_fast_startup_label()
        self.hardware_tab.select_component(data.get("primary_component", "PSU_OR_POWER"))
        self.history_tab.refresh()
        self.export_tab.refresh_preview()
