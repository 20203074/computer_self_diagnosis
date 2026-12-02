# -*- coding: utf-8 -*-
"""5번 탭: 보고서 내보내기 및 미리보기 뷰."""

from datetime import datetime
from tkinter import filedialog, messagebox
from typing import Callable, Dict

import customtkinter as ctk

from controller.app_controller import AppController
from controller.theme import COLORS
from ui.tabs import set_readonly_text


class ExportTab:
    def __init__(
        self,
        parent,
        fonts: Dict[str, ctk.CTkFont],
        controller: AppController,
        copy_to_clipboard: Callable[[str], None],
    ):
        self.parent = parent
        self.fonts = fonts
        self.controller = controller
        self.copy_to_clipboard = copy_to_clipboard
        self._build()

    def _build(self):
        panel = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        panel.pack(fill="both", expand=True, padx=10, pady=10)

        ctk.CTkLabel(
            panel,
            text="📑 전문가 및 커뮤니티 공유용 진단 보고서",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=20, pady=(16, 6))

        ctk.CTkLabel(
            panel,
            text="AS 센터 방문 전 기사님께 제출하거나, 커뮤니티 질문 글에 첨부할 수 있는 진단 보고서(시스템 사양 포함)입니다.",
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
            command=self._export_text,
        ).pack(side="left", padx=(0, 12))

        ctk.CTkButton(
            btn_box,
            text="🌐 웹 브라우저용 HTML 보고서 저장 (.html)",
            font=self.fonts["bold"],
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            height=40,
            command=self._export_html,
        ).pack(side="left", padx=(0, 12))

        ctk.CTkButton(
            btn_box,
            text="📋 클립보드에 요약 복사",
            font=self.fonts["bold"],
            fg_color=COLORS["neutral"],
            hover_color=COLORS["neutral_hover"],
            height=40,
            command=self._copy_summary,
        ).pack(side="left")

        ctk.CTkLabel(
            panel,
            text="보고서 내용 미리보기 (읽기 전용):",
            font=self.fonts["bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=20, pady=(16, 4))

        self.txt_preview = ctk.CTkTextbox(
            panel,
            fg_color=COLORS["console_bg"],
            text_color=COLORS["text_secondary"],
            font=self.fonts["mono"],
            corner_radius=8,
            wrap="word",
            state="disabled",
        )
        self.txt_preview.pack(fill="both", expand=True, padx=20, pady=(0, 20))

    def refresh_preview(self):
        set_readonly_text(self.txt_preview, self.controller.build_preview_text())

    def _export_text(self):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=f"PC_Shutdown_Report_{ts}.txt",
            filetypes=[("텍스트 파일", "*.txt"), ("모든 파일", "*.*")],
        )
        if path:
            self.controller.export_text_report(path)
            messagebox.showinfo("저장 완료", f"보고서가 성공적으로 저장되었습니다:\n{path}")

    def _export_html(self):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialfile=f"PC_Shutdown_Report_{ts}.html",
            filetypes=[("HTML 웹 파일", "*.html"), ("모든 파일", "*.*")],
        )
        if path:
            self.controller.export_html_report(path, open_in_browser=True)
            messagebox.showinfo("저장 완료", f"HTML 보고서가 성공적으로 저장되었습니다:\n{path}")

    def _copy_summary(self):
        self.copy_to_clipboard(self.controller.build_preview_text())
        messagebox.showinfo("복사 완료", "진단 보고서 내용이 클립보드에 복사되었습니다!\n(Ctrl + V 로 붙여넣기 하세요)")
