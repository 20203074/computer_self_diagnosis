# -*- coding: utf-8 -*-
"""2번 탭: 최소 권한 기반 소프트웨어 자동 수리 뷰."""

from tkinter import messagebox
from typing import Callable, Dict, List

import customtkinter as ctk

from controller.app_controller import AppController
from controller.theme import COLORS
from ui.tabs import append_readonly_text, set_readonly_text


class RepairTab:
    def __init__(
        self,
        parent,
        fonts: Dict[str, ctk.CTkFont],
        controller: AppController,
        schedule_ui: Callable[[Callable[[], None]], None],
        on_rescan_needed: Callable[[], None],
    ):
        self.parent = parent
        self.fonts = fonts
        self.controller = controller
        self.schedule_ui = schedule_ui
        self.on_rescan_needed = on_rescan_needed
        self._repair_buttons: List[ctk.CTkButton] = []
        self._full_button_enabled = False
        self._build()

    def _build(self):
        banner = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        banner.pack(fill="x", padx=10, pady=(10, 8))

        ctk.CTkLabel(
            banner,
            text="⚡ 최소 권한 기반 소프트웨어 수리 센터",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(12, 4))

        ctk.CTkLabel(
            banner,
            text="수리 실행 전 실행될 시스템 명령을 미리 안내하며, 승인한 단일 작업만 단발성 관리자 워커로 실행합니다.",
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=16, pady=(0, 12))

        action_box = ctk.CTkFrame(
            self.parent,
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
            text="통합 시스템 수리 (이번 꺼짐과 연결되지 않음)",
            font=self.fonts["header"],
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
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

        tools_frame = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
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
            (0, 2, "DISM 이미지 정밀 복구 실행", "dism"),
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

        ctk.CTkButton(
            grid,
            text="Windows 메모리 진단 도구 예약",
            font=self.fonts["small"],
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            command=self._do_schedule_memtest,
        ).grid(row=1, column=1, padx=4, pady=4, sticky="ew")

        log_frame = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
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

    def sync_recommendation(self, data: dict):
        """진단이 가리키는 조치만 강조합니다. 기록이 없으면 통합 수리를 추천하지 않습니다."""
        action = (data or {}).get("recommended_action") or {}
        kind = action.get("kind") or "none"
        task_id = action.get("task_id") or "full_repair"
        if kind == "system_file_check":
            self._full_button_enabled = True
            self.btn_full_repair.configure(
                state="normal",
                text="이번 조치: 시스템 파일 검사 (SFC)",
                fg_color=COLORS["action_blue"],
                hover_color=COLORS["action_blue_hover"],
                command=lambda: self._trigger_repair_task(task_id),
            )
        elif kind == "memory_diagnostic":
            self._full_button_enabled = True
            self.btn_full_repair.configure(
                state="normal",
                text="이번 조치: Windows 메모리 진단",
                fg_color=COLORS["action_blue"],
                hover_color=COLORS["action_blue_hover"],
                command=self._do_schedule_memtest,
            )
        else:
            self._full_button_enabled = False
            label = (
                "꺼짐 기록이 없어 통합 수리를 권하지 않습니다"
                if kind == "none"
                else "이번 기록의 조치는 통합 수리가 아닙니다"
            )
            self.btn_full_repair.configure(
                state="disabled",
                text=label,
                fg_color=COLORS["secondary"],
                hover_color=COLORS["secondary_hover"],
                command=lambda: self._trigger_repair_task("full_repair"),
            )

    def sync_fast_startup_label(self):
        if self.controller.is_fast_startup_enabled():
            self.btn_fast_toggle.configure(text="빠른 시작 켜기 끄기 (현재: 켜짐)")
        else:
            self.btn_fast_toggle.configure(text="빠른 시작 켜기 원복 (현재: 꺼짐)")

    def _set_controls_enabled(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        for btn in self._repair_buttons:
            btn.configure(state=state)
        if enabled and not self._full_button_enabled:
            self.btn_full_repair.configure(state="disabled")
        self.btn_cancel_repair.configure(state="disabled" if enabled else "normal")

    def _trigger_repair_task(self, task_id: str):
        if self.controller.is_repair_busy:
            messagebox.showwarning("작업 진행 중", "현재 다른 수리 작업이 실행 중입니다. 완료 후 시도해 주세요.")
            return

        preview = self.controller.get_elevation_preview(task_id)
        if not messagebox.askyesno("수리 명령 실행 확인", f"{preview}\n\n이 작업을 실행하시겠습니까?"):
            return

        self._set_controls_enabled(False)
        if task_id == "full_repair":
            set_readonly_text(self.txt_repair_log, "")

        def _on_done(success: bool):
            if getattr(self.controller, "closing_for_shutdown", False):
                return
            self._set_controls_enabled(True)
            if success:
                self.on_rescan_needed()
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
            log_callback=lambda msg: self.schedule_ui(lambda m=msg: append_readonly_text(self.txt_repair_log, m)),
            progress_callback=lambda r, s: self.schedule_ui(
                lambda ratio=r, status=s: (
                    self.repair_progress.set(ratio),
                    self.lbl_progress_status.configure(text=status),
                )
            ),
            done_callback=lambda ok: self.schedule_ui(lambda res=ok: _on_done(res)),
        )
        if not started:
            self._set_controls_enabled(True)

    def _cancel_repair(self):
        self.controller.cancel_repair()
        self.btn_cancel_repair.configure(state="disabled")

    def _do_toggle_fast_startup(self):
        self._trigger_repair_task(self.controller.get_fast_startup_task_id())

    def _do_schedule_memtest(self):
        self.controller.schedule_memory_diagnostic(
            log_callback=lambda msg: append_readonly_text(self.txt_repair_log, msg)
        )
