# -*- coding: utf-8 -*-
"""
4번 탭: 이슈 이력 인포그래픽 대시보드 & 타임라인 뷰.
- 외부 차트 라이브러리 없이 순수 Tkinter Canvas 벡터 차트로
  (1) 최근 14일 날짜별 발생 추이, (2) 시간대별 발생 분포, (3) 원인 유형 비율을 시각화합니다.
"""

import tkinter as tk
from tkinter import messagebox
from typing import Any, Dict, List, Tuple

import customtkinter as ctk

from controller.app_controller import AppController
from controller.theme import CATEGORY_STYLES, COLORS


class HistoryTab:
    def __init__(self, parent, fonts: Dict[str, ctk.CTkFont], controller: AppController):
        self.parent = parent
        self.fonts = fonts
        self.controller = controller
        self._last_summary: Dict[str, Any] = {}
        self._build()

    def _build(self):
        # 상단 헤더 및 로컬 이력 요약 바
        header = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        header.pack(fill="x", padx=10, pady=(10, 6))

        top_row = ctk.CTkFrame(header, fg_color="transparent")
        top_row.pack(fill="x", padx=14, pady=10)

        ctk.CTkLabel(
            top_row,
            text="📊 이슈 발생 이력 인포그래픽 대시보드",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(side="left")

        ctk.CTkButton(
            top_row,
            text="🗑️ 로컬 이력 초기화",
            font=self.fonts["small"],
            width=120,
            height=28,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["danger"],
            command=self._on_clear_history,
        ).pack(side="right")

        self.lbl_meta = ctk.CTkLabel(
            header,
            text="누적 이슈: 0건  |  진단 기록: 0회  |  최근 기록: -",
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
        )
        self.lbl_meta.pack(anchor="w", padx=14, pady=(0, 8))

        # 2단 인포그래픽 차트 영역
        charts_grid = ctk.CTkFrame(self.parent, fg_color="transparent")
        charts_grid.pack(fill="x", padx=10, pady=4)
        charts_grid.columnconfigure(0, weight=3)
        charts_grid.columnconfigure(1, weight=2)

        # 좌측: 최근 14일 날짜별 발생 추이
        left_card = ctk.CTkFrame(charts_grid, fg_color=COLORS["surface"], corner_radius=10)
        left_card.grid(row=0, column=0, padx=(0, 6), sticky="nsew")
        ctk.CTkLabel(
            left_card,
            text="📅 최근 14일 날짜별 발생 추이",
            font=self.fonts["bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=12, pady=(8, 4))
        self.canvas_daily = tk.Canvas(
            left_card,
            height=155,
            bg=COLORS["card"],
            highlightthickness=0,
        )
        self.canvas_daily.pack(fill="x", padx=10, pady=(0, 10))
        self.canvas_daily.bind("<Configure>", lambda _e: self._redraw_charts())

        # 우측: 시간대별 분포 + 원인 유형 비율
        right_card = ctk.CTkFrame(charts_grid, fg_color=COLORS["surface"], corner_radius=10)
        right_card.grid(row=0, column=1, padx=(6, 0), sticky="nsew")
        ctk.CTkLabel(
            right_card,
            text="🕒 시간대별 분포 & 원인 유형 비율",
            font=self.fonts["bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=12, pady=(8, 4))
        self.canvas_breakdown = tk.Canvas(
            right_card,
            height=155,
            bg=COLORS["card"],
            highlightthickness=0,
        )
        self.canvas_breakdown.pack(fill="x", padx=10, pady=(0, 10))
        self.canvas_breakdown.bind("<Configure>", lambda _e: self._redraw_charts())

        # 하단 상세 타임라인
        ctk.CTkLabel(
            self.parent,
            text="📜 누적 비정상 종료 및 블루스크린 상세 타임라인",
            font=self.fonts["bold"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(8, 4))

        self.history_scroll = ctk.CTkScrollableFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        self.history_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 6))

    def _on_clear_history(self):
        if messagebox.askyesno("이력 초기화", "로컬에 누적 저장된 진단 이력 JSON을 초기화할까요?"):
            self.controller.clear_history()
            self.refresh()

    def refresh(self):
        summary = self.controller.get_history_infographic(days=14)
        self._last_summary = summary

        self.lbl_meta.configure(
            text=(
                f"누적 이슈: {summary.get('total_events', 0)}건  |  "
                f"진단 기록: {summary.get('total_snapshots', 0)}회  |  "
                f"최근 기록: {summary.get('last_recorded_at', '-')}  |  "
                f"저장 위치: 로컬 앱 데이터(Git 미추적)"
            )
        )
        self._redraw_charts()
        self._render_timeline(summary.get("events", []))

    def _redraw_charts(self):
        if not self._last_summary:
            return
        self._draw_daily_chart(self._last_summary.get("daily_counts", []))
        self._draw_breakdown_chart(
            self._last_summary.get("period_counts", []),
            self._last_summary.get("category_counts", {}),
        )

    def _draw_daily_chart(self, daily_counts: List[Tuple[str, int]]):
        c = self.canvas_daily
        c.delete("all")
        w = max(c.winfo_width(), 420)
        h = max(c.winfo_height(), 155)

        if not daily_counts:
            c.create_text(w // 2, h // 2, text="표시할 날짜별 데이터가 없습니다.", fill=COLORS["text_muted"], font=("Malgun Gothic", 10))
            return

        pad_l, pad_r, pad_t, pad_b = 26, 14, 22, 28
        chart_w = max(w - pad_l - pad_r, 100)
        chart_h = max(h - pad_t - pad_b, 50)
        max_val = max((cnt for _, cnt in daily_counts), default=0)
        scale_max = max(max_val, 1)

        # 기준선
        c.create_line(pad_l, pad_t + chart_h, pad_l + chart_w, pad_t + chart_h, fill=COLORS["border"])

        n = len(daily_counts)
        slot_w = chart_w / n
        bar_w = max(6, slot_w * 0.58)

        for idx, (label, cnt) in enumerate(daily_counts):
            cx = pad_l + idx * slot_w + slot_w / 2
            bar_h = (cnt / scale_max) * chart_h if cnt > 0 else 2
            x0 = cx - bar_w / 2
            x1 = cx + bar_w / 2
            y1 = pad_t + chart_h
            y0 = y1 - bar_h

            bar_color = COLORS["danger_soft"] if cnt >= 2 else (COLORS["accent"] if cnt == 1 else COLORS["border"])
            c.create_rectangle(x0, y0, x1, y1, fill=bar_color, outline="")

            if cnt > 0:
                c.create_text(cx, y0 - 8, text=str(cnt), fill=COLORS["text_primary"], font=("Malgun Gothic", 8, "bold"))

            if idx % 2 == 0 or idx == n - 1:
                c.create_text(cx, y1 + 12, text=label, fill=COLORS["text_muted"], font=("Malgun Gothic", 8))

    def _draw_breakdown_chart(self, period_counts: List[Tuple[str, int]], category_counts: Dict[str, int]):
        c = self.canvas_breakdown
        c.delete("all")
        w = max(c.winfo_width(), 300)
        h = max(c.winfo_height(), 155)

        # 상단: 시간대별 가로 막대 4개
        max_p = max((cnt for _, cnt in period_counts), default=0) or 1
        y = 14
        bar_left = 104
        bar_max_w = max(w - bar_left - 36, 60)

        for label, cnt in period_counts:
            c.create_text(10, y + 7, text=label, anchor="w", fill=COLORS["text_secondary"], font=("Malgun Gothic", 8))
            bw = (cnt / max_p) * bar_max_w if cnt > 0 else 3
            c.create_rectangle(bar_left, y + 1, bar_left + bar_max_w, y + 13, fill=COLORS["surface"], outline="")
            c.create_rectangle(
                bar_left,
                y + 1,
                bar_left + bw,
                y + 13,
                fill=COLORS["accent"] if cnt > 0 else COLORS["border"],
                outline="",
            )
            c.create_text(bar_left + bar_max_w + 8, y + 7, text=f"{cnt}건", anchor="w", fill=COLORS["text_muted"], font=("Malgun Gothic", 8))
            y += 22

        # 하단: 원인 유형 스택 바
        cat_y = y + 10
        total_cat = sum(category_counts.values())
        c.create_text(10, cat_y, text="원인 유형 비율", anchor="w", fill=COLORS["text_primary"], font=("Malgun Gothic", 8, "bold"))

        bar_y0, bar_y1 = cat_y + 10, cat_y + 24
        full_w = max(w - 20, 100)
        if total_cat == 0:
            c.create_rectangle(10, bar_y0, 10 + full_w, bar_y1, fill=COLORS["surface"], outline="")
            c.create_text(10 + full_w / 2, (bar_y0 + bar_y1) / 2, text="기록된 이슈 없음 (정상)", fill=COLORS["text_muted"], font=("Malgun Gothic", 8))
            return

        cur_x = 10.0
        legend_parts = []
        for cat_key, (cat_name, cat_color) in CATEGORY_STYLES.items():
            cnt = category_counts.get(cat_key, 0)
            if cnt <= 0:
                continue
            seg_w = (cnt / total_cat) * full_w
            c.create_rectangle(cur_x, bar_y0, cur_x + seg_w, bar_y1, fill=cat_color, outline="")
            cur_x += seg_w
            pct = int(round((cnt / total_cat) * 100))
            legend_parts.append(f"{cat_name} {pct}%")

        c.create_text(10, bar_y1 + 12, text="  |  ".join(legend_parts), anchor="w", fill=COLORS["text_secondary"], font=("Malgun Gothic", 8))

    def _render_timeline(self, timeline: list):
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

            weekday = item.get("weekday", "")
            wd_txt = f" ({weekday})" if weekday and weekday != "-" else ""
            ctk.CTkLabel(
                row1,
                text=f"[{idx}] 🕒 {item.get('time')}{wd_txt}",
                font=self.fonts["bold"],
                text_color=COLORS["text_primary"],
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
                ctk.CTkLabel(
                    item_frame,
                    text=f"충돌 원인 드라이버: {item.get('faulting_driver')}",
                    font=self.fonts["small"],
                    text_color=COLORS["warning_text"],
                ).pack(anchor="w", padx=12, pady=1)

            ctk.CTkLabel(
                item_frame,
                text=item.get("summary", ""),
                font=self.fonts["normal"],
                text_color=COLORS["text_muted"],
                wraplength=820,
                justify="left",
            ).pack(anchor="w", padx=12, pady=(2, 8))
