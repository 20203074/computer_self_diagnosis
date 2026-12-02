# -*- coding: utf-8 -*-
"""
4번 탭: 로컬 SQLite 기반 이슈 이력 인포그래픽 대시보드, 기간/유형 필터 & 수리 전/후 비교 뷰.
- 외부 차트 라이브러리 없이 순수 Tkinter Canvas 벡터 차트로
  (1) 기간별 날짜 추이, (2) 시간대별 발생 분포, (3) 원인 유형 비율을 시각화합니다.
- SQLite 쿼리 기반 기간 필터(7일/14일/30일/전체) 및 원인 유형 필터를 지원합니다.
- 소프트웨어 수리 전/후 7일간 크래시 빈도 변화를 자동 비교해 표시합니다.
"""

import tkinter as tk
from tkinter import messagebox
from typing import Any, Dict, List, Optional, Tuple

import customtkinter as ctk

from controller.app_controller import AppController
from controller.theme import CATEGORY_STYLES, COLORS

PERIOD_OPTIONS: Dict[str, int] = {
    "최근 7일": 7,
    "최근 14일": 14,
    "최근 30일": 30,
    "전체 기간": 0,
}

CATEGORY_FILTER_OPTIONS: Dict[str, Optional[str]] = {
    "전체 유형": None,
    "하드웨어": "HARDWARE",
    "소프트웨어": "SOFTWARE",
    "복합": "COMPLEX",
    "사용자 강제종료": "USER_ACTION",
}


class HistoryTab:
    def __init__(self, parent, fonts: Dict[str, ctk.CTkFont], controller: AppController):
        self.parent = parent
        self.fonts = fonts
        self.controller = controller
        self._last_summary: Dict[str, Any] = {}
        self._selected_days: int = 14
        self._selected_category: Optional[str] = None
        self._build()

    def _build(self):
        # 상단 헤더 및 필터 컨트롤 바
        header = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        header.pack(fill="x", padx=10, pady=(10, 6))

        top_row = ctk.CTkFrame(header, fg_color="transparent")
        top_row.pack(fill="x", padx=14, pady=(10, 4))

        ctk.CTkLabel(
            top_row,
            text="📊 이슈 발생 이력 대시보드 (SQLite)",
            font=self.fonts["header"],
            text_color=COLORS["accent"],
        ).pack(side="left")

        ctk.CTkButton(
            top_row,
            text="🗑️ 이력 초기화",
            font=self.fonts["small"],
            width=105,
            height=28,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["danger"],
            command=self._on_clear_history,
        ).pack(side="right", padx=(6, 0))

        self.cat_filter_menu = ctk.CTkOptionMenu(
            top_row,
            values=list(CATEGORY_FILTER_OPTIONS.keys()),
            font=self.fonts["small"],
            width=125,
            height=28,
            command=self._on_filter_changed,
        )
        self.cat_filter_menu.set("전체 유형")
        self.cat_filter_menu.pack(side="right", padx=4)

        self.period_filter_menu = ctk.CTkOptionMenu(
            top_row,
            values=list(PERIOD_OPTIONS.keys()),
            font=self.fonts["small"],
            width=110,
            height=28,
            command=self._on_filter_changed,
        )
        self.period_filter_menu.set("최근 14일")
        self.period_filter_menu.pack(side="right", padx=4)

        self.lbl_meta = ctk.CTkLabel(
            header,
            text="필터 이슈: 0건  |  진단 기록: 0회  |  수리 기록: 0회  |  저장소: 로컬 SQLite DB",
            font=self.fonts["small"],
            text_color=COLORS["text_muted"],
        )
        self.lbl_meta.pack(anchor="w", padx=14, pady=(0, 6))

        # 수리 전/후 크래시 빈도 비교 배너
        comp_card = ctk.CTkFrame(
            header,
            fg_color=COLORS["card"],
            corner_radius=8,
            border_width=1,
            border_color=COLORS["border"],
        )
        comp_card.pack(fill="x", padx=14, pady=(0, 10))

        self.lbl_repair_comparison = ctk.CTkLabel(
            comp_card,
            text="⚖️ 수리 전/후 비교: 아직 완료된 소프트웨어 수리 기록이 없습니다.",
            font=self.fonts["small"],
            text_color=COLORS["text_secondary"],
            justify="left",
        )
        self.lbl_repair_comparison.pack(anchor="w", padx=12, pady=7)

        # 2단 인포그래픽 차트 영역
        charts_grid = ctk.CTkFrame(self.parent, fg_color="transparent")
        charts_grid.pack(fill="x", padx=10, pady=4)
        charts_grid.columnconfigure(0, weight=3)
        charts_grid.columnconfigure(1, weight=2)

        # 좌측: 날짜별 발생 추이
        left_card = ctk.CTkFrame(charts_grid, fg_color=COLORS["surface"], corner_radius=10)
        left_card.grid(row=0, column=0, padx=(0, 6), sticky="nsew")
        self.lbl_daily_title = ctk.CTkLabel(
            left_card,
            text="📅 최근 14일 날짜별 발생 추이",
            font=self.fonts["bold"],
            text_color=COLORS["text_primary"],
        )
        self.lbl_daily_title.pack(anchor="w", padx=12, pady=(8, 4))
        self.canvas_daily = tk.Canvas(
            left_card,
            height=150,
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
            height=150,
            bg=COLORS["card"],
            highlightthickness=0,
        )
        self.canvas_breakdown.pack(fill="x", padx=10, pady=(0, 10))
        self.canvas_breakdown.bind("<Configure>", lambda _e: self._redraw_charts())

        # 하단 상세 타임라인
        ctk.CTkLabel(
            self.parent,
            text="📜 필터링된 비정상 종료 및 블루스크린 상세 타임라인",
            font=self.fonts["bold"],
            text_color=COLORS["accent"],
        ).pack(anchor="w", padx=16, pady=(6, 4))

        self.history_scroll = ctk.CTkScrollableFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        self.history_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 6))

    def _on_filter_changed(self, _value=None):
        self._selected_days = PERIOD_OPTIONS.get(self.period_filter_menu.get(), 14)
        self._selected_category = CATEGORY_FILTER_OPTIONS.get(self.cat_filter_menu.get(), None)
        self.refresh()

    def _on_clear_history(self):
        if messagebox.askyesno("이력 초기화", "로컬 SQLite DB에 누적 저장된 진단·수리 이력을 모두 초기화할까요?"):
            self.controller.clear_history()
            self.refresh()

    def refresh(self):
        summary = self.controller.get_history_infographic(
            days=self._selected_days,
            category=self._selected_category,
        )
        self._last_summary = summary

        period_lbl = self.period_filter_menu.get()
        self.lbl_daily_title.configure(
            text=f"📅 {period_lbl} 날짜별 발생 추이" if self._selected_days > 0 else "📅 최근 14일 날짜별 추이 (전체 필터 적용)"
        )

        self.lbl_meta.configure(
            text=(
                f"조회 이슈: {summary.get('total_events', 0)}건 (전체 {summary.get('total_all_events', 0)}건)  |  "
                f"진단 기록: {summary.get('total_snapshots', 0)}회  |  "
                f"수리 이력: {summary.get('total_repairs', 0)}회  |  "
                f"최근 기록: {summary.get('last_recorded_at', '-')}  |  SQLite(Git 미추적)"
            )
        )

        comp = summary.get("repair_comparison") or {}
        trend = comp.get("trend")
        comp_color = (
            COLORS["success_badge_fg"] if trend in ("IMPROVED", "STABLE")
            else COLORS["danger_soft"] if trend == "WORSENED"
            else COLORS["warning_text"] if trend == "UNCHANGED"
            else COLORS["text_muted"]
        )
        self.lbl_repair_comparison.configure(
            text=f"⚖️ 수리 전/후 7일 비교: {comp.get('summary_text', '비교 데이터 없음')}",
            text_color=comp_color,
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
        h = max(c.winfo_height(), 150)

        if not daily_counts:
            c.create_text(w // 2, h // 2, text="표시할 날짜별 데이터가 없습니다.", fill=COLORS["text_muted"], font=("Malgun Gothic", 10))
            return

        pad_l, pad_r, pad_t, pad_b = 26, 14, 22, 28
        chart_w = max(w - pad_l - pad_r, 100)
        chart_h = max(h - pad_t - pad_b, 50)
        max_val = max((cnt for _, cnt in daily_counts), default=0)
        scale_max = max(max_val, 1)

        c.create_line(pad_l, pad_t + chart_h, pad_l + chart_w, pad_t + chart_h, fill=COLORS["border"])

        n = len(daily_counts)
        slot_w = chart_w / n
        bar_w = max(4, slot_w * 0.58)
        label_step = 1 if n <= 7 else (2 if n <= 16 else 4)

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

            if idx % label_step == 0 or idx == n - 1:
                c.create_text(cx, y1 + 12, text=label, fill=COLORS["text_muted"], font=("Malgun Gothic", 8))

    def _draw_breakdown_chart(self, period_counts: List[Tuple[str, int]], category_counts: Dict[str, int]):
        c = self.canvas_breakdown
        c.delete("all")
        w = max(c.winfo_width(), 300)

        max_p = max((cnt for _, cnt in period_counts), default=0) or 1
        y = 12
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
            y += 21

        cat_y = y + 8
        total_cat = sum(category_counts.values())
        c.create_text(10, cat_y, text="원인 유형 비율", anchor="w", fill=COLORS["text_primary"], font=("Malgun Gothic", 8, "bold"))

        bar_y0, bar_y1 = cat_y + 10, cat_y + 24
        full_w = max(w - 20, 100)
        if total_cat == 0:
            c.create_rectangle(10, bar_y0, 10 + full_w, bar_y1, fill=COLORS["surface"], outline="")
            c.create_text(10 + full_w / 2, (bar_y0 + bar_y1) / 2, text="필터 조건에 해당하는 이슈 없음", fill=COLORS["text_muted"], font=("Malgun Gothic", 8))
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
                text="선택한 기간·유형 조건에 해당하는 비정상 종료 이벤트가 없습니다.",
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
                wraplength=880,
                justify="left",
            ).pack(anchor="w", padx=12, pady=(2, 8))
