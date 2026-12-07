# -*- coding: utf-8 -*-
"""3번 탭: 하드웨어 부품 점검 및 교체 가이드 뷰."""

from typing import Dict

import customtkinter as ctk

from controller.app_controller import AppController
from controller.theme import COLORS


class HardwareTab:
    def __init__(self, parent, fonts: Dict[str, ctk.CTkFont], controller: AppController):
        self.parent = parent
        self.fonts = fonts
        self.controller = controller
        self._build()

    def _build(self):
        selector_frame = ctk.CTkFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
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
            command=self._on_selection_changed,
        )
        self.hw_menu.pack(side="left", padx=4, pady=12)

        self.hw_scroll = ctk.CTkScrollableFrame(self.parent, fg_color=COLORS["surface"], corner_radius=10)
        self.hw_scroll.pack(fill="both", expand=True, padx=10, pady=6)

        hw_head = ctk.CTkFrame(self.hw_scroll, fg_color=COLORS["card"], corner_radius=8)
        hw_head.pack(fill="x", padx=12, pady=10)

        self.lbl_hw_name = ctk.CTkLabel(hw_head, text="부품 이름", font=self.fonts["title"], text_color=COLORS["accent"])
        self.lbl_hw_name.pack(anchor="w", padx=14, pady=(10, 4))

        self.lbl_hw_badges = ctk.CTkLabel(hw_head, text="", font=self.fonts["small"], text_color=COLORS["text_muted"])
        self.lbl_hw_badges.pack(anchor="w", padx=14, pady=(0, 10))

        self.hw_box_why = self._create_section("❓ 왜 이 부품 때문에 컴퓨터가 꺼졌을까요?")
        self.hw_box_pre = self._create_section("💡 돈 쓰기 전 필수 무료 자가 점검 체크리스트")
        self.hw_box_buy = self._create_section("🛒 어떤 제품/사양으로 교체해야 하나요?")
        self.hw_box_steps = self._create_section("🔧 초보자를 위한 단계별 교체 방법")

        self._wrap_labels = [self.hw_box_why, self.hw_box_pre, self.hw_box_buy, self.hw_box_steps]
        self.hw_scroll.bind("<Configure>", self._on_resize)

    def _on_resize(self, event):
        target_wrap = max(480, event.width - 70)
        for lbl in self._wrap_labels:
            lbl.configure(wraplength=target_wrap)

    def _create_section(self, title: str) -> ctk.CTkLabel:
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

    def _on_selection_changed(self, selected_label: str):
        _, info = self.controller.get_hardware_guide_by_label(selected_label)
        self._apply_guide(info)

    def refresh_menu(self):
        labels = self.controller.get_hardware_dropdown_labels()
        if labels:
            self.hw_menu.configure(values=labels)

    def select_component(self, component_key: str):
        self.refresh_menu()
        _, label, info = self.controller.get_hardware_guide_by_component(component_key)
        self.hw_menu.set(label)
        self._apply_guide(info)

    def show_no_replacement(self):
        """이번 기록이 부품 교체를 가리키지 않으면 데스크톱 파워 안내를 열지 않습니다."""
        self.refresh_menu()
        self._apply_guide(
            {
                "icon": "✓",
                "component_name": "이번 진단에서 바꿀 부품이 없습니다",
                "urgency": "없음",
                "difficulty": "해당 없음",
                "estimated_time": "-",
                "estimated_cost": "-",
                "why_it_happened": "꺼짐 기록이 없거나, 이번 조치가 부품 교체가 아닙니다. 어댑터나 그래픽 카드를 열지 않아도 됩니다.",
                "pre_check_list": ["위쪽 메뉴는 참고용입니다. 진단이 가리키지 않은 부품은 교체 근거가 아닙니다."],
                "purchase_guide": {"specs": ["이번 화면에서는 부품 구매를 안내하지 않습니다."]},
                "replacement_steps": ["나사를 풀거나 슬롯에서 카드를 빼지 않습니다."],
            }
        )

    def _apply_guide(self, info: dict):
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
