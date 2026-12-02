# -*- coding: utf-8 -*-
"""UI 탭 컴포넌트 패키지 및 공용 텍스트박스 헬퍼."""

import customtkinter as ctk


def set_readonly_text(textbox: ctk.CTkTextbox, content: str) -> None:
    textbox.configure(state="normal")
    textbox.delete("1.0", "end")
    textbox.insert("end", content)
    textbox.configure(state="disabled")


def append_readonly_text(textbox: ctk.CTkTextbox, line: str) -> None:
    textbox.configure(state="normal")
    textbox.insert("end", line + "\n")
    textbox.see("end")
    textbox.configure(state="disabled")
