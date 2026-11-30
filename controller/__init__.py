# -*- coding: utf-8 -*-
"""UI/UX 통일 관리 및 비즈니스 로직 조율을 담당하는 Controller 패키지."""

from controller.app_controller import AppController
from controller.theme import COLORS, FONTS, TABS, VERDICT_STYLES, CATEGORY_STYLES

__all__ = [
    "AppController",
    "COLORS",
    "FONTS",
    "TABS",
    "VERDICT_STYLES",
    "CATEGORY_STYLES",
]
