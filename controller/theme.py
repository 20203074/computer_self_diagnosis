# -*- coding: utf-8 -*-
"""
UI/UX 디자인 토큰 중앙 관리 모듈 (Theme & Design System).
- 색상, 폰트, 탭 명칭, 상태 배지 스타일을 한곳에서 통일 관리합니다.
"""

from typing import Dict, Tuple


COLORS: Dict[str, str] = {
    "top_bar": "#182234",
    "surface": "#1e293b",
    "card": "#0f172a",
    "border": "#334155",
    "console_bg": "#090d16",
    "console_fg": "#10b981",
    "primary": "#0284c7",
    "primary_hover": "#0369a1",
    "accent": "#38bdf8",
    "action_blue": "#2563eb",
    "action_blue_hover": "#1d4ed8",
    "success": "#059669",
    "success_hover": "#047857",
    "success_badge_bg": "#065f46",
    "success_badge_fg": "#34d399",
    "warning": "#d97706",
    "warning_dark": "#b45309",
    "warning_text": "#fbbf24",
    "danger": "#dc2626",
    "danger_hover": "#b91c1c",
    "danger_soft": "#ef4444",
    "secondary": "#334155",
    "secondary_hover": "#475569",
    "neutral": "#475569",
    "neutral_hover": "#64748b",
    "text_primary": "#f8fafc",
    "text_body": "#e2e8f0",
    "text_secondary": "#cbd5e1",
    "text_muted": "#94a3b8",
    "white": "#ffffff",
}

FONTS: Dict[str, Tuple[str, int, str]] = {
    "title": ("Malgun Gothic", 18, "bold"),
    "header": ("Malgun Gothic", 15, "bold"),
    "bold": ("Malgun Gothic", 13, "bold"),
    "normal": ("Malgun Gothic", 12, "normal"),
    "small": ("Malgun Gothic", 11, "normal"),
    "stat": ("Malgun Gothic", 22, "bold"),
    "mono": ("Consolas", 11, "normal"),
}

TABS: Dict[str, str] = {
    "diagnosis": "🔍 정밀 진단 결과",
    "repair": "🛠️ 소프트웨어 자동 수리",
    "hardware": "🛒 하드웨어 교체 가이드",
    "history": "📋 꺼짐 이력 타임라인",
    "export": "💾 보고서 내보내기",
}

VERDICT_STYLES: Dict[str, Tuple[str, str]] = {
    "HARDWARE": ("🔴 하드웨어 결함 의심 (신뢰도: {conf})", "#b91c1c"),
    "SOFTWARE": ("🟡 소프트웨어/드라이버 오류 (신뢰도: {conf})", "#2563eb"),
    "USER_ACTION": ("⚪ 사용자 전원 버튼 강제 종료 감지", "#475569"),
    "HEALTHY": ("🟢 비정상 종료 이력 없음 (정상)", "#059669"),
    "NOTICE": ("참고 항목만 있음 (고장 기록 없음)", "#475569"),
    "COMPLEX": ("🟠 복합 요인 (신뢰도: {conf})", "#d97706"),
}

CATEGORY_STYLES: Dict[str, Tuple[str, str]] = {
    "HARDWARE": ("하드웨어", "#ef4444"),
    "SOFTWARE": ("소프트웨어", "#3b82f6"),
    "USER_ACTION": ("사용자 강제종료", "#64748b"),
    "COMPLEX": ("복합", "#f59e0b"),
}
