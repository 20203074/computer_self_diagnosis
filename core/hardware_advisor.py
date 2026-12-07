# -*- coding: utf-8 -*-
"""
하드웨어 부품 교체 및 점검 가이드 (JSON 외부 데이터 기반).
- 실제 가이드 데이터는 data/hardware_guides.json에서 로드됩니다.
"""

import copy
from typing import Any, Dict, List, Tuple

from core.data_loader import load_hardware_guides
from core.form_factor import classify_form_factor

HARDWARE_GUIDES: Dict[str, Dict[str, Any]] = load_hardware_guides()

_FALLBACK_GUIDE: Dict[str, Any] = {
    "menu_label": "⚡ 파워서플라이 (PSU) 및 전원선",
    "component_name": "하드웨어 기본 점검 가이드",
    "icon": "🔧",
    "urgency": "확인 필요",
    "difficulty": "보통",
    "estimated_time": "15분 ~ 30분",
    "estimated_cost": "점검 후 확인",
    "why_it_happened": "하드웨어 가이드 데이터(data/hardware_guides.json)를 찾을 수 없어 기본 안내를 표시합니다.",
    "pre_check_list": ["전원 케이블 및 본체 내부 부품 체결 상태를 점검해 주세요."],
    "purchase_guide": {"title": "교체 전 확인 사항", "specs": ["정밀 진단 보고서를 참고해 호환 규격을 확인하세요."]},
    "replacement_steps": ["전원 코드를 분리한 뒤 안전하게 점검을 진행하세요."],
}


def resolve_hardware_key(component_key: str) -> str:
    """의심 부품 문자열을 유효한 HARDWARE_GUIDES 키로 정규화합니다."""
    guides = load_hardware_guides()
    if component_key in guides:
        return component_key

    upper = (component_key or "").upper()
    if "GPU" in upper:
        return "GPU"
    if "RAM" in upper:
        return "RAM"
    if "CPU" in upper or "MAINBOARD" in upper or "THERMAL" in upper:
        return "CPU_OR_MAINBOARD"
    if "STORAGE" in upper or "DISK" in upper:
        return "STORAGE"
    return "PSU_OR_POWER"


def get_hardware_advice(component_key: str, form_factor: str = "desktop") -> Dict[str, Any]:
    """의심 부품 가이드를 반환합니다. 노트북이면 데스크톱 분해 절차 대신 노트북 안내를 씁니다."""
    guides = load_hardware_guides()
    resolved = resolve_hardware_key(component_key)
    source = guides.get(resolved) or guides.get("PSU_OR_POWER") or _FALLBACK_GUIDE
    guide = copy.deepcopy(source)
    laptop = guide.pop("laptop", None)
    if form_factor == "laptop" and isinstance(laptop, dict):
        guide.update(laptop)
    return guide


def get_hardware_menu_items(form_factor: str = "desktop") -> List[Tuple[str, str]]:
    """UI 드롭다운용 (component_key, menu_label) 목록을 반환합니다."""
    guides = load_hardware_guides()
    items: List[Tuple[str, str]] = []
    for key, info in guides.items():
        label = info.get("menu_label", info.get("component_name", key))
        if form_factor == "laptop":
            label = (info.get("laptop") or {}).get("menu_label") or label
        items.append((key, label))
    return items


def form_factor_of(system_info: Dict[str, Any]) -> str:
    return classify_form_factor(system_info)
