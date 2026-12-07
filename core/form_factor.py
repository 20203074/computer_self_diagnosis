# -*- coding: utf-8 -*-
"""Win32_ComputerSystem / 섀시 값으로 노트북과 데스크톱을 나눕니다."""

from typing import Any, Dict, Optional

# Win32_SystemEnclosure.ChassisTypes 중 휴대용 계열
_LAPTOP_CHASSIS = {8, 9, 10, 14, 30, 31, 32}


def classify_form_factor(system_info: Optional[Dict[str, Any]]) -> str:
    """'laptop', 'desktop', 'unknown' 중 하나를 반환합니다."""
    info = system_info or {}
    try:
        pc_type = int(info.get("PCSystemType") or 0)
    except (TypeError, ValueError):
        pc_type = 0
    # 2 = Mobile
    if pc_type == 2:
        return "laptop"
    chassis = info.get("ChassisTypes") or []
    if isinstance(chassis, (int, str)):
        chassis = [chassis]
    for item in chassis:
        try:
            if int(item) in _LAPTOP_CHASSIS:
                return "laptop"
        except (TypeError, ValueError):
            continue
    if pc_type in (1, 3, 4):
        return "desktop"
    return "unknown"
