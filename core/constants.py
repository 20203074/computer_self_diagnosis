# -*- coding: utf-8 -*-
"""
시스템 종료/블루스크린 코드 및 충돌 드라이버 사전 (JSON 외부 데이터 기반).
- 실제 데이터는 data/bugchecks.json, data/drivers.json에서 로드됩니다.
"""

from typing import Any, Dict
from core.data_loader import load_bugcheck_database, load_known_drivers

BUGCHECK_DATABASE: Dict[int, Dict[str, Any]] = load_bugcheck_database()
KNOWN_DRIVERS: Dict[str, Dict[str, Any]] = load_known_drivers()
