# -*- coding: utf-8 -*-
"""
외부 JSON 지식 데이터 로더 및 안전한 캐시/경로 관리 모듈.
- 실행 디렉터리(CWD)가 System32 등으로 변경되거나 PyInstaller로 패키징된 환경에서도
  패키지 기준 절대 경로로 data/*.json을 안정적으로 로드합니다.
- 진단 결과 캐시는 사용자별 고정 로컬 앱 데이터 경로에 저장/정리하여
  권한 승격 재실행 시 이전 캐시가 유실되거나 임시 파일이 누적되는 문제를 방지합니다.
"""

from functools import lru_cache
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, Optional


def get_base_dir() -> Path:
    """프로젝트 루트(또는 PyInstaller 번들 루트) 절대 경로를 반환합니다."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    return get_base_dir() / "data"


def get_cache_file_path() -> Path:
    """사용자 단위 로컬 캐시 파일 경로를 반환합니다."""
    local_app_data = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or str(get_base_dir())
    cache_dir = Path(local_app_data) / "PCShutDownDoctor"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir / "last_analysis_cache.json"


def _load_json_file(filename: str) -> Dict[str, Any]:
    path = get_data_dir() / filename
    if not path.is_file():
        return {}
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


@lru_cache(maxsize=1)
def load_bugcheck_database() -> Dict[int, Dict[str, Any]]:
    """data/bugchecks.json을 로드하여 정수 BugCheck 코드 키 매핑으로 반환합니다."""
    raw = _load_json_file("bugchecks.json")
    parsed: Dict[int, Dict[str, Any]] = {}
    for key, value in raw.items():
        try:
            code = int(key, 16) if isinstance(key, str) and key.lower().startswith("0x") else int(key)
            if isinstance(value, dict):
                parsed[code] = value
        except (ValueError, TypeError):
            continue
    return parsed


@lru_cache(maxsize=1)
def load_known_drivers() -> Dict[str, Dict[str, Any]]:
    """data/drivers.json을 로드하여 소문자 드라이버 파일명 매핑으로 반환합니다."""
    raw = _load_json_file("drivers.json")
    return {str(k).lower(): v for k, v in raw.items() if isinstance(v, dict)}


@lru_cache(maxsize=1)
def load_hardware_guides() -> Dict[str, Dict[str, Any]]:
    """data/hardware_guides.json을 로드합니다."""
    return _load_json_file("hardware_guides.json")


def save_analysis_cache(analysis: Dict[str, Any]) -> Optional[Path]:
    """최근 진단 결과를 JSON으로 직렬화해 저장합니다(원자적 교체로 손상 방지)."""
    try:
        cache_path = get_cache_file_path()
        tmp_path = cache_path.with_suffix(".tmp")
        with tmp_path.open("w", encoding="utf-8") as f:
            json.dump(analysis, f, ensure_ascii=False, indent=2)
        tmp_path.replace(cache_path)
        return cache_path
    except OSError:
        return None


def load_analysis_cache() -> Optional[Dict[str, Any]]:
    """저장된 최근 진단 캐시가 있으면 로드합니다."""
    try:
        cache_path = get_cache_file_path()
        if not cache_path.is_file():
            return None
        with cache_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def clear_analysis_cache() -> None:
    """저장된 진단 캐시 파일을 삭제합니다."""
    try:
        cache_path = get_cache_file_path()
        if cache_path.is_file():
            cache_path.unlink()
    except OSError:
        pass
