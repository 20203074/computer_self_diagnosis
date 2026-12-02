# -*- coding: utf-8 -*-
"""
외부 JSON 지식 데이터 로더 및 안전한 캐시/경로 관리 모듈.
- 실행 디렉터리(CWD)가 System32 등으로 변경되거나 PyInstaller로 패키징된 환경에서도
  패키지 기준 절대 경로로 data/*.json을 안정적으로 로드합니다.
- 규칙 DB 자동 동기화(core/rules_sync.py)로 검증·저장된 %LOCALAPPDATA%\\PCShutDownDoctor\\rules_cache\\
  파일이 존재하면 우선 사용하고, 없거나 손상된 경우 번들 내장 data/*.json으로 안전 폴백합니다.
- 진단 결과 캐시는 사용자별 고정 로컬 앱 데이터 경로에 원자적으로 저장합니다.
"""

from functools import lru_cache
import hashlib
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


def get_app_data_dir() -> Path:
    """사용자 단위 로컬 앱 데이터 루트(%LOCALAPPDATA%\\PCShutDownDoctor)를 반환합니다."""
    local_app_data = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or str(get_base_dir())
    app_dir = Path(local_app_data) / "PCShutDownDoctor"
    app_dir.mkdir(parents=True, exist_ok=True)
    return app_dir


def get_rules_cache_dir() -> Path:
    """원격 동기화된 규칙 JSON을 저장하는 로컬 캐시 디렉터리를 반환합니다."""
    cache_dir = get_app_data_dir() / "rules_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir


def get_cache_file_path() -> Path:
    """사용자 단위 최근 진단 캐시 파일 경로를 반환합니다."""
    return get_app_data_dir() / "last_analysis_cache.json"


def compute_bytes_sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest().lower()


def compute_file_sha256(path: Path) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        return compute_bytes_sha256(path.read_bytes())
    except OSError:
        return None


def _read_json_dict(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if not path.is_file():
            return None
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) and data else None
    except (OSError, json.JSONDecodeError):
        return None


def _load_json_file(filename: str, cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """원격 동기화 캐시를 우선 로드하고, 없거나 손상되면 내장 data/*.json으로 폴백합니다."""
    target_cache_dir = cache_dir if cache_dir is not None else get_rules_cache_dir()
    cached = _read_json_dict(target_cache_dir / filename)
    if cached is not None:
        return cached
    bundled = _read_json_dict(get_data_dir() / filename)
    return bundled if bundled is not None else {}


@lru_cache(maxsize=1)
def load_bugcheck_database() -> Dict[int, Dict[str, Any]]:
    """bugchecks.json을 로드하여 정수 BugCheck 코드 키 매핑으로 반환합니다."""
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
    """drivers.json을 로드하여 소문자 드라이버 파일명 매핑으로 반환합니다."""
    raw = _load_json_file("drivers.json")
    return {str(k).lower(): v for k, v in raw.items() if isinstance(v, dict)}


@lru_cache(maxsize=1)
def load_hardware_guides() -> Dict[str, Dict[str, Any]]:
    """hardware_guides.json을 로드합니다."""
    return _load_json_file("hardware_guides.json")


@lru_cache(maxsize=1)
def load_driver_policies() -> Dict[str, Any]:
    """driver_policies.json(드라이버 버전 기준 및 공식 제조사 지원 링크)을 로드합니다."""
    return _load_json_file("driver_policies.json")


def reload_databases() -> None:
    """규칙 DB 동기화 직후 메모리 LRU 캐시를 비워 즉시 최신 데이터를 반영합니다."""
    load_bugcheck_database.cache_clear()
    load_known_drivers.cache_clear()
    load_hardware_guides.cache_clear()
    load_driver_policies.cache_clear()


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
