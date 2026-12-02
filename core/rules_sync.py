# -*- coding: utf-8 -*-
"""
규칙 DB 원격 자동 동기화 엔진 (RulesSyncManager).
- .exe 재설치 없이 GitHub Raw JSON(또는 지정 HTTPS 엔드포인트)에서
  bugchecks.json / drivers.json / hardware_guides.json / driver_policies.json의
  ETag(If-None-Match) 및 SHA-256 해시만 비교해 변경된 진단 사전만 자동 갱신합니다.
- 외부 패키지 없이 Python 표준 라이브러리(urllib.request, hashlib, json)만 사용합니다.
- 다운로드한 데이터는 SHA-256 무결성 검증 + 스키마 유효성 검사 통과 후에만
  원자적 쓰기(.tmp -> replace)로 로컬 캐시에 반영하고, 오프라인/오류 시 기존 내장 데이터를 안전하게 유지합니다.
"""

from datetime import datetime
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from core.data_loader import (
    compute_bytes_sha256,
    compute_file_sha256,
    get_data_dir,
    get_rules_cache_dir,
    reload_databases,
)

DEFAULT_RULES_BASE_URL = "https://raw.githubusercontent.com/20203074/computer_self_diagnosis/main/data"
RULE_FILES: Tuple[str, ...] = (
    "bugchecks.json",
    "drivers.json",
    "hardware_guides.json",
    "driver_policies.json",
)


def _validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"규칙 DB 원격 URL은 HTTPS만 허용됩니다: {url}")
    return url.rstrip("/")


def validate_rule_payload(filename: str, data: Any) -> bool:
    """다운로드된 규칙 JSON이 기대하는 최소 스키마를 만족하는지 검증합니다."""
    if not isinstance(data, dict) or not data:
        return False

    if filename == "bugchecks.json":
        valid_entries = 0
        for key, val in data.items():
            if not isinstance(val, dict):
                return False
            try:
                int(key, 16) if isinstance(key, str) and key.lower().startswith("0x") else int(key)
            except (ValueError, TypeError):
                return False
            if "name" in val and "category" in val:
                valid_entries += 1
        return valid_entries >= 5

    if filename == "drivers.json":
        return all(isinstance(v, dict) and "component" in v for v in data.values())

    if filename == "hardware_guides.json":
        return "PSU_OR_POWER" in data and all(
            isinstance(v, dict) and "component_name" in v for v in data.values()
        )

    if filename == "driver_policies.json":
        return isinstance(data.get("vendors"), dict) and isinstance(data.get("age_thresholds_days"), dict)

    return True


class RulesSyncManager:
    def __init__(
        self,
        base_url: Optional[str] = None,
        cache_dir: Optional[Path] = None,
        bundled_dir: Optional[Path] = None,
        timeout_sec: float = 6.0,
        fetcher: Optional[Callable[[str, Dict[str, str], float], Tuple[int, bytes, Dict[str, str]]]] = None,
    ):
        env_url = os.environ.get("SHUTDOWN_DOCTOR_RULES_URL", "").strip()
        raw_url = base_url or env_url or DEFAULT_RULES_BASE_URL
        self.base_url = _validate_https_url(raw_url)
        self.cache_dir = Path(cache_dir) if cache_dir is not None else get_rules_cache_dir()
        self.bundled_dir = Path(bundled_dir) if bundled_dir is not None else get_data_dir()
        self.timeout_sec = timeout_sec
        self._fetcher = fetcher or self._default_http_fetch
        self._meta_path = self.cache_dir / "sync_meta.json"

    @staticmethod
    def _default_http_fetch(
        url: str, headers: Dict[str, str], timeout_sec: float
    ) -> Tuple[int, bytes, Dict[str, str]]:
        req_headers = {"User-Agent": "PCShutDownDoctor-RulesSync/1.0", **headers}
        req = urllib.request.Request(url, headers=req_headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                status = getattr(resp, "status", 200)
                body = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return status, body, resp_headers
        except urllib.error.HTTPError as e:
            resp_headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            return e.code, b"", resp_headers

    def load_meta(self) -> Dict[str, Any]:
        try:
            if self._meta_path.is_file():
                data = json.loads(self._meta_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except (OSError, json.JSONDecodeError):
            pass
        return {
            "manifest_etag": "",
            "rules_version": self._read_bundled_version(),
            "last_synced_at": "",
            "last_checked_at": "",
            "file_etags": {},
            "file_hashes": {},
            "source_url": self.base_url,
        }

    def _save_meta(self, meta: Dict[str, Any]) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        tmp = self._meta_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self._meta_path)

    def _read_bundled_version(self) -> str:
        manifest_path = self.bundled_dir / "manifest.json"
        try:
            if manifest_path.is_file():
                m = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(m, dict) and m.get("rules_version"):
                    return str(m["rules_version"])
        except (OSError, json.JSONDecodeError):
            pass
        return "bundled"

    def _effective_local_hash(self, filename: str) -> Optional[str]:
        cached_file = self.cache_dir / filename
        if cached_file.is_file():
            return compute_file_sha256(cached_file)
        return compute_file_sha256(self.bundled_dir / filename)

    def _atomic_write_bytes(self, filename: str, content: bytes) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        dest = self.cache_dir / filename
        tmp = dest.with_suffix(".tmp")
        tmp.write_bytes(content)
        tmp.replace(dest)

    def get_sync_status(self) -> Dict[str, Any]:
        """현재 적용 중인 규칙 DB 버전, 소스(원격 캐시/내장), 마지막 확인 시각을 반환합니다."""
        meta = self.load_meta()
        cached_files = [f for f in RULE_FILES if (self.cache_dir / f).is_file()]
        return {
            "source": "원격 동기화 캐시" if cached_files else "내장 기본 규칙 DB",
            "rules_version": meta.get("rules_version") or self._read_bundled_version(),
            "last_synced_at": meta.get("last_synced_at") or "-",
            "last_checked_at": meta.get("last_checked_at") or "-",
            "cached_files": cached_files,
            "cache_dir": str(self.cache_dir),
            "base_url": self.base_url,
        }

    def sync(self, force: bool = False) -> Dict[str, Any]:
        """
        원격 manifest.json의 ETag/SHA-256을 우선 확인하고 변경된 규칙 파일만 내려받습니다.
        manifest.json이 없으면(404) 개별 파일의 ETag + SHA-256 비교 모드로 자동 폴백합니다.
        """
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        meta = self.load_meta()
        meta["last_checked_at"] = now_str
        meta["source_url"] = self.base_url

        updated_files: List[str] = []
        skipped_files: List[str] = []
        errors: List[str] = []

        # 1) manifest.json ETag 기반 빠른 버전 확인
        manifest_headers: Dict[str, str] = {}
        if not force and meta.get("manifest_etag"):
            manifest_headers["If-None-Match"] = str(meta["manifest_etag"])

        manifest_url = f"{self.base_url}/manifest.json"
        try:
            m_status, m_body, m_resp_headers = self._fetcher(manifest_url, manifest_headers, self.timeout_sec)
        except Exception as e:
            return {
                "ok": False,
                "status": "offline",
                "message": f"네트워크 연결 불가(오프라인 내장 규칙 유지): {e}",
                "updated_files": [],
                "rules_version": meta.get("rules_version", "bundled"),
            }

        if m_status == 304 and not force:
            self._save_meta(meta)
            return {
                "ok": True,
                "status": "up_to_date",
                "message": f"최신 규칙 DB 상태입니다 (버전 {meta.get('rules_version', 'bundled')}, 304 Not Modified).",
                "updated_files": [],
                "rules_version": meta.get("rules_version", "bundled"),
            }

        expected_hashes: Dict[str, str] = {}
        manifest_version = meta.get("rules_version", "bundled")
        if m_status == 200 and m_body:
            try:
                manifest = json.loads(m_body.decode("utf-8"))
                if isinstance(manifest, dict) and isinstance(manifest.get("files"), dict):
                    manifest_version = str(manifest.get("rules_version") or manifest_version)
                    for fname, fmeta in manifest["files"].items():
                        if isinstance(fmeta, dict) and fmeta.get("sha256"):
                            expected_hashes[fname] = str(fmeta["sha256"]).lower()
                        elif isinstance(fmeta, str):
                            expected_hashes[fname] = fmeta.lower()
                    if m_resp_headers.get("etag"):
                        meta["manifest_etag"] = m_resp_headers["etag"]
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                errors.append(f"manifest.json 파싱 실패: {e}")

        # 2) 변경된 파일만 선택 다운로드 + SHA-256 & 스키마 검증
        file_etags = dict(meta.get("file_etags") or {})
        file_hashes = dict(meta.get("file_hashes") or {})

        for fname in RULE_FILES:
            local_hash = self._effective_local_hash(fname)
            expected_hash = expected_hashes.get(fname)

            if not force and expected_hash and local_hash == expected_hash:
                skipped_files.append(fname)
                file_hashes[fname] = local_hash
                continue

            req_headers: Dict[str, str] = {}
            if not force and not expected_hash and file_etags.get(fname):
                req_headers["If-None-Match"] = str(file_etags[fname])

            file_url = f"{self.base_url}/{fname}"
            try:
                status, body, resp_headers = self._fetcher(file_url, req_headers, self.timeout_sec)
            except Exception as e:
                errors.append(f"{fname} 요청 실패: {e}")
                continue

            if status == 304:
                skipped_files.append(fname)
                continue
            if status != 200 or not body:
                errors.append(f"{fname} HTTP {status}")
                continue

            actual_hash = compute_bytes_sha256(body)
            if expected_hash and actual_hash != expected_hash:
                errors.append(f"{fname} SHA-256 불일치(무결성 검증 차단)")
                continue

            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                errors.append(f"{fname} JSON 파싱 오류: {e}")
                continue

            if not validate_rule_payload(fname, parsed):
                errors.append(f"{fname} 스키마 검증 실패(반영 차단)")
                continue

            if not force and local_hash == actual_hash:
                skipped_files.append(fname)
            else:
                self._atomic_write_bytes(fname, body)
                updated_files.append(fname)

            file_hashes[fname] = actual_hash
            if resp_headers.get("etag"):
                file_etags[fname] = resp_headers["etag"]

        meta["file_etags"] = file_etags
        meta["file_hashes"] = file_hashes
        meta["rules_version"] = manifest_version
        if updated_files:
            meta["last_synced_at"] = now_str
            reload_databases()
        self._save_meta(meta)

        if errors and not updated_files and not skipped_files:
            return {
                "ok": False,
                "status": "error",
                "message": f"규칙 DB 동기화 실패(기존 규칙 유지): {'; '.join(errors[:2])}",
                "updated_files": [],
                "errors": errors,
                "rules_version": manifest_version,
            }

        if updated_files:
            msg = f"규칙 DB {len(updated_files)}개 파일 최신 갱신 완료 ({', '.join(updated_files)} · 버전 {manifest_version})"
            status_code = "updated"
        else:
            msg = f"모든 규칙 DB가 이미 최신 상태입니다 (버전 {manifest_version})."
            status_code = "up_to_date"

        return {
            "ok": True,
            "status": status_code,
            "message": msg,
            "updated_files": updated_files,
            "skipped_files": skipped_files,
            "errors": errors,
            "rules_version": manifest_version,
        }
