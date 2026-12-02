# -*- coding: utf-8 -*-
"""
Windows 커널 미니덤프(.dmp) 구조적 헤더 파싱 및 CDB/WinDbg 심층 스택 트레이스 분석 모듈.
- 기존 단순 문자열 스캔의 치명적 오탐(로드된 모든 드라이버 목록인 PsLoadedModuleList에서
  첫 번째 드라이버를 원인으로 잘못 지목하는 문제)을 제거했습니다.
- 1단계(순수 Python, 의존성 없음): PAGEDU64 / PAGEDUMP 바이너리 DUMP_HEADER를 struct로 직접 파싱해
  정확한 BugCheckCode, BugCheckParameter1~4, OS 빌드 번호, 프로세서 수, 덤프 유형을 추출합니다.
- 2단계(선택 심층 분석): Windows Debugging Tools(cdb.exe)가 설치된 환경이면
  `!analyze -v; kP 12; q`를 안전하게(shell=False) 실행해 실제 원인 모듈(IMAGE_NAME/MODULE_NAME),
  FAILURE_BUCKET_ID, PROCESS_NAME, 스택 트레이스 프레임을 추출합니다.
"""

import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from typing import Any, Dict, List, Optional

from core.data_loader import get_app_data_dir

DUMP_TYPE_NAMES: Dict[int, str] = {
    1: "Full Memory Dump",
    2: "Kernel Summary Dump",
    3: "Header Only",
    4: "Small Memory Dump (Minidump)",
    5: "Bitmap Dump",
    6: "Automatic Memory Dump",
}


def _hidden_startupinfo():
    if not hasattr(subprocess, "STARTUPINFO"):
        return None
    info = subprocess.STARTUPINFO()
    info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 0
    return info


class MinidumpAnalyzer:
    @staticmethod
    def parse_minidump_header(dmp_path: str) -> Optional[Dict[str, Any]]:
        """
        Windows 커널 미니덤프(PAGEDU64 / PAGEDUMP) 바이너리 헤더를 구조적으로 파싱합니다.
        """
        if not dmp_path:
            return None
        path = Path(dmp_path)
        if not path.is_file():
            return None

        try:
            with path.open("rb") as f:
                header = f.read(4096)
        except PermissionError:
            return {"permission_denied": True, "path": str(path), "name": path.name}
        except OSError:
            return None

        if len(header) < 0x60:
            return None

        sig = header[:8]
        if sig == b"PAGEDU64":
            # Windows DUMP_HEADER64 표준 오프셋
            major_ver, minor_ver = struct.unpack_from("<II", header, 0x08)
            num_processors = struct.unpack_from("<I", header, 0x30)[0]
            bugcheck_code = struct.unpack_from("<I", header, 0x38)[0]
            p1, p2, p3, p4 = struct.unpack_from("<QQQQ", header, 0x40)
            dump_type_id = struct.unpack_from("<I", header, 0xF88)[0] if len(header) >= 0xF8C else 4
            return {
                "path": str(path),
                "name": path.name,
                "architecture": "x64",
                "signature": "PAGEDU64",
                "major_version": major_ver,
                "os_build": minor_ver,
                "num_processors": num_processors,
                "bugcheck_code_int": bugcheck_code,
                "bugcheck_code_hex": f"0x{bugcheck_code:08X}",
                "parameters": [f"0x{p:016X}" for p in (p1, p2, p3, p4)],
                "dump_type": DUMP_TYPE_NAMES.get(dump_type_id, f"Type {dump_type_id}"),
            }

        if sig == b"PAGEDUMP":
            # Windows DUMP_HEADER32 표준 오프셋
            major_ver, minor_ver = struct.unpack_from("<II", header, 0x08)
            bugcheck_code = struct.unpack_from("<I", header, 0x20)[0]
            p1, p2, p3, p4 = struct.unpack_from("<IIII", header, 0x24)
            return {
                "path": str(path),
                "name": path.name,
                "architecture": "x86",
                "signature": "PAGEDUMP",
                "major_version": major_ver,
                "os_build": minor_ver,
                "num_processors": 0,
                "bugcheck_code_int": bugcheck_code,
                "bugcheck_code_hex": f"0x{bugcheck_code:08X}",
                "parameters": [f"0x{p:08X}" for p in (p1, p2, p3, p4)],
                "dump_type": "32-bit Kernel Dump",
            }

        return None

    @staticmethod
    def find_cdb_executable(custom_path: Optional[str] = None) -> Optional[str]:
        """설치된 Windows Debugging Tools (cdb.exe / WinDbgX CLI) 경로를 자동 탐색합니다."""
        if custom_path and Path(custom_path).is_file():
            return str(Path(custom_path))

        env_cdb = os.environ.get("SHUTDOWN_DOCTOR_CDB_PATH", "").strip()
        if env_cdb and Path(env_cdb).is_file():
            return env_cdb

        for name in ("cdb.exe", "cdbX64.exe"):
            found = shutil.which(name)
            if found:
                return found

        local_app = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
            r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe",
            r"C:\Program Files (x86)\Windows Kits\11\Debuggers\x64\cdb.exe",
            r"C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe",
            r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe",
        ]
        if local_app:
            candidates.extend([
                os.path.join(local_app, "Microsoft", "WindowsApps", "cdbX64.exe"),
                os.path.join(local_app, "Microsoft", "WindowsApps", "cdb.exe"),
            ])

        for path_str in candidates:
            if Path(path_str).is_file():
                return path_str

        return None

    @staticmethod
    def parse_cdb_output(output: str) -> Dict[str, Any]:
        """`cdb.exe -c "!analyze -v; kP 12; q"` 출력을 구조화해 원인 모듈과 스택 트레이스를 추출합니다."""
        text = output or ""

        def _extract_field(pattern: str) -> Optional[str]:
            m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
            return m.group(1).strip() if m else None

        image_name = _extract_field(r"^\s*IMAGE_NAME:\s*([^\r\n]+)$")
        module_name = _extract_field(r"^\s*MODULE_NAME:\s*([^\r\n]+)$")
        probable_cause = _extract_field(r"^\s*Probably caused by\s*:\s*([^\r\n(]+)")
        failure_bucket = _extract_field(r"^\s*FAILURE_BUCKET_ID:\s*([^\r\n]+)$")
        process_name = _extract_field(r"^\s*PROCESS_NAME:\s*([^\r\n]+)$")
        bugcheck_str = _extract_field(r"^\s*BUGCHECK_STR:\s*([^\r\n]+)$")
        bugcheck_code = _extract_field(r"^\s*BUGCHECK_CODE:\s*([0-9a-fA-Fx]+)$")

        # 원인 드라이버 정규화 (IMAGE_NAME 우선 -> Probable Cause -> MODULE_NAME)
        faulting_driver: Optional[str] = None
        for cand in (image_name, probable_cause, module_name):
            if not cand:
                continue
            m_drv = re.search(r"([a-zA-Z0-9_\-]+\.(?:sys|exe|dll))", cand, re.IGNORECASE)
            if m_drv:
                faulting_driver = m_drv.group(1).lower()
                break
        if not faulting_driver and module_name:
            clean_mod = re.sub(r"[^a-zA-Z0-9_\-.]", "", module_name).lower()
            if clean_mod and clean_mod not in ("nt", "unknown_module"):
                faulting_driver = clean_mod if "." in clean_mod else f"{clean_mod}.sys"

        # STACK_TEXT 섹션에서 최대 12 프레임 추출
        stack_frames: List[str] = []
        in_stack = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.upper().startswith("STACK_TEXT:"):
                in_stack = True
                continue
            if in_stack:
                if not stripped or re.match(r"^[A-Z][A-Z0-9_]+:", stripped):
                    if stack_frames:
                        break
                    continue
                # 예: fffff801`12345678 fffff801`87654321 : ... : nvlddmkm+0x12ab
                if ":" in stripped or "!" in stripped or "+" in stripped:
                    stack_frames.append(stripped)
                    if len(stack_frames) >= 12:
                        break

        return {
            "analyzed": bool(faulting_driver or failure_bucket or stack_frames or bugcheck_code),
            "bugcheck_code": bugcheck_code,
            "bugcheck_str": bugcheck_str,
            "faulting_driver": faulting_driver,
            "image_name": image_name,
            "module_name": module_name,
            "process_name": process_name,
            "failure_bucket_id": failure_bucket,
            "stack_frames": stack_frames,
        }

    @classmethod
    def analyze_minidump(
        cls,
        dmp_path: str,
        enable_cdb: bool = True,
        use_online_symbols: bool = True,
        cdb_path: Optional[str] = None,
        timeout_sec: int = 35,
    ) -> Dict[str, Any]:
        """
        미니덤프 파일에 대해 1단계 바이너리 헤더 파싱 + (가능 시) 2단계 cdb !analyze -v 스택 분석을 수행합니다.
        """
        header_info = cls.parse_minidump_header(dmp_path)
        detected_cdb = cls.find_cdb_executable(custom_path=cdb_path) if enable_cdb else None

        result: Dict[str, Any] = {
            "path": dmp_path,
            "header": header_info,
            "cdb_available": bool(detected_cdb),
            "cdb_path": detected_cdb,
            "deep_analysis": None,
            "faulting_driver": None,
            "stack_frames": [],
            "status_message": "",
        }

        if not header_info:
            result["status_message"] = "유효한 Windows 커널 미니덤프 헤더(PAGEDU64/PAGEDUMP)를 읽지 못했습니다."
            return result

        if header_info.get("permission_denied"):
            result["header"] = None
            result["permission_denied"] = True
            result["status_message"] = (
                f"미니덤프({header_info.get('name')})는 Windows 보호 폴더(C:\\Windows\\Minidump)에 있어 "
                "일반 권한에서 직접 읽을 수 없습니다. 심층 분석이 필요하면 run_admin.bat으로 실행해 주세요."
            )
            return result

        if not enable_cdb:
            result["status_message"] = (
                f"헤더 파싱 완료 ({header_info['bugcheck_code_hex']}, Build {header_info['os_build']}) · "
                "cdb 심층 분석 비활성화됨"
            )
            return result

        if not detected_cdb:
            result["status_message"] = (
                f"헤더 파싱 완료 ({header_info['bugcheck_code_hex']}, Build {header_info['os_build']}) · "
                "스택 트레이스 심층 분석을 위해 Windows Debugging Tools(WinDbg/cdb.exe) 설치 시 자동 연동됩니다."
            )
            return result

        sym_cache_dir = get_app_data_dir() / "symbols"
        try:
            sym_cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

        sym_path = (
            f"srv*{sym_cache_dir}*https://msdl.microsoft.com/download/symbols"
            if use_online_symbols
            else str(sym_cache_dir)
        )

        try:
            res = subprocess.run(
                [
                    detected_cdb,
                    "-z",
                    str(dmp_path),
                    "-y",
                    sym_path,
                    "-c",
                    "!analyze -v; kP 12; q",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                startupinfo=_hidden_startupinfo(),
            )
            parsed = cls.parse_cdb_output((res.stdout or "") + "\n" + (res.stderr or ""))
            result["deep_analysis"] = parsed
            result["faulting_driver"] = parsed.get("faulting_driver")
            result["stack_frames"] = parsed.get("stack_frames", [])
            if parsed.get("analyzed"):
                drv_txt = parsed.get("faulting_driver") or "식별 불가"
                result["status_message"] = (
                    f"cdb 심층 스택 분석 완료 · 원인 모듈: {drv_txt}"
                    + (f" ({parsed['failure_bucket_id']})" if parsed.get("failure_bucket_id") else "")
                )
            else:
                result["status_message"] = "cdb 실행 완료했으나 스택 트레이스 심볼을 충분히 해석하지 못했습니다."
        except subprocess.TimeoutExpired:
            result["status_message"] = f"cdb 심볼 다운로드/분석 시간 초과({timeout_sec}초) — 헤더 분석 결과만 표시합니다."
        except Exception as e:
            result["status_message"] = f"cdb 심층 분석 실패({e}) — 헤더 분석 결과만 표시합니다."

        return result
