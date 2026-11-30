# -*- coding: utf-8 -*-
"""
소프트웨어 자동 수리 및 시스템 복구 엔진 (Software Repair Engine)
- 최소 권한의 원칙(Principle of Least Privilege):
  메인 GUI 프로세스 전체를 관리자 권한으로 재실행하지 않고,
  허용된 화이트리스트 수리 작업만 개별 승격 워커(--run-task)로 실행합니다.
- shell=True 제거: 레지스트리는 winreg 표준 라이브러리로 직접 제어합니다.
- 서비스 안전성: wuauserv/bits 중지 후 예외가 발생해도 finally에서 반드시 재시작합니다.
"""

import ctypes
import locale
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    import winreg
except ImportError:  # pragma: no cover (non-Windows)
    winreg = None  # type: ignore

from core.data_loader import get_base_dir


# 화이트리스트 기반 허용 수리 작업 정의 (명령어 투명성 미리보기 포함)
ALLOWED_REPAIR_TASKS: Dict[str, Dict[str, Any]] = {
    "full_repair": {
        "title": "원클릭 통합 시스템 자동 수리",
        "requires_admin": True,
        "commands": [
            "Checkpoint-Computer (시스템 복원 지점 생성)",
            "HKLM\\...\\Power\\HiberbootEnabled = 0 (빠른 시작 비활성화)",
            "dism.exe /Online /Cleanup-Image /RestoreHealth",
            "sfc.exe /scannow",
            "chkdsk.exe <SystemDrive> /scan",
            "Windows Update 임시 다운로드 캐시 정리 (wuauserv/bits 재시작 포함)",
            "netsh winsock reset & netsh int ip reset",
        ],
    },
    "disable_fast_startup": {
        "title": "빠른 시작 켜기 비활성화",
        "requires_admin": True,
        "commands": [
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\HiberbootEnabled = 0"
        ],
    },
    "enable_fast_startup": {
        "title": "빠른 시작 켜기 활성화 (원복)",
        "requires_admin": True,
        "commands": [
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\HiberbootEnabled = 1"
        ],
    },
    "sfc": {
        "title": "SFC 시스템 파일 복구",
        "requires_admin": True,
        "commands": ["sfc.exe /scannow"],
    },
    "dism": {
        "title": "DISM 저장소 복구",
        "requires_admin": True,
        "commands": ["dism.exe /Online /Cleanup-Image /RestoreHealth"],
    },
    "chkdsk": {
        "title": "CHKDSK 디스크 온라인 검사",
        "requires_admin": True,
        "commands": ["chkdsk.exe <SystemDrive> /scan"],
    },
    "clean_update_cache": {
        "title": "Windows 업데이트 임시 캐시 정리",
        "requires_admin": True,
        "commands": [
            "net stop wuauserv & net stop bits",
            "Delete %SystemRoot%\\SoftwareDistribution\\Download\\*",
            "net start wuauserv & net start bits",
        ],
    },
    "reset_network": {
        "title": "네트워크 소켓 및 TCP/IP 스택 리셋",
        "requires_admin": True,
        "commands": ["netsh winsock reset", "netsh int ip reset"],
    },
}


def is_admin() -> bool:
    """현재 프로세스가 관리자 권한으로 실행 중인지 확인합니다."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_task_command_preview(task_id: str) -> str:
    """사용자가 UAC 승인 전 실행될 정확한 작업을 확인할 수 있도록 안내 문구를 반환합니다."""
    spec = ALLOWED_REPAIR_TASKS.get(task_id)
    if not spec:
        return "알 수 없는 작업"
    cmds = "\n".join(f"  • {cmd}" for cmd in spec["commands"])
    return (
        f"[{spec['title']}]\n\n"
        f"아래 지정된 시스템 명령만 별도의 단발성 관리자 권한으로 실행되며,\n"
        f"메인 프로그램은 일반 권한을 유지합니다:\n\n{cmds}"
    )


def build_elevated_worker_launch_spec(task_id: str, log_file: Path) -> Tuple[str, str, str]:
    """
    화이트리스트 작업 전용 워커 실행 인자를 안전하게 구성합니다.
    - PyInstaller frozen(.exe) 환경과 일반 Python 스크립트 환경을 모두 정확히 처리합니다.
    - 작업 디렉터리(WorkingDirectory)를 프로젝트 루트로 명시해 data/*.json 경로 유실을 방지합니다.
    """
    if task_id not in ALLOWED_REPAIR_TASKS:
        raise ValueError(f"허용되지 않은 수리 작업입니다: {task_id}")

    base_dir = str(get_base_dir())
    log_str = str(log_file)

    if getattr(sys, "frozen", False):
        executable = sys.executable
        params = f'--run-task "{task_id}" --log-file "{log_str}"'
    else:
        executable = sys.executable
        main_script = str(get_base_dir() / "main.py")
        params = f'"{main_script}" --run-task "{task_id}" --log-file "{log_str}"'

    return executable, params, base_dir


def run_elevated_task_isolated(
    task_id: str,
    log_callback: Optional[Callable[[str], None]] = None,
) -> bool:
    """
    메인 프로세스 전체를 승격하지 않고, 화이트리스트에 등록된 단일 수리 작업만
    별도 관리자 권한 워커 프로세스로 실행한 뒤 로그를 읽어와 임시 파일을 정리합니다.
    """
    if task_id not in ALLOWED_REPAIR_TASKS:
        if log_callback:
            log_callback(f"❌ 보안 차단: 허용되지 않은 작업 요청 ({task_id})")
        return False

    tmp_fd, tmp_name = tempfile.mkstemp(prefix="shutdown_doctor_task_", suffix=".log")
    os.close(tmp_fd)
    log_path = Path(tmp_name)
    done_marker = log_path.with_suffix(".done")

    try:
        executable, params, work_dir = build_elevated_worker_launch_spec(task_id, log_path)
        ret = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            executable,
            params,
            work_dir,
            0,  # SW_HIDE
        )
        if ret <= 32:
            if log_callback:
                log_callback("⚠ 관리자 권한 승격이 취소되었거나 실행에 실패했습니다.")
            return False

        # 워커 로그 실시간 폴링 (최대 20분 대기)
        read_offset = 0
        deadline = time.monotonic() + 1200
        while time.monotonic() < deadline:
            if log_path.is_file():
                with log_path.open("r", encoding="utf-8", errors="replace") as f:
                    f.seek(read_offset)
                    chunk = f.read()
                    if chunk:
                        read_offset = f.tell()
                        if log_callback:
                            for line in chunk.splitlines():
                                if line.strip():
                                    log_callback(line)
            if done_marker.is_file():
                status_text = done_marker.read_text(encoding="utf-8", errors="replace").strip()
                return status_text == "OK"
            time.sleep(0.35)

        if log_callback:
            log_callback("⚠ 관리자 수리 워커 응답 시간이 초과되었습니다.")
        return False
    finally:
        for p in (log_path, done_marker):
            try:
                if p.is_file():
                    p.unlink()
            except OSError:
                pass


class SoftwareRepairEngine:
    POWER_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"

    def __init__(self):
        self.is_running = False
        self._cancel_requested = False
        self._current_process: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()

    def cancel(self):
        """실행 중인 수리 작업과 활성 서브프로세스를 즉시 중단합니다."""
        self._cancel_requested = True
        with self._lock:
            proc = self._current_process
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    @staticmethod
    def _hidden_startupinfo():
        if not hasattr(subprocess, "STARTUPINFO"):
            return None
        info = subprocess.STARTUPINFO()
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = 0
        return info

    @staticmethod
    def _preferred_encoding() -> str:
        return locale.getpreferredencoding(False) or "utf-8"

    def run_command_stream(
        self,
        command_list: List[str],
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> int:
        """외부 명령어를 shell=False로 실행하며 표준 출력을 실시간 콜백으로 전달합니다."""
        if log_callback:
            log_callback(f"[실행 명령] {' '.join(command_list)}")

        process = subprocess.Popen(
            command_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding=self._preferred_encoding(),
            errors="replace",
            startupinfo=self._hidden_startupinfo(),
        )
        with self._lock:
            self._current_process = process

        try:
            assert process.stdout is not None
            while True:
                if self._cancel_requested:
                    if process.poll() is None:
                        process.terminate()
                    if log_callback:
                        log_callback("[작업 중단] 사용자에 의해 작업이 취소되었습니다.")
                    return -1

                line = process.stdout.readline()
                if not line and process.poll() is not None:
                    break
                if line:
                    cleaned = line.strip()
                    if cleaned and log_callback:
                        log_callback(cleaned)

            return process.poll() or 0
        finally:
            with self._lock:
                if self._current_process is process:
                    self._current_process = None

    def create_restore_point(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """안전한 수리를 위해 Windows 시스템 복원 지점을 생성합니다."""
        if log_callback:
            log_callback("\n[1단계] 시스템 복원 지점 생성 중... (안전망 확보)")

        try:
            res = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    (
                        "Checkpoint-Computer "
                        "-Description 'PC꺼짐해결사_수리전_자동복원지점' "
                        "-RestorePointType MODIFY_SETTINGS -ErrorAction Stop"
                    ),
                ],
                capture_output=True,
                text=True,
                encoding=self._preferred_encoding(),
                errors="replace",
                timeout=45,
                startupinfo=self._hidden_startupinfo(),
            )
            if res.returncode == 0:
                if log_callback:
                    log_callback("✔ 시스템 복원 지점 생성이 완료되었습니다.")
                return True
            if log_callback:
                err = (res.stderr or res.stdout or "").strip()
                log_callback(f"⚠ 복원 지점 생성 건너뜀 (최근 생성 이력 또는 시스템 보호 비활성화): {err}")
            return False
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 복원 지점 생성 건너뜀: {e}")
            return False

    def _set_fast_startup(self, enabled: bool, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """winreg 표준 API로 HiberbootEnabled 레지스트리 값을 안전하게 변경합니다(shell=True 미사용)."""
        action_label = "활성화" if enabled else "비활성화"
        if winreg is None:
            if log_callback:
                log_callback(f"❌ Windows 레지스트리 API를 사용할 수 없는 환경입니다.")
            return False
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                self.POWER_REG_PATH,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                winreg.SetValueEx(key, "HiberbootEnabled", 0, winreg.REG_DWORD, 1 if enabled else 0)
            if log_callback:
                log_callback(f"✔ '빠른 시작 켜기'가 성공적으로 {action_label}되었습니다.")
            return True
        except PermissionError:
            if log_callback:
                log_callback(f"❌ 빠른 시작 켜기 {action_label} 실패: 관리자 권한이 필요합니다.")
            return False
        except OSError as e:
            if log_callback:
                log_callback(f"❌ 빠른 시작 켜기 {action_label} 실패: {e}")
            return False

    def disable_fast_startup(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        if log_callback:
            log_callback("\n[2단계] Windows '빠른 시작 켜기(Fast Startup)' 비활성화 중...")
        return self._set_fast_startup(False, log_callback)

    def enable_fast_startup(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        if log_callback:
            log_callback("\n[원복] Windows '빠른 시작 켜기(Fast Startup)' 재활성화 중...")
        return self._set_fast_startup(True, log_callback)

    def run_dism_repair(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        if log_callback:
            log_callback("\n[3단계] Windows 구성 요소 저장소 정밀 복구 (DISM) 시작...")
        code = self.run_command_stream(
            ["dism.exe", "/Online", "/Cleanup-Image", "/RestoreHealth"],
            log_callback=log_callback,
        )
        if code == 0:
            if log_callback:
                log_callback("✔ DISM 시스템 이미지 저장소 복구가 완료되었습니다.")
            return True
        if log_callback:
            log_callback(f"⚠ DISM 복구 종료 (종료 코드: {code})")
        return False

    def run_sfc_repair(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        if log_callback:
            log_callback("\n[4단계] 시스템 무결성 파일 자동 검사 및 복구 (SFC) 시작...")
        code = self.run_command_stream(["sfc.exe", "/scannow"], log_callback=log_callback)
        if code == 0:
            if log_callback:
                log_callback("✔ 시스템 파일 검사 및 복구가 완료되었습니다.")
            return True
        if log_callback:
            log_callback(f"⚠ SFC 검사 종료 (종료 코드: {code})")
        return False

    def run_chkdsk_scan(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        system_drive = os.environ.get("SystemDrive", "C:")
        if log_callback:
            log_callback(f"\n[5단계] 디스크({system_drive}) 파일 시스템 온라인 무결성 검사 (CHKDSK) 시작...")
        code = self.run_command_stream(["chkdsk.exe", system_drive, "/scan"], log_callback=log_callback)
        if code == 0:
            if log_callback:
                log_callback("✔ 디스크 파일 시스템 검사가 정상 완료되었습니다.")
            return True
        if log_callback:
            log_callback(f"⚠ 디스크 검사 종료 (종료 코드: {code})")
        return False

    def clean_update_cache(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        Windows 업데이트 임시 다운로드 캐시를 정리합니다.
        try...finally로 wuauserv/bits 서비스가 어떤 경우에도 반드시 재시작되도록 보장합니다.
        """
        if log_callback:
            log_callback("\n[6단계] 손상된 Windows 업데이트 임시 캐시 폴더 정리 중...")

        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        download_path = Path(system_root) / "SoftwareDistribution" / "Download"
        startupinfo = self._hidden_startupinfo()

        try:
            subprocess.run(["net", "stop", "wuauserv"], capture_output=True, timeout=15, startupinfo=startupinfo)
            subprocess.run(["net", "stop", "bits"], capture_output=True, timeout=15, startupinfo=startupinfo)

            if download_path.is_dir():
                for item in download_path.iterdir():
                    try:
                        if item.is_dir():
                            shutil.rmtree(item, ignore_errors=True)
                        else:
                            item.unlink()
                    except OSError:
                        pass

            if log_callback:
                log_callback("✔ Windows 업데이트 임시 다운로드 캐시를 정리했습니다.")
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 업데이트 캐시 정리 중 오류: {e}")
            return False
        finally:
            # 서비스가 중지된 채 방치되지 않도록 무조건 재시작
            for svc in ("wuauserv", "bits"):
                try:
                    subprocess.run(["net", "start", svc], capture_output=True, timeout=15, startupinfo=startupinfo)
                except Exception:
                    pass

    def reset_network_winsock(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        if log_callback:
            log_callback("\n[7단계] 네트워크 커널 소켓 및 TCP/IP 스택 리셋 중...")
        startupinfo = self._hidden_startupinfo()
        try:
            r1 = subprocess.run(["netsh", "winsock", "reset"], capture_output=True, timeout=15, startupinfo=startupinfo)
            r2 = subprocess.run(["netsh", "int", "ip", "reset"], capture_output=True, timeout=15, startupinfo=startupinfo)
            ok = (r1.returncode == 0 and r2.returncode == 0)
            if log_callback:
                log_callback("✔ 네트워크 커널 스택 초기화가 완료되었습니다." if ok else "⚠ 네트워크 리셋 중 일부 항목 실패")
            return ok
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 네트워크 리셋 실패: {e}")
            return False

    def schedule_memory_diagnostic(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        if log_callback:
            log_callback("\n[메모리 진단] Windows 메모리 진단 도구(mdsched.exe)를 실행합니다.")
        try:
            subprocess.Popen(["mdsched.exe"])
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"❌ 메모리 진단 도구 실행 실패: {e}")
            return False

    def execute_task_sync(
        self,
        task_id: str,
        log_callback: Optional[Callable[[str], None]] = None,
        progress_callback: Optional[Callable[[float, str], None]] = None,
    ) -> bool:
        """화이트리스트에 등록된 수리 작업을 동기 실행합니다."""
        if task_id == "disable_fast_startup":
            return self.disable_fast_startup(log_callback)
        if task_id == "enable_fast_startup":
            return self.enable_fast_startup(log_callback)
        if task_id == "sfc":
            return self.run_sfc_repair(log_callback)
        if task_id == "dism":
            return self.run_dism_repair(log_callback)
        if task_id == "chkdsk":
            return self.run_chkdsk_scan(log_callback)
        if task_id == "clean_update_cache":
            return self.clean_update_cache(log_callback)
        if task_id == "reset_network":
            return self.reset_network_winsock(log_callback)
        if task_id == "full_repair":
            return self._run_full_repair_steps(log_callback, progress_callback)
        raise ValueError(f"허용되지 않은 수리 작업입니다: {task_id}")

    def _run_full_repair_steps(
        self,
        log_callback: Optional[Callable[[str], None]] = None,
        progress_callback: Optional[Callable[[float, str], None]] = None,
    ) -> bool:
        steps = [
            (0.05, "1/6 복원 지점 생성 중...", self.create_restore_point, False),
            (0.20, "2/6 빠른 시작 켜기 최적화 중...", self.disable_fast_startup, True),
            (0.40, "3/6 Windows 시스템 저장소 복구 (DISM) 중...", self.run_dism_repair, True),
            (0.70, "4/6 손상된 시스템 파일 복구 (SFC) 중...", self.run_sfc_repair, True),
            (0.85, "5/6 디스크 파일 시스템 검사 (CHKDSK) 중...", self.run_chkdsk_scan, True),
            (0.95, "6/6 손상된 캐시 정리 중...", self.clean_update_cache, False),
            (0.98, "6/6 네트워크 스택 초기화 중...", self.reset_network_winsock, False),
        ]

        if log_callback:
            log_callback("=" * 60)
            log_callback("🚀 [PC 꺼짐 해결사] 원클릭 통합 소프트웨어 자동 수리 시작")
            log_callback("=" * 60)

        critical_failures = 0
        for ratio, label, fn, is_critical in steps:
            if self._cancel_requested:
                if log_callback:
                    log_callback("⚠ 수리 작업이 사용자 요청으로 중단되었습니다.")
                return False
            if progress_callback:
                progress_callback(ratio, label)
            ok = fn(log_callback)
            if not ok and is_critical:
                critical_failures += 1

        if progress_callback:
            progress_callback(1.0, "✔ 수리 완료!" if critical_failures == 0 else "⚠ 일부 항목 실패")

        if log_callback:
            log_callback("\n" + "=" * 60)
            if critical_failures == 0:
                log_callback("🎉 모든 핵심 소프트웨어 복구 작업이 성공적으로 완료되었습니다!")
            else:
                log_callback(f"⚠ 수리가 완료되었으나 핵심 단계 {critical_failures}건에서 오류가 발생했습니다. 위 로그를 확인해 주세요.")
            log_callback("💡 변경 사항을 적용하기 위해 컴퓨터를 1회 '다시 시작'해 주세요.")
            log_callback("=" * 60)

        return critical_failures == 0

    def run_full_repair(
        self,
        log_callback: Optional[Callable[[str], None]] = None,
        progress_callback: Optional[Callable[[float, str], None]] = None,
        done_callback: Optional[Callable[[bool], None]] = None,
    ):
        """원클릭 올인원 수리를 별도 스레드에서 순차 실행합니다."""
        def _worker():
            self.is_running = True
            self._cancel_requested = False
            success = False
            try:
                success = self._run_full_repair_steps(log_callback, progress_callback)
            except Exception as e:
                if log_callback:
                    log_callback(f"\n❌ 수리 중 예외 오류 발생: {e}")
            finally:
                self.is_running = False
                if done_callback:
                    done_callback(success)

        threading.Thread(target=_worker, daemon=True).start()
