# -*- coding: utf-8 -*-
"""
소프트웨어 자동 수리 및 시스템 복구 엔진 (Software Repair Engine)
- 최소 권한의 원칙(Principle of Least Privilege):
  메인 GUI 프로세스 전체를 관리자 권한으로 재실행하지 않고,
  허용된 화이트리스트 수리 작업만 개별 승격 워커(--run-task)로 실행합니다.
- 속도 최적화: 통합 수리 시 DISM /CheckHealth(1~3초)로 손상 여부를 먼저 점검하고,
  실제 손상이 감지된 경우에만 장시간 소요되는 /RestoreHealth를 실행합니다.
- 안전한 취소(.cancel 플래그) 및 실시간 진행률 스트리밍(@@PROGRESS) 지원.
"""

import codecs
import ctypes
import locale
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from ctypes import wintypes
except ImportError:  # pragma: no cover
    wintypes = None  # type: ignore

try:
    import winreg
except ImportError:  # pragma: no cover (non-Windows)
    winreg = None  # type: ignore

SEE_MASK_NOCLOSEPROCESS = 0x00000040
WAIT_OBJECT_0 = 0x00000000


if wintypes is not None:
    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]
else:  # pragma: no cover
    _SHELLEXECUTEINFOW = None  # type: ignore

from core.data_loader import get_base_dir

PROGRESS_PREFIX = "@@PROGRESS:"
RESTORE_POINT_MARK = "@@RESTOREPOINT|"
APPLIED_MARK = "@@APPLIED|"
RESTORE_POINT_DESCRIPTION = "PC꺼짐해결사_수리전_자동복원지점"
# 중간에서 프로세스를 끊으면 Windows 구성 요소 저장소가 남는 명령
_FINISH_FIRST_COMMANDS = frozenset({"sfc.exe", "dism.exe", "chkdsk.exe"})
RISKY_TASK_IDS = frozenset({"dism", "sfc", "clean_update_cache", "reset_network"})
_DISM_BAR_RE = re.compile(r"^\[[=\s]*(\d+(?:\.\d+)?)%[=\s]*\]$")
_RISKY_STATUS_MARKERS = (
    "RestoreHealth",
    "시스템 무결성 파일",
    "시스템 파일 복구 (SFC)",
    "sfc.exe /scannow",
    "캐시 정리",
    "업데이트 임시 캐시",
    "네트워크 스택 초기화",
    "네트워크 커널",
    "winsock reset",
)


def interrupt_risk_from_status(text: str) -> bool:
    """진행 문구가 중간에 끊기면 시스템 상태가 남을 수 있는 단계인지 판별합니다."""
    blob = text or ""
    return any(marker in blob for marker in _RISKY_STATUS_MARKERS)


def parse_applied_change(line: str) -> Optional[str]:
    """이미 적용된 되돌릴 변경만 꺼냅니다. 빠른 시작 또는 네트워크 설정입니다."""
    if APPLIED_MARK not in (line or ""):
        return None
    match = re.search(r"@@APPLIED\|([a-z_]+)", line)
    if not match:
        return None
    name = match.group(1)
    if name in ("fast_startup", "winsock"):
        return name
    return None


def parse_restore_point_marker(line: str) -> Optional[int]:
    """로그에서 이번 수리가 만든 복원 지점 번호만 꺼냅니다."""
    if RESTORE_POINT_MARK not in (line or ""):
        return None
    match = re.search(r"@@RESTOREPOINT\|(\d+)", line)
    if not match:
        return None
    seq = int(match.group(1))
    return seq if seq > 0 else None


# 화이트리스트 기반 허용 수리 작업 정의 (명령어 투명성 미리보기 포함)
ALLOWED_REPAIR_TASKS: Dict[str, Dict[str, Any]] = {
    "full_repair": {
        "title": "원클릭 통합 시스템 자동 수리",
        "requires_admin": True,
        "commands": [
            "Checkpoint-Computer (시스템 복원 지점 생성)",
            "HKLM\\...\\Power\\HiberbootEnabled = 0 (빠른 시작 비활성화)",
            "dism.exe /Online /Cleanup-Image /CheckHealth (손상 감지 시 /RestoreHealth 자동 수행)",
            "sfc.exe /scannow",
            "chkdsk.exe <SystemDrive> /scan",
            "Windows Update 임시 다운로드 캐시 정리 (wuauserv/bits 재시작 포함)",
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
        "title": "DISM 저장소 정밀 복구",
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
        params = f'--run-task "{task_id}" --log-file "{log_str}" --parent-pid {os.getpid()}'
    else:
        executable = sys.executable
        main_script = str(get_base_dir() / "main.py")
        params = f'"{main_script}" --run-task "{task_id}" --log-file "{log_str}" --parent-pid {os.getpid()}'

    return executable, params, base_dir


def format_progress_line(ratio: float, status: str) -> str:
    """워커 -> GUI 간 실시간 진행률 전달용 마커 문자열을 생성합니다."""
    clamped = max(0.0, min(1.0, float(ratio)))
    return f"{PROGRESS_PREFIX}{clamped:.3f}|{status}"


def parse_progress_line(line: str) -> Optional[Tuple[float, str]]:
    """진행률 마커 라인을 파싱합니다. 일반 로그 라인이면 None을 반환합니다."""
    if not line.startswith(PROGRESS_PREFIX):
        return None
    payload = line[len(PROGRESS_PREFIX):]
    if "|" not in payload:
        return None
    ratio_str, status = payload.split("|", 1)
    try:
        return float(ratio_str), status.strip()
    except ValueError:
        return None


def filter_progress_spam(line: str, state: Dict[str, Any]) -> Optional[str]:
    """
    DISM/SFC 등의 \r 진행률 바 중복 출력을 5% 단위로 간소화해
    UI 렌더링 부하와 로그 도배를 방지합니다.
    """
    cleaned = line.strip()
    if not cleaned:
        return None

    m = _DISM_BAR_RE.match(cleaned)
    if m:
        pct = float(m.group(1))
        bucket = int(pct // 5) * 5
        if pct >= 100.0:
            bucket = 100
        if state.get("last_pct_bucket") == bucket:
            return None
        state["last_pct_bucket"] = bucket
        return f"  ... 진행률 {pct:.1f}%"

    if state.get("last_line") == cleaned:
        return None
    state["last_line"] = cleaned
    return cleaned


def _launch_elevated_process(executable: str, params: str, work_dir: str, show_cmd: int = 0) -> Tuple[bool, Optional[int]]:
    """
    ShellExecuteExW(SEE_MASK_NOCLOSEPROCESS)로 단발성 승격 프로세스를 실행하고
    종료 감시용 프로세스 핸들을 반환합니다.
    """
    if _SHELLEXECUTEINFOW is not None and hasattr(ctypes, "windll"):
        sei = _SHELLEXECUTEINFOW()
        sei.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
        sei.fMask = SEE_MASK_NOCLOSEPROCESS
        sei.hwnd = None
        sei.lpVerb = "runas"
        sei.lpFile = executable
        sei.lpParameters = params
        sei.lpDirectory = work_dir
        sei.nShow = show_cmd
        ok = bool(ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei)))
        if not ok:
            return False, None
        return True, int(sei.hProcess) if sei.hProcess else None

    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, params, work_dir, show_cmd)
    return (ret > 32), None


def _is_process_exited(h_process: Optional[int]) -> bool:
    if not h_process or not hasattr(ctypes, "windll"):
        return False
    try:
        return ctypes.windll.kernel32.WaitForSingleObject(wintypes.HANDLE(h_process), 0) == WAIT_OBJECT_0
    except Exception:
        return False


def watch_parent_and_cancel(parent_pid: int, engine: "SoftwareRepairEngine") -> None:
    """창 프로세스가 끝나면 다음 수리 단계를 시작하지 않습니다. SFC·DISM·CHKDSK는 끝까지 둡니다."""
    if parent_pid <= 0 or parent_pid == os.getpid() or wintypes is None or not hasattr(ctypes, "windll"):
        return
    synchronize = 0x00100000
    handle = ctypes.windll.kernel32.OpenProcess(synchronize, False, int(parent_pid))
    if not handle:
        return
    try:
        ctypes.windll.kernel32.WaitForSingleObject(wintypes.HANDLE(handle), 0xFFFFFFFF)
    finally:
        try:
            ctypes.windll.kernel32.CloseHandle(wintypes.HANDLE(handle))
        except Exception:
            pass
    engine.cancel()


def launch_rollback_to_restore_point(sequence: int) -> bool:
    """이번 수리가 만든 복원 지점만 확인하고, 맞으면 그 지점으로 되돌립니다."""
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence <= 0:
        return False
    script = (
        "$rp = Get-ComputerRestorePoint | "
        f"Where-Object {{ $_.SequenceNumber -eq {sequence} -and $_.Description -eq '{RESTORE_POINT_DESCRIPTION}' }}; "
        "if (-not $rp) { exit 3 }; "
        f"Restore-Computer -RestorePoint {sequence} -Confirm:$false"
    )
    if is_admin():
        try:
            subprocess.Popen(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                startupinfo=SoftwareRepairEngine._hidden_startupinfo(),
            )
            return True
        except OSError:
            return False
    launched, _handle = _launch_elevated_process(
        "powershell.exe",
        f'-NoProfile -NonInteractive -Command "{script}"',
        str(get_base_dir()),
        show_cmd=0,
    )
    return launched


def _close_process_handle(h_process: Optional[int]) -> None:
    if not h_process or not hasattr(ctypes, "windll"):
        return
    try:
        ctypes.windll.kernel32.CloseHandle(wintypes.HANDLE(h_process))
    except Exception:
        pass


def _drain_log_file(
    log_path: Path,
    state: Dict[str, Any],
    log_callback: Optional[Callable[[str], None]],
    progress_callback: Optional[Callable[[float, str], None]],
    flush_partial: bool = False,
) -> bool:
    """
    바이너리 바이트 오프셋 + UTF-8 증분 디코더로 로그 파일을 안전하게 증분 읽기합니다.
    한글(3바이트 UTF-8) 경계나 줄바꿈 경계에서도 문자가 깨지지 않습니다.
    """
    had_activity = False
    if log_path.is_file():
        with log_path.open("rb") as f:
            f.seek(state["byte_offset"])
            raw_chunk = f.read()
            if raw_chunk:
                state["byte_offset"] += len(raw_chunk)
                had_activity = True
                decoded = state["decoder"].decode(raw_chunk, final=flush_partial)
                state["buffer"] += decoded
    elif flush_partial:
        state["buffer"] += state["decoder"].decode(b"", final=True)

    lines: List[str] = []
    buf = state["buffer"]
    if "\n" in buf:
        parts = buf.split("\n")
        lines.extend(parts[:-1])
        state["buffer"] = parts[-1]
    if flush_partial and state["buffer"]:
        lines.append(state["buffer"])
        state["buffer"] = ""

    for raw_line in lines:
        cleaned = raw_line.rstrip("\r")
        parsed = parse_progress_line(cleaned)
        if parsed is not None:
            if progress_callback:
                progress_callback(parsed[0], parsed[1])
        elif cleaned.strip() and log_callback:
            log_callback(cleaned)

    return had_activity


def run_elevated_task_isolated(
    task_id: str,
    log_callback: Optional[Callable[[str], None]] = None,
    progress_callback: Optional[Callable[[float, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    idle_timeout_sec: int = 900,
    max_total_sec: int = 3600,
    on_session_started: Optional[Callable[[Path], None]] = None,
) -> bool:
    """
    메인 프로세스 전체를 승격하지 않고, 화이트리스트에 등록된 단일 수리 작업만
    별도 관리자 권한 워커 프로세스로 실행한 뒤 로그/진행률을 실시간 수신합니다.
    - ShellExecuteExW로 워커 프로세스 핸들을 감시해 비정상 종료 시 15분 대기 없이 즉시 감지
    - 바이너리 오프셋 + UTF-8 증분 디코더 + 종료 시 최종 로그 드레인으로 누락/깨짐 방지
    - 활동 기반 타임아웃(무응답 15분 / 전체 최대 60분) 및 .cancel 안전 중단 지원
    """
    if task_id not in ALLOWED_REPAIR_TASKS:
        if log_callback:
            log_callback(f"❌ 보안 차단: 허용되지 않은 작업 요청 ({task_id})")
        return False

    tmp_fd, tmp_name = tempfile.mkstemp(prefix="shutdown_doctor_task_", suffix=".log")
    os.close(tmp_fd)
    log_path = Path(tmp_name)
    done_marker = log_path.with_suffix(".done")
    cancel_marker = log_path.with_suffix(".cancel")
    if on_session_started:
        on_session_started(cancel_marker)
    h_process: Optional[int] = None

    read_state: Dict[str, Any] = {
        "byte_offset": 0,
        "decoder": codecs.getincrementaldecoder("utf-8")(errors="replace"),
        "buffer": "",
    }

    try:
        executable, params, work_dir = build_elevated_worker_launch_spec(task_id, log_path)
        launched, h_process = _launch_elevated_process(executable, params, work_dir, show_cmd=0)
        if not launched:
            if log_callback:
                log_callback("⚠ 관리자 권한 승격이 취소되었거나 실행에 실패했습니다.")
            return False

        now = time.monotonic()
        start_time = now
        last_activity = now
        cancel_sent = False

        while True:
            now = time.monotonic()

            if cancel_event is not None and cancel_event.is_set() and not cancel_sent:
                cancel_sent = True
                try:
                    cancel_marker.write_text("CANCEL", encoding="utf-8")
                except OSError:
                    pass
                if log_callback:
                    log_callback("⏹ 중단 신호를 수리 워커에 전달했습니다. 안전하게 정리 중...")

            if _drain_log_file(log_path, read_state, log_callback, progress_callback, flush_partial=False):
                last_activity = now

            if done_marker.is_file():
                # 워커 종료 직전에 기록된 잔여 로그/진행률을 끝까지 읽고 반환
                _drain_log_file(log_path, read_state, log_callback, progress_callback, flush_partial=True)
                status_text = done_marker.read_text(encoding="utf-8", errors="replace").strip()
                return status_text == "OK"

            if _is_process_exited(h_process):
                time.sleep(0.15)
                _drain_log_file(log_path, read_state, log_callback, progress_callback, flush_partial=True)
                if done_marker.is_file():
                    status_text = done_marker.read_text(encoding="utf-8", errors="replace").strip()
                    return status_text == "OK"
                if log_callback:
                    log_callback("⚠ 수리 워커 프로세스가 완료 신호 없이 종료되었습니다.")
                return False

            timed_out = (now - last_activity) > idle_timeout_sec or (now - start_time) > max_total_sec
            if timed_out and not cancel_sent:
                cancel_sent = True
                try:
                    cancel_marker.write_text("CANCEL", encoding="utf-8")
                except OSError:
                    pass
                if log_callback:
                    log_callback(
                        "⚠ 수리 대기가 제한 시간을 넘었습니다. "
                        "지금 Windows 명령이 끝난 뒤 다음 단계는 시작하지 않습니다. "
                        "SFC·DISM·CHKDSK는 중간에서 끊지 않습니다."
                    )

            time.sleep(0.35)
    finally:
        worker_alive = bool(h_process) and not _is_process_exited(h_process)
        if worker_alive:
            try:
                cancel_marker.write_text("CANCEL", encoding="utf-8")
            except OSError:
                pass
            _close_process_handle(h_process)
        else:
            _close_process_handle(h_process)
            for p in (log_path, done_marker, cancel_marker, done_marker.with_suffix(".done.tmp")):
                try:
                    if p.is_file():
                        p.unlink()
                except OSError:
                    pass


class SoftwareRepairEngine:
    POWER_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"

    def __init__(self, cancel_file: Optional[Path] = None):
        self.is_running = False
        self._cancel_requested = False
        self._cancel_file = cancel_file
        self._current_process: Optional[subprocess.Popen] = None
        self._finish_current_command = False
        self._lock = threading.Lock()

    def is_cancel_requested(self) -> bool:
        if self._cancel_requested:
            return True
        if self._cancel_file is not None and self._cancel_file.is_file():
            self._cancel_requested = True
            return True
        return False

    def reset_cancel(self) -> None:
        """새 수리 작업을 시작하기 전에 이전 취소 상태를 초기화합니다."""
        self._cancel_requested = False

    def cancel(self):
        """다음 단계를 막습니다. SFC·DISM·CHKDSK는 지금 명령이 끝날 때까지 둡니다."""
        self._cancel_requested = True
        with self._lock:
            proc = self._current_process
            finish_first = self._finish_current_command
        if proc is not None and proc.poll() is None and not finish_first:
            try:
                proc.terminate()
            except OSError:
                pass
        self._restart_update_services()

    @staticmethod
    def _restart_update_services() -> None:
        """캐시 정리 도중 끊겨도 Windows 업데이트 서비스는 다시 켜 둡니다."""
        startupinfo = SoftwareRepairEngine._hidden_startupinfo()
        for svc in ("wuauserv", "bits"):
            try:
                subprocess.run(
                    ["net", "start", svc],
                    capture_output=True,
                    timeout=15,
                    startupinfo=startupinfo,
                )
            except Exception:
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

    @staticmethod
    def _decode_console_line(raw_line: bytes, preferred_encoding: str) -> str:
        """
        sfc.exe 파이프 출력(UTF-16LE, NUL 바이트 포함)과 일반 콘솔 출력(cp949/utf-8)을
        자동 판별하여 한글 깨짐 없이 디코딩합니다.
        """
        if b"\x00" in raw_line:
            trimmed = raw_line
            if len(trimmed) % 2 == 1:
                trimmed = trimmed + b"\x00"
            try:
                return trimmed.decode("utf-16-le", errors="replace").replace("\x00", "")
            except Exception:
                return raw_line.replace(b"\x00", b"").decode(preferred_encoding, errors="replace")
        return raw_line.decode(preferred_encoding, errors="replace")

    def run_command_stream(
        self,
        command_list: List[str],
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> int:
        """외부 명령어를 shell=False로 실행하며 중복 진행률을 정리해 실시간 전달합니다."""
        if log_callback:
            log_callback(f"[실행 명령] {' '.join(command_list)}")

        command_name = os.path.basename(command_list[0]).lower() if command_list else ""
        finish_first = command_name in _FINISH_FIRST_COMMANDS
        preferred_enc = self._preferred_encoding()
        with self._lock:
            self._finish_current_command = finish_first
        process = subprocess.Popen(
            command_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            startupinfo=self._hidden_startupinfo(),
        )
        with self._lock:
            self._current_process = process

        # 취소 플래그 감시 스레드 (stdout 블로킹 중에도 즉시 중단 가능)
        stop_watcher = threading.Event()

        def _watch_cancel():
            if finish_first:
                return
            while not stop_watcher.is_set() and process.poll() is None:
                if self.is_cancel_requested():
                    try:
                        process.terminate()
                    except OSError:
                        pass
                    break
                stop_watcher.wait(0.3)

        watcher = threading.Thread(target=_watch_cancel, daemon=True)
        watcher.start()

        filter_state: Dict[str, Any] = {}
        announced_finish = False
        try:
            assert process.stdout is not None
            raw_buf = b""
            while True:
                if self.is_cancel_requested() and not finish_first:
                    if process.poll() is None:
                        process.terminate()
                    if log_callback:
                        log_callback("[작업 중단] 사용자 요청에 의해 작업이 취소되었습니다.")
                    return -1
                if self.is_cancel_requested() and finish_first and not announced_finish:
                    announced_finish = True
                    if log_callback:
                        log_callback("[작업 중단] 지금 명령은 끝까지 실행하고, 다음 단계는 시작하지 않습니다.")

                chunk = process.stdout.read(256)
                if not chunk:
                    if raw_buf:
                        decoded = self._decode_console_line(raw_buf, preferred_enc)
                        for part in re.split(r"[\r\n]+", decoded):
                            filtered = filter_progress_spam(part, filter_state)
                            if filtered and log_callback:
                                log_callback(filtered)
                    break

                raw_buf += chunk
                # UTF-16LE 스트림이면 2바이트 경계를 유지하며 줄바꿈(\r 또는 \n) 기준으로 분리
                if b"\x00" in raw_buf:
                    if len(raw_buf) % 2 == 1:
                        continue
                    text_chunk = self._decode_console_line(raw_buf, preferred_enc)
                    if "\n" in text_chunk or "\r" in text_chunk:
                        parts = re.split(r"[\r\n]+", text_chunk)
                        tail = parts.pop()
                        raw_buf = tail.encode("utf-16-le") if tail else b""
                        for part in parts:
                            filtered = filter_progress_spam(part, filter_state)
                            if filtered and log_callback:
                                log_callback(filtered)
                else:
                    if b"\n" in raw_buf or b"\r" in raw_buf:
                        parts_b = re.split(rb"[\r\n]+", raw_buf)
                        raw_buf = parts_b.pop()
                        for pb in parts_b:
                            if not pb:
                                continue
                            decoded = self._decode_console_line(pb, preferred_enc)
                            filtered = filter_progress_spam(decoded, filter_state)
                            if filtered and log_callback:
                                log_callback(filtered)

            return process.wait()
        finally:
            stop_watcher.set()
            with self._lock:
                if self._current_process is process:
                    self._current_process = None
                    self._finish_current_command = False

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
                        f"-Description '{RESTORE_POINT_DESCRIPTION}' "
                        "-RestorePointType MODIFY_SETTINGS -ErrorAction Stop; "
                        "$rp = Get-ComputerRestorePoint | "
                        f"Where-Object {{ $_.Description -eq '{RESTORE_POINT_DESCRIPTION}' }} | "
                        "Sort-Object SequenceNumber -Descending | Select-Object -First 1; "
                        "if ($rp) { Write-Output ('@@RESTOREPOINT|' + $rp.SequenceNumber) }"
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
                    marker = parse_restore_point_marker(res.stdout or "")
                    if marker:
                        log_callback(f"{RESTORE_POINT_MARK}{marker}")
                return True
            if log_callback:
                log_callback("⚠ 복원 지점 생성 건너뜀 (시스템 보호 기능이 꺼져 있거나 최근 24시간 내 이미 생성됨)")
            return False
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 복원 지점 생성 건너뜀: {e}")
            return False

    def _set_fast_startup(self, enabled: bool, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """winreg 표준 API로 HiberbootEnabled 레지스트리 값을 안전하게 변경합니다."""
        action_label = "활성화" if enabled else "비활성화"
        if winreg is None:
            if log_callback:
                log_callback("❌ Windows 레지스트리 API를 사용할 수 없는 환경입니다.")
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
                if not enabled:
                    log_callback(f"{APPLIED_MARK}fast_startup")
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

    def run_dism_smart_repair(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        통합 수리용 스마트 DISM 점검:
        1) 먼저 1~3초 걸리는 /CheckHealth로 손상 플래그를 빠르게 확인합니다.
        2) 손상이 없으면 장시간 걸리는 /RestoreHealth를 생략하고 즉시 통과합니다.
        3) 손상이 감지된 경우에만 /RestoreHealth를 자동 실행합니다.
        """
        if log_callback:
            log_callback("\n[3단계] Windows 구성 요소 저장소 빠른 상태 점검 (DISM /CheckHealth)...")

        try:
            res = subprocess.run(
                ["dism.exe", "/Online", "/Cleanup-Image", "/CheckHealth"],
                capture_output=True,
                text=True,
                encoding=self._preferred_encoding(),
                errors="replace",
                timeout=60,
                startupinfo=self._hidden_startupinfo(),
            )
            output = (res.stdout or "") + "\n" + (res.stderr or "")
            healthy_markers = (
                "No component store corruption detected",
                "구성 요소 저장소 손상이 검색되지 않았습니다",
            )
            if res.returncode == 0 and any(marker in output for marker in healthy_markers):
                if log_callback:
                    log_callback("✔ 구성 요소 저장소가 정상 상태입니다. (장시간 소요되는 /RestoreHealth 생략)")
                return True
        except Exception:
            pass

        if log_callback:
            log_callback("⚠ 저장소 손상 가능성이 감지되어 정밀 복구(/RestoreHealth)를 실행합니다...")
        return self.run_dism_repair(log_callback=log_callback)

    def run_dism_repair(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        if log_callback:
            log_callback("\n[DISM 정밀 복구] Windows 구성 요소 저장소 복구(/RestoreHealth) 시작 (네트워크 환경에 따라 5~15분 소요)...")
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
                if ok:
                    log_callback(f"{APPLIED_MARK}winsock")
            return ok
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 네트워크 리셋 실패: {e}")
            return False

    def schedule_memory_diagnostic(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        Windows 메모리 진단 도구(mdsched.exe)를 실행합니다.
        mdsched.exe는 관리자 권한(UAC)이 필요하므로 일반 권한 프로세스에서도
        WinError 740 없이 정상 실행되도록 ShellExecuteW('runas')를 사용합니다.
        """
        if log_callback:
            log_callback("\n[메모리 진단] Windows 메모리 진단 도구(mdsched.exe)를 실행합니다.")
        try:
            if is_admin():
                subprocess.Popen(["mdsched.exe"])
                return True
            if hasattr(ctypes, "windll"):
                ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", "mdsched.exe", None, None, 1)
                if ret > 32:
                    return True
                if log_callback:
                    log_callback("⚠ 메모리 진단 도구 실행이 취소되었거나 UAC 승인이 거부되었습니다.")
                return False
            if hasattr(os, "startfile"):
                os.startfile("mdsched.exe")  # type: ignore[attr-defined]
                return True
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
        # 이전 취소 상태를 초기화(.cancel 파일이 이미 존재하는 외부 취소 요청은 유지)
        if self._cancel_file is None or not self._cancel_file.is_file():
            self.reset_cancel()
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
            (0.18, "2/6 빠른 시작 켜기 최적화 중...", self.disable_fast_startup, True),
            (0.32, "3/6 Windows 저장소 상태 점검 (DISM) 중...", self.run_dism_smart_repair, True),
            (0.60, "4/6 손상된 시스템 파일 복구 (SFC) 중...", self.run_sfc_repair, True),
            (0.82, "5/6 디스크 파일 시스템 검사 (CHKDSK) 중...", self.run_chkdsk_scan, True),
            (0.92, "6/6 손상된 캐시 정리 중...", self.clean_update_cache, False),
        ]

        if log_callback:
            log_callback("=" * 60)
            log_callback("🚀 [PC 꺼짐 해결사] 원클릭 통합 소프트웨어 자동 수리 시작")
            log_callback("=" * 60)

        critical_failures = 0
        for ratio, label, fn, is_critical in steps:
            if self.is_cancel_requested():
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
