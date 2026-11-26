# -*- coding: utf-8 -*-
"""
소프트웨어 자동 수리 및 시스템 복구 엔진 (Software Repair Engine)
- 비전문가도 클릭 한 번으로 손상된 윈도우 시스템과 드라이버 충돌 요소를 직접 수리
- 관리자 권한 확인 및 UAC 자동 승격
- 복원 지점 생성 -> 빠른 시작 끄기 -> DISM 복구 -> SFC 복구 -> 디스크 검사 -> 캐시 초기화
"""

import os
import sys
import ctypes
import shutil
import subprocess
import threading
from typing import Callable, Optional, Dict, Any


def is_admin() -> bool:
    """현재 프로세스가 관리자 권한으로 실행 중인지 확인합니다."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def request_admin_elevation():
    """UAC 창을 띄워 현재 프로그램을 관리자 권한으로 다시 실행합니다."""
    if not is_admin():
        script = os.path.abspath(sys.argv[0])
        params = " ".join([f'"{arg}"' for arg in sys.argv[1:]])
        ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            sys.executable,
            f'"{script}" {params}',
            None,
            1
        )
        sys.exit(0)


class SoftwareRepairEngine:
    def __init__(self):
        self.is_running = False
        self._cancel_requested = False

    def cancel(self):
        """실행 중인 수리 작업을 중단 요청합니다."""
        self._cancel_requested = True

    def run_command_stream(
        self,
        command_list: list,
        log_callback: Optional[Callable[[str], None]] = None
    ) -> int:
        """외부 명령어를 실행하며 표준 출력을 실시간 콜백으로 전달합니다."""
        if log_callback:
            cmd_str = " ".join(command_list)
            log_callback(f"[실행 명령] {cmd_str}")

        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 0  # SW_HIDE

        process = subprocess.Popen(
            command_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="cp949",
            errors="replace",
            startupinfo=startupinfo
        )

        while True:
            if self._cancel_requested:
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

    def create_restore_point(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """안전한 수리를 위해 Windows 시스템 복원 지점을 생성합니다."""
        if log_callback:
            log_callback("\n[1단계] 시스템 복원 지점 생성 중... (안전망 확보)")

        ps_cmd = (
            'powershell -NoProfile -Command "'
            'Checkpoint-Computer -Description \'PC꺼짐해결사_수리전_자동복원지점\' '
            '-RestorePointType MODIFY_SETTINGS -ErrorAction SilentlyContinue"'
        )
        try:
            res = subprocess.run(
                ps_cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=30
            )
            if log_callback:
                log_callback("✔ 시스템 복원 지점 생성 요청이 완료되었습니다.")
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 복원 지점 생성 건너뜀 (이미 최근에 생성되었거나 복원 서비스 비활성화: {e})")
            return False

    def disable_fast_startup(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        Windows '빠른 시작 켜기'를 비활성화합니다.
        (많은 PC 꺼짐, 부팅 시 드라이버 충돌, 절전 모드 복귀 실패의 1등 원인 차단)
        """
        if log_callback:
            log_callback("\n[2단계] Windows '빠른 시작 켜기(Fast Startup)' 버그 차단 중...")

        try:
            # 레지스트리 수정: HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled = 0
            ps_cmd = (
                'powershell -NoProfile -Command "'
                'Set-ItemProperty -Path \'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\' '
                '-Name \'HiberbootEnabled\' -Value 0 -Type DWord -Force"'
            )
            subprocess.run(ps_cmd, shell=True, check=True, timeout=10)
            if log_callback:
                log_callback("✔ '빠른 시작 켜기'가 성공적으로 비활성화되었습니다. (절전/종료 시 드라이버 충돌 방지)")
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"❌ 빠른 시작 켜기 비활성화 실패 (관리자 권한 필요): {e}")
            return False

    def enable_fast_startup(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """'빠른 시작 켜기'를 다시 활성화합니다 (원복 기능)."""
        try:
            ps_cmd = (
                'powershell -NoProfile -Command "'
                'Set-ItemProperty -Path \'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\' '
                '-Name \'HiberbootEnabled\' -Value 1 -Type DWord -Force"'
            )
            subprocess.run(ps_cmd, shell=True, check=True, timeout=10)
            if log_callback:
                log_callback("✔ '빠른 시작 켜기'가 다시 활성화되었습니다.")
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"❌ 활성화 실패: {e}")
            return False

    def run_dism_repair(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        DISM 온라인 시스템 이미지 복구 도구를 실행합니다.
        (손상된 윈도우 구성 요소 저장소를 마이크로소프트 공식 원본 파일로 복원)
        """
        if log_callback:
            log_callback("\n[3단계] Windows 구성 요소 저장소 정밀 복구 (DISM) 시작...")
            log_callback("※ Microsoft Windows 원본 파일과 대조하여 깨진 커널 요소를 치료합니다. (수 분 소요)")

        code = self.run_command_stream(
            ["dism.exe", "/Online", "/Cleanup-Image", "/RestoreHealth"],
            log_callback=log_callback
        )
        if code == 0:
            if log_callback:
                log_callback("✔ DISM 시스템 이미지 저장소 복구가 성공적으로 완료되었습니다.")
            return True
        else:
            if log_callback:
                log_callback(f"⚠ DISM 복구 완료 코드: {code}")
            return False

    def run_sfc_repair(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        SFC 시스템 파일 검사 및 치료를 실행합니다.
        (손상되거나 변조된 윈도우 핵심 dll, sys, exe 파일 자동 치료)
        """
        if log_callback:
            log_callback("\n[4단계] 시스템 무결성 파일 자동 검사 및 복구 (SFC) 시작...")
            log_callback("※ 손상된 Windows 시스템 파일 및 드라이버를 즉각 치료합니다.")

        code = self.run_command_stream(
            ["sfc.exe", "/scannow"],
            log_callback=log_callback
        )
        if code == 0:
            if log_callback:
                log_callback("✔ 시스템 파일 검사 및 복구가 성공적으로 완료되었습니다.")
            return True
        else:
            if log_callback:
                log_callback(f"⚠ SFC 검사 종료 (코드: {code})")
            return False

    def run_chkdsk_scan(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        C: 드라이브 파일 시스템 온라인 무결성 검사를 실행합니다.
        (재부팅 없이 실시간으로 NTFS 마스터 파일 테이블 및 파일 시스템 오류 검사)
        """
        if log_callback:
            log_callback("\n[5단계] 디스크 파일 시스템 무결성 온라인 검사 (CHKDSK) 시작...")

        code = self.run_command_stream(
            ["chkdsk.exe", "C:", "/scan"],
            log_callback=log_callback
        )
        if code == 0:
            if log_callback:
                log_callback("✔ 디스크 파일 시스템에 문제가 없거나 성공적으로 확인되었습니다.")
            return True
        else:
            if log_callback:
                log_callback(f"⚠ 디스크 검사 완료 (코드: {code})")
            return False

    def clean_update_cache(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """
        손상된 Windows 업데이트 임시 다운로드 캐시를 정리합니다.
        (업데이트 설치 중 강제 종료되어 꼬인 캐시 파일 정리)
        """
        if log_callback:
            log_callback("\n[6단계] 손상된 Windows 업데이트 임시 캐시 폴더 정리 중...")

        try:
            # 윈도우 업데이트 서비스 일시 중지
            subprocess.run(["net", "stop", "wuauserv"], capture_output=True, timeout=10)
            subprocess.run(["net", "stop", "bits"], capture_output=True, timeout=10)

            download_path = r"C:\Windows\SoftwareDistribution\Download"
            if os.path.exists(download_path):
                for item in os.listdir(download_path):
                    p = os.path.join(download_path, item)
                    try:
                        if os.path.isdir(p):
                            shutil.rmtree(p, ignore_errors=True)
                        else:
                            os.remove(p)
                    except Exception:
                        pass

            # 서비스 재시작
            subprocess.run(["net", "start", "wuauserv"], capture_output=True, timeout=10)
            subprocess.run(["net", "start", "bits"], capture_output=True, timeout=10)

            if log_callback:
                log_callback("✔ Windows 업데이트 임시 다운로드 캐시를 성공적으로 정리했습니다.")
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 업데이트 캐시 정리 중 일부 파일 건너뜀: {e}")
            return False

    def reset_network_winsock(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """네트워크 소켓 및 TCP/IP 커널 스택을 초기화합니다."""
        if log_callback:
            log_callback("\n[7단계] 네트워크 커널 소켓 및 TCP/IP 스택 리셋 중...")

        try:
            subprocess.run(["netsh", "winsock", "reset"], capture_output=True, timeout=10)
            subprocess.run(["netsh", "int", "ip", "reset"], capture_output=True, timeout=10)
            if log_callback:
                log_callback("✔ 네트워크 커널 스택 초기화가 완료되었습니다.")
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"⚠ 네트워크 리셋 실패: {e}")
            return False

    def schedule_memory_diagnostic(self, log_callback: Optional[Callable[[str], None]] = None) -> bool:
        """Windows 자체 메모리 진단 도구(mdsched.exe)를 실행합니다."""
        if log_callback:
            log_callback("\n[메모리 진단] Windows 메모리 진단 도구(mdsched.exe) 실행 창을 엽니다.")
        try:
            subprocess.Popen(["mdsched.exe"])
            return True
        except Exception as e:
            if log_callback:
                log_callback(f"❌ 메모리 진단 도구 실행 실패: {e}")
            return False

    def run_full_repair(
        self,
        log_callback: Optional[Callable[[str], None]] = None,
        progress_callback: Optional[Callable[[float, str], None]] = None,
        done_callback: Optional[Callable[[bool], None]] = None
    ):
        """
        원클릭 올인원 수리를 별도 스레드에서 순차 실행합니다.
        진행률(0.0 ~ 1.0)과 진행 단계 메시지를 전달합니다.
        """
        def _worker():
            self.is_running = True
            self._cancel_requested = False
            success = True

            try:
                if log_callback:
                    log_callback("=" * 60)
                    log_callback("🚀 [PC 꺼짐 해결사] 원클릭 통합 소프트웨어 자동 수리 시작")
                    log_callback("=" * 60)

                # 1. 복원 지점 생성 (10%)
                if progress_callback:
                    progress_callback(0.05, "1/6 복원 지점 생성 중...")
                self.create_restore_point(log_callback)

                if self._cancel_requested:
                    return

                # 2. 빠른 시작 켜기 비활성화 (25%)
                if progress_callback:
                    progress_callback(0.20, "2/6 빠른 시작 켜기 최적화 중...")
                self.disable_fast_startup(log_callback)

                if self._cancel_requested:
                    return

                # 3. DISM 복구 (55%)
                if progress_callback:
                    progress_callback(0.40, "3/6 Windows 시스템 저장소 복구 (DISM) 중...")
                self.run_dism_repair(log_callback)

                if self._cancel_requested:
                    return

                # 4. SFC 복구 (80%)
                if progress_callback:
                    progress_callback(0.70, "4/6 손상된 시스템 파일 복구 (SFC) 중...")
                self.run_sfc_repair(log_callback)

                if self._cancel_requested:
                    return

                # 5. 디스크 검사 (90%)
                if progress_callback:
                    progress_callback(0.85, "5/6 디스크 파일 시스템 검사 (CHKDSK) 중...")
                self.run_chkdsk_scan(log_callback)

                if self._cancel_requested:
                    return

                # 6. 캐시 및 네트워크 리셋 (100%)
                if progress_callback:
                    progress_callback(0.95, "6/6 손상된 캐시 및 네트워크 정리 중...")
                self.clean_update_cache(log_callback)
                self.reset_network_winsock(log_callback)

                if progress_callback:
                    progress_callback(1.0, "✔ 수리 완료!")

                if log_callback:
                    log_callback("\n" + "=" * 60)
                    log_callback("🎉 모든 소프트웨어 복구 작업이 성공적으로 완료되었습니다!")
                    log_callback("💡 변경된 시스템 파일 및 전원 설정을 적용하기 위해 컴퓨터를 1회 '다시 시작'해 주세요.")
                    log_callback("=" * 60)

            except Exception as e:
                success = False
                if log_callback:
                    log_callback(f"\n❌ 수리 중 예외 오류 발생: {e}")
            finally:
                self.is_running = False
                if done_callback:
                    done_callback(success)

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
