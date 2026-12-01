# -*- coding: utf-8 -*-
"""
애플리케이션 중앙 컨트롤러 (AppController)
- View(ui/)와 Core(core/) 사이의 모든 상태, 스레드, 캐시, 권한 분리 실행, 보고서 내보내기를 조율합니다.
- 동시 수리 실행 방지 락(Lock)을 통해 버튼 연타로 인한 시스템 충돌을 원천 차단합니다.
"""

import os
from pathlib import Path
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple
import webbrowser

from core.analyzer import SystemShutdownAnalyzer
from core.data_loader import load_analysis_cache, save_analysis_cache
from core.hardware_advisor import (
    get_hardware_advice,
    get_hardware_menu_items,
    resolve_hardware_key,
)
from core.repair_engine import (
    ALLOWED_REPAIR_TASKS,
    SoftwareRepairEngine,
    get_task_command_preview,
    is_admin,
    run_elevated_task_isolated,
)
from core.report_generator import ReportGenerator
from history.store import HistoryStore


class AppController:
    def __init__(self, history_dir: Optional[Path] = None):
        self.analyzer = SystemShutdownAnalyzer()
        self.repair_engine = SoftwareRepairEngine()
        self.history_store = HistoryStore(history_dir=history_dir)
        self.current_analysis: Dict[str, Any] = load_analysis_cache() or {}
        self._busy_lock = threading.Lock()
        self._repair_busy = False
        self._cancel_event = threading.Event()

        # 드롭다운 레이블 <-> 내부 부품 키 양방향 매핑
        self._hw_menu_items: List[Tuple[str, str]] = get_hardware_menu_items()
        self._key_to_label: Dict[str, str] = dict(self._hw_menu_items)
        self._label_to_key: Dict[str, str] = {lbl: key for key, lbl in self._hw_menu_items}

    @property
    def is_admin_mode(self) -> bool:
        return is_admin()

    @property
    def is_repair_busy(self) -> bool:
        with self._busy_lock:
            return self._repair_busy

    def _try_acquire_repair(self) -> bool:
        with self._busy_lock:
            if self._repair_busy:
                return False
            self._repair_busy = True
            return True

    def _release_repair(self) -> None:
        with self._busy_lock:
            self._repair_busy = False

    # ------------------------------------------------------------------
    # 진단 및 캐시 관리
    # ------------------------------------------------------------------
    def get_cached_analysis(self) -> Optional[Dict[str, Any]]:
        return self.current_analysis if self.current_analysis else None

    def run_diagnosis_async(self, on_complete: Callable[[Dict[str, Any]], None]) -> None:
        """백그라운드 스레드에서 시스템 로그를 수집·분석하고 캐시 및 이력 JSON을 갱신합니다."""
        def _worker():
            data = self.analyzer.analyze(force_refresh=True)
            self.current_analysis = data
            save_analysis_cache(data)
            self.history_store.record_analysis(data)
            on_complete(data)

        threading.Thread(target=_worker, daemon=True).start()

    def get_history_infographic(self, days: int = 14) -> Dict[str, Any]:
        return self.history_store.build_infographic_summary(days=days)

    def clear_history(self) -> None:
        self.history_store.clear()

    def get_history_storage_path(self) -> str:
        return str(self.history_store.storage_path)

    # ------------------------------------------------------------------
    # 하드웨어 가이드 매핑 (드롭다운-본문 일관성 보장)
    # ------------------------------------------------------------------
    def get_hardware_dropdown_labels(self) -> List[str]:
        return [label for _, label in self._hw_menu_items]

    def get_hardware_label_for_component(self, component_key: str) -> str:
        resolved = resolve_hardware_key(component_key)
        return self._key_to_label.get(resolved, self._hw_menu_items[0][1] if self._hw_menu_items else resolved)

    def get_hardware_guide_by_label(self, label: str) -> Tuple[str, Dict[str, Any]]:
        key = self._label_to_key.get(label, "PSU_OR_POWER")
        return key, get_hardware_advice(key)

    def get_hardware_guide_by_component(self, component_key: str) -> Tuple[str, str, Dict[str, Any]]:
        resolved = resolve_hardware_key(component_key)
        label = self.get_hardware_label_for_component(resolved)
        return resolved, label, get_hardware_advice(resolved)

    # ------------------------------------------------------------------
    # 빠른 시작 상태 확인
    # ------------------------------------------------------------------
    def is_fast_startup_enabled(self) -> bool:
        return bool(self.current_analysis.get("system_state", {}).get("fast_startup_enabled", False))

    def get_fast_startup_task_id(self) -> str:
        """현재 상태에 따라 비활성화 또는 재활성화(원복) 작업 ID를 반환합니다."""
        return "disable_fast_startup" if self.is_fast_startup_enabled() else "enable_fast_startup"

    # ------------------------------------------------------------------
    # 최소 권한 기반 수리 작업 실행
    # ------------------------------------------------------------------
    def get_elevation_preview(self, task_id: str) -> str:
        return get_task_command_preview(task_id)

    def run_repair_task_async(
        self,
        task_id: str,
        log_callback: Callable[[str], None],
        progress_callback: Optional[Callable[[float, str], None]],
        done_callback: Callable[[bool], None],
    ) -> bool:
        """
        화이트리스트 수리 작업을 비동기로 실행합니다.
        - 이미 관리자 권한이면 현재 프로세스 워커 스레드에서 직접 실행
        - 일반 권한이면 메인 GUI를 재실행하지 않고 단발성 승격 워커(--run-task)만 실행
        """
        if task_id not in ALLOWED_REPAIR_TASKS:
            log_callback(f"❌ 허용되지 않은 수리 작업입니다: {task_id}")
            return False

        if not self._try_acquire_repair():
            log_callback("⚠ 이미 다른 수리 작업이 진행 중입니다. 완료 후 다시 시도해 주세요.")
            return False

        title = ALLOWED_REPAIR_TASKS[task_id]["title"]
        self._cancel_event.clear()

        def _worker():
            success = False
            try:
                if progress_callback:
                    progress_callback(0.05, f"[{title}] 실행 중...")
                log_callback(f"\n▶ [{title}] 작업을 시작합니다...")

                if is_admin():
                    success = self.repair_engine.execute_task_sync(
                        task_id,
                        log_callback=log_callback,
                        progress_callback=progress_callback,
                    )
                else:
                    log_callback("🛡️ 보안 모드: 메인 앱은 일반 권한을 유지하고, 지정된 수리 작업만 단발성 승격 워커로 실행합니다.")
                    success = run_elevated_task_isolated(
                        task_id,
                        log_callback=log_callback,
                        progress_callback=progress_callback,
                        cancel_event=self._cancel_event,
                    )

                if progress_callback:
                    progress_callback(1.0 if success else 0.0, "✔ 작업 완료" if success else "⚠ 작업 중단 또는 실패")
                log_callback(
                    f"✔ [{title}] 작업이 완료되었습니다."
                    if success
                    else f"⚠ [{title}] 작업이 취소되었거나 일부 실패했습니다."
                )
            except Exception as e:
                log_callback(f"❌ [{title}] 실행 중 오류 발생: {e}")
            finally:
                self._release_repair()
                done_callback(success)

        threading.Thread(target=_worker, daemon=True).start()
        return True

    def cancel_repair(self) -> None:
        self._cancel_event.set()
        self.repair_engine.cancel()

    def schedule_memory_diagnostic(self, log_callback: Callable[[str], None]) -> bool:
        return self.repair_engine.schedule_memory_diagnostic(log_callback=log_callback)

    # ------------------------------------------------------------------
    # 보고서 생성 (메모리 내 미리보기 & 안전한 파일 열기)
    # ------------------------------------------------------------------
    def build_preview_text(self) -> str:
        if not self.current_analysis:
            return "진단 데이터가 아직 없습니다. 상단의 [정밀 재진단]을 실행해 주세요."
        return ReportGenerator.build_text_report(self.current_analysis)

    def export_text_report(self, filepath: str) -> str:
        return ReportGenerator.generate_text_report(self.current_analysis, filepath)

    def export_html_report(self, filepath: str, open_in_browser: bool = True) -> str:
        saved = ReportGenerator.generate_html_report(self.current_analysis, filepath)
        if open_in_browser:
            self._open_file_safely(saved)
        return saved

    @staticmethod
    def _open_file_safely(filepath: str) -> None:
        """os.system 대신 안전한 표준 API로 생성된 HTML 파일을 엽니다."""
        try:
            webbrowser.open(Path(filepath).resolve().as_uri())
        except Exception:
            if hasattr(os, "startfile"):
                try:
                    os.startfile(filepath)  # type: ignore[attr-defined]
                except OSError:
                    pass
