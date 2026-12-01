# -*- coding: utf-8 -*-
r"""
진단 이력 JSON 저장소 및 날짜/시간대/원인별 인포그래픽 집계 모듈 (HistoryStore).
- 사용자 PC의 실제 이력 JSON은 Git 저장소 외부(%LOCALAPPDATA%\PCShutDownDoctor\history\)에
  격리 저장하여 실수로 Git에 커밋되는 것을 구조적으로 방지합니다.
- 동일 이벤트(발생시각 + BugCheck 코드)는 자동 중복 제거하며, 원자적 쓰기(.tmp -> replace)로
  파일 손상을 예방합니다.
"""

from collections import Counter
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


def default_history_dir() -> Path:
    """Git 워크스페이스 외부의 사용자 전용 이력 디렉터리를 반환합니다."""
    local_app_data = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP")
    if local_app_data:
        return Path(local_app_data) / "PCShutDownDoctor" / "history"
    return Path.home() / ".pc_shutdown_doctor" / "history"


class HistoryStore:
    MAX_SNAPSHOTS = 50
    MAX_EVENTS = 200

    def __init__(self, history_dir: Optional[Path] = None):
        self._dir = Path(history_dir) if history_dir is not None else default_history_dir()
        self._file = self._dir / "diagnosis_history.json"

    @property
    def storage_path(self) -> Path:
        return self._file

    def _empty_payload(self) -> Dict[str, Any]:
        return {"version": 1, "snapshots": [], "events": []}

    def load(self) -> Dict[str, Any]:
        """저장된 이력 JSON을 안전하게 로드합니다."""
        try:
            if not self._file.is_file():
                return self._empty_payload()
            with self._file.open("r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return self._empty_payload()
            return {
                "version": data.get("version", 1),
                "snapshots": data.get("snapshots", []) if isinstance(data.get("snapshots"), list) else [],
                "events": data.get("events", []) if isinstance(data.get("events"), list) else [],
            }
        except (OSError, json.JSONDecodeError):
            return self._empty_payload()

    def _save(self, payload: Dict[str, Any]) -> bool:
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            tmp = self._file.with_suffix(".tmp")
            with tmp.open("w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            tmp.replace(self._file)
            return True
        except OSError:
            return False

    def record_analysis(self, analysis: Dict[str, Any]) -> Dict[str, Any]:
        """
        진단 결과 스냅샷과 비정상 종료 이벤트들을 이력 JSON에 누적 저장합니다.
        동일한 (time, bugcheck_code_hex) 이벤트는 중복 저장하지 않습니다.
        """
        data = self.load()

        # 1. 진단 스냅샷 기록
        stats = analysis.get("statistics", {})
        snapshot = {
            "recorded_at": analysis.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "verdict": analysis.get("verdict", "UNKNOWN"),
            "verdict_title": analysis.get("verdict_title", ""),
            "confidence": analysis.get("confidence", "-"),
            "primary_component": analysis.get("primary_component", "UNKNOWN"),
            "crashes_24h": int(stats.get("crashes_24h", 0)),
            "crashes_7d": int(stats.get("crashes_7d", 0)),
            "minidump_count": int(stats.get("minidump_count", 0)),
        }
        snapshots: List[Dict[str, Any]] = data["snapshots"]
        snapshots.insert(0, snapshot)
        data["snapshots"] = snapshots[: self.MAX_SNAPSHOTS]

        # 2. 개별 이슈 이벤트 병합(중복 제거)
        existing_map: Dict[str, Dict[str, Any]] = {}
        for ev in data["events"]:
            key = f"{ev.get('time', '')}|{ev.get('bugcheck_code_hex', '')}"
            existing_map[key] = ev

        for ev in analysis.get("events_timeline", []):
            time_str = str(ev.get("time", "")).strip()
            if not time_str:
                continue
            code_hex = str(ev.get("bugcheck_code_hex", "0x00000000"))
            key = f"{time_str}|{code_hex}"

            date_part, hour_part, weekday_part = self._parse_time_parts(time_str)
            existing_map[key] = {
                "time": time_str,
                "date": date_part,
                "hour": hour_part,
                "weekday": weekday_part,
                "category": ev.get("category", "COMPLEX"),
                "component": ev.get("component", "UNKNOWN"),
                "bugcheck_code_hex": code_hex,
                "title": ev.get("title", ""),
                "faulting_driver": ev.get("faulting_driver"),
                "summary": ev.get("summary", ""),
            }

        merged_events = sorted(
            existing_map.values(),
            key=lambda x: x.get("time", ""),
            reverse=True,
        )[: self.MAX_EVENTS]
        data["events"] = merged_events

        self._save(data)
        return data

    def clear(self) -> None:
        try:
            if self._file.is_file():
                self._file.unlink()
        except OSError:
            pass

    @staticmethod
    def _parse_time_parts(time_str: str):
        weekdays = ["월", "화", "수", "목", "금", "토", "일"]
        try:
            dt = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
            return dt.strftime("%Y-%m-%d"), dt.hour, weekdays[dt.weekday()]
        except ValueError:
            return time_str[:10], -1, "-"

    def build_infographic_summary(self, days: int = 14, reference_now: Optional[datetime] = None) -> Dict[str, Any]:
        """
        대시보드 인포그래픽 렌더링용 집계 데이터를 생성합니다:
        - daily_counts: 최근 N일 날짜별 발생 건수 [(MM-DD, count), ...]
        - period_counts: 시간대별 발생 분포 (새벽/오전/오후/저녁)
        - category_counts: 원인 유형별 건수 (HARDWARE/SOFTWARE/COMPLEX/USER_ACTION)
        - top_components: 빈도 높은 의심 부품 Top 5
        - total_events / total_snapshots / last_recorded_at
        """
        data = self.load()
        events = data["events"]
        snapshots = data["snapshots"]

        now = reference_now or datetime.now()
        date_keys = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(days - 1, -1, -1)]
        date_counter = Counter(ev.get("date", "") for ev in events)
        daily_counts = [(d[5:], int(date_counter.get(d, 0))) for d in date_keys]

        period_buckets = {
            "새벽 (00-05)": 0,
            "오전 (06-11)": 0,
            "오후 (12-17)": 0,
            "저녁 (18-23)": 0,
        }
        category_counter: Counter = Counter()
        component_counter: Counter = Counter()

        for ev in events:
            hour = ev.get("hour", -1)
            if isinstance(hour, int) and 0 <= hour <= 23:
                if hour < 6:
                    period_buckets["새벽 (00-05)"] += 1
                elif hour < 12:
                    period_buckets["오전 (06-11)"] += 1
                elif hour < 18:
                    period_buckets["오후 (12-17)"] += 1
                else:
                    period_buckets["저녁 (18-23)"] += 1

            category_counter[ev.get("category", "COMPLEX")] += 1
            comp = ev.get("component", "UNKNOWN")
            if comp and comp != "USER":
                component_counter[comp] += 1

        return {
            "total_events": len(events),
            "total_snapshots": len(snapshots),
            "last_recorded_at": snapshots[0].get("recorded_at") if snapshots else "-",
            "daily_counts": daily_counts,
            "period_counts": list(period_buckets.items()),
            "category_counts": {
                "HARDWARE": int(category_counter.get("HARDWARE", 0)),
                "SOFTWARE": int(category_counter.get("SOFTWARE", 0)),
                "COMPLEX": int(category_counter.get("COMPLEX", 0)),
                "USER_ACTION": int(category_counter.get("USER_ACTION", 0)),
            },
            "top_components": component_counter.most_common(5),
            "recent_snapshots": snapshots[:10],
            "events": events,
        }
