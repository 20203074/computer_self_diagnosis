# -*- coding: utf-8 -*-
r"""
진단 이력 로컬 SQLite 저장소 및 날짜/시간대/원인별 인포그래픽 집계 모듈 (HistoryStore).
- Python 표준 라이브러리 sqlite3 기반으로 별도 의존성·용량 증가 없이 동작합니다.
- 사용자 PC의 실제 이력 DB는 Git 저장소 외부(%LOCALAPPDATA%\PCShutDownDoctor\history\diagnosis_history.db)에
  격리 저장하여 개인 로그가 Git에 유출되는 것을 구조적으로 방지합니다.
- 기존 diagnosis_history.json이 존재하면 최초 실행 시 SQLite로 자동 마이그레이션합니다.
- 수리 작업 이력(repairs 테이블)을 함께 기록하여 수리 전/후 크래시 빈도 비교 및 기간·원인 유형별 필터링을 지원합니다.
"""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterator, List, Optional, Tuple


def default_history_dir() -> Path:
    """Git 워크스페이스 외부의 사용자 전용 이력 디렉터리를 반환합니다."""
    local_app_data = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP")
    if local_app_data:
        return Path(local_app_data) / "PCShutDownDoctor" / "history"
    return Path.home() / ".pc_shutdown_doctor" / "history"


class HistoryStore:
    MAX_SNAPSHOTS = 200
    MAX_EVENTS = 1000
    MAX_REPAIRS = 200

    def __init__(self, history_dir: Optional[Path] = None):
        self._dir = Path(history_dir) if history_dir is not None else default_history_dir()
        self._db_file = self._dir / "diagnosis_history.db"
        self._legacy_json_file = self._dir / "diagnosis_history.json"
        self._initialized = False

    @property
    def storage_path(self) -> Path:
        return self._db_file

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """트랜잭션 커밋/롤백 및 Windows 파일 잠금 방지를 위한 명시적 close를 보장합니다."""
        self._dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_file), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _ensure_initialized(self) -> None:
        if self._initialized and self._db_file.is_file():
            return
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    verdict_title TEXT NOT NULL DEFAULT '',
                    confidence TEXT NOT NULL DEFAULT '-',
                    primary_component TEXT NOT NULL DEFAULT 'UNKNOWN',
                    crashes_24h INTEGER NOT NULL DEFAULT 0,
                    crashes_7d INTEGER NOT NULL DEFAULT 0,
                    minidump_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_recorded_at ON snapshots(recorded_at DESC);

                CREATE TABLE IF NOT EXISTS events (
                    event_key TEXT PRIMARY KEY,
                    time TEXT NOT NULL,
                    date TEXT NOT NULL,
                    hour INTEGER NOT NULL DEFAULT -1,
                    weekday TEXT NOT NULL DEFAULT '-',
                    category TEXT NOT NULL DEFAULT 'COMPLEX',
                    component TEXT NOT NULL DEFAULT 'UNKNOWN',
                    bugcheck_code_hex TEXT NOT NULL DEFAULT '0x00000000',
                    title TEXT NOT NULL DEFAULT '',
                    faulting_driver TEXT,
                    summary TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_events_time ON events(time DESC);
                CREATE INDEX IF NOT EXISTS idx_events_date ON events(date);
                CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);

                CREATE TABLE IF NOT EXISTS repairs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    executed_at TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    task_title TEXT NOT NULL,
                    success INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_repairs_executed_at ON repairs(executed_at DESC);
                """
            )
            self._migrate_legacy_json_if_needed(conn)
        self._initialized = True

    def _migrate_legacy_json_if_needed(self, conn: sqlite3.Connection) -> None:
        """기존 diagnosis_history.json이 있고 DB가 비어 있으면 1회 자동 마이그레이션합니다."""
        if not self._legacy_json_file.is_file():
            return
        cur = conn.execute("SELECT COUNT(*) FROM events")
        ev_cnt = cur.fetchone()[0]
        cur2 = conn.execute("SELECT COUNT(*) FROM snapshots")
        snap_cnt = cur2.fetchone()[0]
        if ev_cnt > 0 or snap_cnt > 0:
            return

        try:
            with self._legacy_json_file.open("r", encoding="utf-8") as f:
                legacy = json.load(f)
            if not isinstance(legacy, dict):
                return
        except (OSError, json.JSONDecodeError):
            return

        for snap in reversed(legacy.get("snapshots", []) or []):
            if not isinstance(snap, dict):
                continue
            conn.execute(
                """
                INSERT INTO snapshots (
                    recorded_at, verdict, verdict_title, confidence,
                    primary_component, crashes_24h, crashes_7d, minidump_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(snap.get("recorded_at", "")),
                    str(snap.get("verdict", "UNKNOWN")),
                    str(snap.get("verdict_title", "")),
                    str(snap.get("confidence", "-")),
                    str(snap.get("primary_component", "UNKNOWN")),
                    int(snap.get("crashes_24h", 0) or 0),
                    int(snap.get("crashes_7d", 0) or 0),
                    int(snap.get("minidump_count", 0) or 0),
                ),
            )

        for ev in legacy.get("events", []) or []:
            if not isinstance(ev, dict):
                continue
            time_str = str(ev.get("time", "")).strip()
            if not time_str:
                continue
            code_hex = str(ev.get("bugcheck_code_hex", "0x00000000"))
            date_part, hour_part, weekday_part = self._parse_time_parts(time_str)
            conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    event_key, time, date, hour, weekday, category,
                    component, bugcheck_code_hex, title, faulting_driver, summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"{time_str}|{code_hex}",
                    time_str,
                    str(ev.get("date") or date_part),
                    int(ev.get("hour") if isinstance(ev.get("hour"), int) else hour_part),
                    str(ev.get("weekday") or weekday_part),
                    str(ev.get("category", "COMPLEX")),
                    str(ev.get("component", "UNKNOWN")),
                    code_hex,
                    str(ev.get("title", "")),
                    ev.get("faulting_driver"),
                    str(ev.get("summary", "")),
                ),
            )

        try:
            migrated_backup = self._legacy_json_file.with_suffix(".json.migrated")
            if not migrated_backup.exists():
                self._legacy_json_file.replace(migrated_backup)
        except OSError:
            pass

    @staticmethod
    def _row_to_snapshot(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "recorded_at": row["recorded_at"],
            "verdict": row["verdict"],
            "verdict_title": row["verdict_title"],
            "confidence": row["confidence"],
            "primary_component": row["primary_component"],
            "crashes_24h": int(row["crashes_24h"]),
            "crashes_7d": int(row["crashes_7d"]),
            "minidump_count": int(row["minidump_count"]),
        }

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "time": row["time"],
            "date": row["date"],
            "hour": int(row["hour"]),
            "weekday": row["weekday"],
            "category": row["category"],
            "component": row["component"],
            "bugcheck_code_hex": row["bugcheck_code_hex"],
            "title": row["title"],
            "faulting_driver": row["faulting_driver"],
            "summary": row["summary"],
        }

    @staticmethod
    def _row_to_repair(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": int(row["id"]),
            "executed_at": row["executed_at"],
            "task_id": row["task_id"],
            "task_title": row["task_title"],
            "success": bool(row["success"]),
            "notes": row["notes"],
        }

    def load(self) -> Dict[str, Any]:
        """저장된 전체 스냅샷, 이벤트, 수리 이력을 로드합니다."""
        try:
            self._ensure_initialized()
            with self._connect() as conn:
                snaps = [
                    self._row_to_snapshot(r)
                    for r in conn.execute(
                        "SELECT * FROM snapshots ORDER BY id DESC LIMIT ?", (self.MAX_SNAPSHOTS,)
                    ).fetchall()
                ]
                evs = [
                    self._row_to_event(r)
                    for r in conn.execute(
                        "SELECT * FROM events ORDER BY time DESC LIMIT ?", (self.MAX_EVENTS,)
                    ).fetchall()
                ]
                reps = [
                    self._row_to_repair(r)
                    for r in conn.execute(
                        "SELECT * FROM repairs ORDER BY executed_at DESC, id DESC LIMIT ?",
                        (self.MAX_REPAIRS,),
                    ).fetchall()
                ]
            return {
                "version": 2,
                "backend": "sqlite3",
                "snapshots": snaps,
                "events": evs,
                "repairs": reps,
            }
        except sqlite3.Error:
            return {"version": 2, "backend": "sqlite3", "snapshots": [], "events": [], "repairs": []}

    def record_analysis(self, analysis: Dict[str, Any]) -> Dict[str, Any]:
        """
        진단 결과 스냅샷과 비정상 종료 이벤트들을 SQLite에 트랜잭션으로 저장합니다.
        동일한 (time, bugcheck_code_hex) 이벤트는 PRIMARY KEY로 자동 중복 제거됩니다.
        """
        self._ensure_initialized()
        stats = analysis.get("statistics", {})
        recorded_at = str(analysis.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO snapshots (
                    recorded_at, verdict, verdict_title, confidence,
                    primary_component, crashes_24h, crashes_7d, minidump_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    recorded_at,
                    str(analysis.get("verdict", "UNKNOWN")),
                    str(analysis.get("verdict_title", "")),
                    str(analysis.get("confidence", "-")),
                    str(analysis.get("primary_component", "UNKNOWN")),
                    int(stats.get("crashes_24h", 0) or 0),
                    int(stats.get("crashes_7d", 0) or 0),
                    int(stats.get("minidump_count", 0) or 0),
                ),
            )
            conn.execute(
                """
                DELETE FROM snapshots
                WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT ?)
                """,
                (self.MAX_SNAPSHOTS,),
            )

            for ev in analysis.get("events_timeline", []):
                time_str = str(ev.get("time", "")).strip()
                if not time_str:
                    continue
                code_hex = str(ev.get("bugcheck_code_hex", "0x00000000"))
                key = f"{time_str}|{code_hex}"
                date_part, hour_part, weekday_part = self._parse_time_parts(time_str)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO events (
                        event_key, time, date, hour, weekday, category,
                        component, bugcheck_code_hex, title, faulting_driver, summary
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        time_str,
                        date_part,
                        hour_part,
                        weekday_part,
                        str(ev.get("category", "COMPLEX")),
                        str(ev.get("component", "UNKNOWN")),
                        code_hex,
                        str(ev.get("title", "")),
                        ev.get("faulting_driver"),
                        str(ev.get("summary", "")),
                    ),
                )

            conn.execute(
                """
                DELETE FROM events
                WHERE event_key NOT IN (SELECT event_key FROM events ORDER BY time DESC LIMIT ?)
                """,
                (self.MAX_EVENTS,),
            )

        return self.load()

    def record_repair_action(
        self,
        task_id: str,
        task_title: str,
        success: bool,
        executed_at: Optional[str] = None,
        notes: str = "",
    ) -> Dict[str, Any]:
        """수리 작업 실행 이력을 저장합니다(수리 전/후 크래시 빈도 비교 기준점)."""
        self._ensure_initialized()
        ts = executed_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO repairs (executed_at, task_id, task_title, success, notes)
                VALUES (?, ?, ?, ?, ?)
                """,
                (ts, task_id, task_title, 1 if success else 0, notes or ""),
            )
            conn.execute(
                """
                DELETE FROM repairs
                WHERE id NOT IN (SELECT id FROM repairs ORDER BY executed_at DESC, id DESC LIMIT ?)
                """,
                (self.MAX_REPAIRS,),
            )
        return {
            "executed_at": ts,
            "task_id": task_id,
            "task_title": task_title,
            "success": bool(success),
            "notes": notes or "",
        }

    def query_events(
        self,
        days: Optional[int] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        category: Optional[str] = None,
        reference_now: Optional[datetime] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """기간(days 또는 start_date~end_date)과 원인 유형(category)으로 SQL 필터 조회합니다."""
        self._ensure_initialized()
        where_clauses: List[str] = []
        params: List[Any] = []
        now = reference_now or datetime.now()

        if start_date:
            where_clauses.append("date >= ?")
            params.append(start_date[:10])
        elif days is not None and days > 0:
            cutoff = (now - timedelta(days=days - 1)).strftime("%Y-%m-%d")
            where_clauses.append("date >= ?")
            params.append(cutoff)

        if end_date:
            where_clauses.append("date <= ?")
            params.append(end_date[:10])

        if category and category != "ALL":
            where_clauses.append("category = ?")
            params.append(category)

        sql = "SELECT * FROM events"
        if where_clauses:
            sql += " WHERE " + " AND ".join(where_clauses)
        sql += " ORDER BY time DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_before_after_repair_comparison(
        self,
        window_days: int = 7,
        reference_now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        가장 최근 성공한 소프트웨어 수리를 기준으로
        수리 전 N일 vs 수리 후 N일(또는 경과 기간) 크래시 빈도를 비교합니다.
        (사용자 전원 버튼 강제 종료 USER_ACTION 이벤트는 제외)
        """
        self._ensure_initialized()
        now = reference_now or datetime.now()

        with self._connect() as conn:
            repair_row = conn.execute(
                """
                SELECT * FROM repairs
                WHERE success = 1
                ORDER BY CASE WHEN task_id = 'full_repair' THEN 0 ELSE 1 END,
                         executed_at DESC, id DESC
                LIMIT 1
                """
            ).fetchone()
            if repair_row is None:
                return {
                    "has_repair": False,
                    "window_days": window_days,
                    "summary_text": "완료된 소프트웨어 수리 기록이 없어 수리 전/후 비교 데이터가 아직 없습니다.",
                }

            repair = self._row_to_repair(repair_row)
            try:
                repair_dt = datetime.strptime(repair["executed_at"], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                return {
                    "has_repair": False,
                    "window_days": window_days,
                    "summary_text": "수리 일시 형식을 해석할 수 없습니다.",
                }

            before_start = (repair_dt - timedelta(days=window_days)).strftime("%Y-%m-%d %H:%M:%S")
            repair_str = repair_dt.strftime("%Y-%m-%d %H:%M:%S")
            after_end_dt = min(now, repair_dt + timedelta(days=window_days))
            after_end = after_end_dt.strftime("%Y-%m-%d %H:%M:%S")

            before_count = conn.execute(
                """
                SELECT COUNT(*) FROM events
                WHERE time >= ? AND time < ? AND category != 'USER_ACTION'
                """,
                (before_start, repair_str),
            ).fetchone()[0]

            after_count = conn.execute(
                """
                SELECT COUNT(*) FROM events
                WHERE time >= ? AND time <= ? AND category != 'USER_ACTION'
                """,
                (repair_str, after_end),
            ).fetchone()[0]

        elapsed_after_days = max((after_end_dt - repair_dt).total_seconds() / 86400.0, 0.0)
        before_rate = round(before_count / float(max(window_days, 1)), 2)
        after_denom = max(elapsed_after_days, 1.0)
        after_rate = round(after_count / after_denom, 2)

        if before_count == 0 and after_count == 0:
            trend = "STABLE"
            change_pct: Optional[float] = 0.0
            summary_text = (
                f"최근 수리({repair['executed_at']} · {repair['task_title']}) 전후 {window_days}일간 크래시 0건으로 안정적입니다."
            )
        elif before_count > 0 and after_count == 0:
            trend = "IMPROVED"
            change_pct = -100.0
            summary_text = (
                f"수리 전 {window_days}일 {before_count}건 → 수리 후 0건 (크래시 미발생 · 안정화 추세)"
            )
        elif before_count == 0 and after_count > 0:
            trend = "WORSENED"
            change_pct = None
            summary_text = (
                f"수리 전 0건 → 수리 후 {after_count}건 발생 (하드웨어 결함 정밀 점검 권장)"
            )
        else:
            pct = round(((after_rate - before_rate) / before_rate) * 100.0, 1) if before_rate > 0 else 0.0
            change_pct = pct
            if pct < -15.0:
                trend = "IMPROVED"
                summary_text = (
                    f"수리 전 {before_count}건(일 {before_rate}회) → 수리 후 {after_count}건(일 {after_rate}회) · 빈도 {abs(pct):.0f}% 감소"
                )
            elif pct > 15.0:
                trend = "WORSENED"
                summary_text = (
                    f"수리 전 {before_count}건(일 {before_rate}회) → 수리 후 {after_count}건(일 {after_rate}회) · 빈도 증가(하드웨어 의심)"
                )
            else:
                trend = "UNCHANGED"
                summary_text = (
                    f"수리 전 {before_count}건 → 수리 후 {after_count}건 (큰 변화 없음 · 하드웨어 교차 점검 권장)"
                )

        return {
            "has_repair": True,
            "repair": repair,
            "window_days": window_days,
            "before_count": int(before_count),
            "after_count": int(after_count),
            "before_daily_rate": before_rate,
            "after_daily_rate": after_rate,
            "elapsed_after_days": round(elapsed_after_days, 2),
            "change_pct": change_pct,
            "trend": trend,
            "summary_text": summary_text,
        }

    def clear(self) -> None:
        """저장된 진단 스냅샷·이벤트·수리 이력을 모두 초기화합니다."""
        try:
            self._ensure_initialized()
            with self._connect() as conn:
                conn.execute("DELETE FROM snapshots")
                conn.execute("DELETE FROM events")
                conn.execute("DELETE FROM repairs")
        except sqlite3.Error:
            pass

    @staticmethod
    def _parse_time_parts(time_str: str) -> Tuple[str, int, str]:
        weekdays = ["월", "화", "수", "목", "금", "토", "일"]
        try:
            dt = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
            return dt.strftime("%Y-%m-%d"), dt.hour, weekdays[dt.weekday()]
        except ValueError:
            return time_str[:10], -1, "-"

    def build_infographic_summary(
        self,
        days: int = 14,
        reference_now: Optional[datetime] = None,
        category: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        대시보드 인포그래픽 렌더링용 SQLite 집계 데이터를 생성합니다.
        - days=0 이면 전체 기간 조회, 양수이면 최근 N일 필터링
        - category 지정 시 해당 원인 유형만 필터링
        - 수리 전/후 크래시 빈도 비교(repair_comparison) 포함
        """
        data = self.load()
        snapshots = data["snapshots"]
        repairs = data["repairs"]
        all_events = data["events"]

        now = reference_now or datetime.now()
        filter_days = days if days and days > 0 else None
        filtered_events = self.query_events(
            days=filter_days,
            start_date=start_date,
            end_date=end_date,
            category=category,
            reference_now=now,
            limit=self.MAX_EVENTS,
        )

        chart_days = days if days and days > 0 else 14
        if start_date and end_date:
            try:
                s_dt = datetime.strptime(start_date[:10], "%Y-%m-%d")
                e_dt = datetime.strptime(end_date[:10], "%Y-%m-%d")
                span = max(1, min((e_dt - s_dt).days + 1, 60))
                date_keys = [(s_dt + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(span)]
            except ValueError:
                date_keys = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(chart_days - 1, -1, -1)]
        else:
            date_keys = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(chart_days - 1, -1, -1)]

        date_counter = Counter(ev.get("date", "") for ev in filtered_events)
        daily_counts = [(d[5:], int(date_counter.get(d, 0))) for d in date_keys]

        period_buckets = {
            "새벽 (00-05)": 0,
            "오전 (06-11)": 0,
            "오후 (12-17)": 0,
            "저녁 (18-23)": 0,
        }
        category_counter: Counter = Counter()
        component_counter: Counter = Counter()

        for ev in filtered_events:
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

        repair_comparison = self.get_before_after_repair_comparison(
            window_days=7, reference_now=now
        )

        return {
            "backend": "sqlite3",
            "total_events": len(filtered_events),
            "total_all_events": len(all_events),
            "total_snapshots": len(snapshots),
            "total_repairs": len(repairs),
            "last_recorded_at": snapshots[0].get("recorded_at") if snapshots else "-",
            "filter_days": days,
            "filter_category": category or "ALL",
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
            "repairs": repairs[:15],
            "repair_comparison": repair_comparison,
            "events": filtered_events,
        }
