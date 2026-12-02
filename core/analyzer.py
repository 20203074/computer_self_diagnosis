# -*- coding: utf-8 -*-
"""
시스템 꺼짐 원인 정밀 진단 분석 엔진 (Diagnostic Analyzer)
- Windows 이벤트 로그(Kernel-Power 41, Event 6008, WER 1001, WHEA, Thermal Shutdown 86/125) 수집
- 시스템 하드웨어 사양(OS/빌드/업타임, CPU, GPU+드라이버 버전, RAM, 메인보드) 자동 수집
- 시간 윈도우(±60초) 기반 드라이버 매칭 + 미니덤프(.dmp) 경량 드라이버 보조 스캔
- 점수 기반 의심 부품 우선순위 산정
"""

from collections import defaultdict
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from core.data_loader import load_bugcheck_database, load_known_drivers


class SystemShutdownAnalyzer:
    def __init__(self):
        self.raw_data: Dict[str, Any] = {}
        self.last_analysis: Optional[Dict[str, Any]] = None

    def collect_system_logs(self) -> Dict[str, Any]:
        """PowerShell(읽기 전용)을 통해 Windows 이벤트 로그 및 시스템 사양/진단 정보를 수집합니다."""
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        minidump_dir = os.path.join(system_root, "Minidump").replace("'", "''")

        ps_script = f"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'

$result = @{{
    KernelPower = @()
    UnexpectedShutdowns = @()
    BugChecks = @()
    WheaErrors = @()
    ThermalEvents = @()
    Disks = @()
    FastStartup = $null
    Minidumps = @()
    SystemInfo = @{{}}
}}

# 1. Kernel-Power (Event ID 41)
$kpEvents = Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41}} -MaxEvents 25
if ($kpEvents) {{
    $result.KernelPower = @($kpEvents | ForEach-Object {{
        $xml = [xml]$_.ToXml()
        @{{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            BugcheckCode = ($xml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'BugcheckCode' }}).'#text'
            BugcheckParam1 = ($xml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'BugcheckParameter1' }}).'#text'
            BugcheckParam2 = ($xml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'BugcheckParameter2' }}).'#text'
            BugcheckParam3 = ($xml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'BugcheckParameter3' }}).'#text'
            BugcheckParam4 = ($xml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'BugcheckParameter4' }}).'#text'
            PowerButtonTimestamp = ($xml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'PowerButtonTimestamp' }}).'#text'
        }}
    }})
}}

# 2. Unexpected Shutdowns (Event ID 6008)
$unexpEvents = Get-WinEvent -FilterHashtable @{{LogName='System'; Id=6008}} -MaxEvents 15
if ($unexpEvents) {{
    $result.UnexpectedShutdowns = @($unexpEvents | ForEach-Object {{
        @{{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Message = $_.Message
        }}
    }})
}}

# 3. BugCheck WER (Event ID 1001)
$bcEvents = Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'}} -MaxEvents 15
if ($bcEvents) {{
    $result.BugChecks = @($bcEvents | ForEach-Object {{
        @{{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Message = $_.Message
        }}
    }})
}}

# 4. WHEA-Logger (하드웨어 에러)
$whea = Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'}} -MaxEvents 10
if ($whea) {{
    $result.WheaErrors = @($whea | ForEach-Object {{
        @{{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Id = $_.Id
            Message = $_.Message
        }}
    }})
}}

# 5. 과열 긴급 셧다운 (Kernel-Power Event ID 86 / 125)
$thermal = Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=86,125}} -MaxEvents 10
if ($thermal) {{
    $result.ThermalEvents = @($thermal | ForEach-Object {{
        @{{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Id = $_.Id
            Message = $_.Message
        }}
    }})
}}

# 6. Fast Startup 레지스트리 상태 (읽기 전용)
$fs = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' -Name 'HiberbootEnabled'
if ($fs) {{
    $result.FastStartup = $fs.HiberbootEnabled
}}

# 7. 디스크 드라이브 SMART 상태
$disks = Get-PhysicalDisk
if ($disks) {{
    $result.Disks = @($disks | ForEach-Object {{
        @{{
            FriendlyName = $_.FriendlyName
            MediaType = $_.MediaType
            OperationalStatus = $_.OperationalStatus
            HealthStatus = $_.HealthStatus
            SizeGB = [math]::Round($_.Size / 1GB, 1)
        }}
    }})
}}

# 8. 미니덤프 파일 목록
if (Test-Path '{minidump_dir}') {{
    $dumps = Get-ChildItem '{minidump_dir}\\*.dmp' | Sort-Object LastWriteTime -Descending | Select-Object -First 10
    if ($dumps) {{
        $result.Minidumps = @($dumps | ForEach-Object {{
            @{{
                Name = $_.Name
                FullName = $_.FullName
                LastWriteTime = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
                SizeKB = [math]::Round($_.Length / 1KB, 1)
            }}
        }})
    }}
}}

# 9. 기본 시스템 하드웨어 및 OS 사양
$osObj = Get-CimInstance Win32_OperatingSystem
$cpuObj = Get-CimInstance Win32_Processor | Select-Object -First 1
$gpuObjs = Get-CimInstance Win32_VideoController
$csObj = Get-CimInstance Win32_ComputerSystem
$boardObj = Get-CimInstance Win32_BaseBoard | Select-Object -First 1

$uptimeHours = $null
if ($osObj -and $osObj.LastBootUpTime) {{
    $uptimeHours = [math]::Round(((Get-Date) - $osObj.LastBootUpTime).TotalHours, 1)
}}

$gpuList = @()
if ($gpuObjs) {{
    $gpuList = @($gpuObjs | ForEach-Object {{
        @{{
            Name = $_.Name
            DriverVersion = $_.DriverVersion
        }}
    }})
}}

$result.SystemInfo = @{{
    OS = if ($osObj) {{ "$($osObj.Caption) (Build $($osObj.BuildNumber))" }} else {{ "확인 불가" }}
    UptimeHours = $uptimeHours
    CPU = if ($cpuObj) {{ $cpuObj.Name.Trim() }} else {{ "확인 불가" }}
    RAM_GB = if ($csObj -and $csObj.TotalPhysicalMemory) {{ [math]::Round($csObj.TotalPhysicalMemory / 1GB, 1) }} else {{ $null }}
    Mainboard = if ($boardObj) {{ "$($boardObj.Manufacturer) $($boardObj.Product)".Trim() }} else {{ "확인 불가" }}
    GPUs = $gpuList
}}

$result | ConvertTo-Json -Depth 5 -Compress
"""
        startupinfo = None
        if hasattr(subprocess, "STARTUPINFO"):
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = 0

        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                startupinfo=startupinfo,
            )
            raw = res.stdout.strip()
            self.raw_data = json.loads(raw) if raw else {}
        except Exception as e:
            self.raw_data = {"error": str(e)}

        return self.raw_data

    @staticmethod
    def _ensure_list(value: Any) -> List[Dict[str, Any]]:
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            return [value]
        return []

    @staticmethod
    def inspect_minidump_for_driver(
        dmp_path: str,
        known_drivers: Dict[str, Dict[str, Any]],
        max_bytes: int = 2 * 1024 * 1024,
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """
        미니덤프(.dmp) 파일 헤더(PAGEDUMP/PAGEDU64)를 검증하고
        최대 2MB 범위에서 알려진 충돌 드라이버 모듈명을 경량 스캔합니다.
        """
        if not dmp_path:
            return None, None
        path = Path(dmp_path)
        if not path.is_file():
            return None, None
        try:
            with path.open("rb") as f:
                blob = f.read(max_bytes)
        except OSError:
            return None, None

        if len(blob) < 8 or not (blob.startswith(b"PAGEDUMP") or blob.startswith(b"PAGEDU64")):
            return None, None

        lower_ascii = blob.lower()
        for drv_name, drv_info in known_drivers.items():
            # ntoskrnl.exe는 거의 모든 덤프에 공통 포함되므로 마지막 후보로만 취급
            if drv_name == "ntoskrnl.exe":
                continue
            if drv_name.encode("ascii", errors="ignore") in lower_ascii:
                return drv_name, drv_info
            if drv_name.encode("utf-16le", errors="ignore") in blob.lower():
                return drv_name, drv_info

        return None, None

    @staticmethod
    def _extract_driver_for_event(
        event_time_str: str,
        bugcheck_list: List[Dict[str, Any]],
        known_drivers: Dict[str, Dict[str, Any]],
        window_seconds: int = 60,
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """
        Kernel-Power 이벤트와 시간대(기본 ±60초)가 일치하는 WER 이벤트에서만
        원인 드라이버를 추출합니다. (과거 무관한 크래시 드라이버가 섞이는 오진 방지)
        """
        if not event_time_str:
            return None, None

        try:
            event_dt = datetime.strptime(event_time_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None, None

        for bc in bugcheck_list:
            bc_time = bc.get("Time", "")
            bc_msg = bc.get("Message", "")
            if not bc_time or not bc_msg:
                continue
            try:
                bc_dt = datetime.strptime(bc_time, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue

            if abs((event_dt - bc_dt).total_seconds()) > window_seconds:
                continue

            candidates = re.findall(r"([a-zA-Z0-9_\-]+\.(?:sys|exe|dll))", bc_msg, re.IGNORECASE)
            lowered = [c.lower() for c in candidates]
            for cand in lowered:
                if cand in known_drivers:
                    return cand, known_drivers[cand]
            for cand in lowered:
                if cand.endswith(".sys"):
                    return cand, None

        return None, None

    def analyze(self, force_refresh: bool = True) -> Dict[str, Any]:
        """수집된 데이터를 심층 분석하여 원인, 하드웨어/소프트웨어 분류, 교체/수리 지침을 도출합니다."""
        if force_refresh or not self.raw_data:
            self.collect_system_logs()

        bugcheck_db = load_bugcheck_database()
        known_drivers = load_known_drivers()

        kp_list = self._ensure_list(self.raw_data.get("KernelPower"))
        unexp_list = self._ensure_list(self.raw_data.get("UnexpectedShutdowns"))
        bugcheck_list = self._ensure_list(self.raw_data.get("BugChecks"))
        whea_list = self._ensure_list(self.raw_data.get("WheaErrors"))
        thermal_list = self._ensure_list(self.raw_data.get("ThermalEvents"))
        disks = self._ensure_list(self.raw_data.get("Disks"))
        minidumps = self._ensure_list(self.raw_data.get("Minidumps"))
        system_info = self.raw_data.get("SystemInfo") if isinstance(self.raw_data.get("SystemInfo"), dict) else {}
        fast_startup_enabled = self.raw_data.get("FastStartup", 0) == 1

        now = datetime.now()
        crashes_24h = 0
        crashes_7d = 0
        events_timeline: List[Dict[str, Any]] = []

        for kp in kp_list:
            time_str = kp.get("Time", "")
            try:
                event_dt = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
                delta_days = (now - event_dt).total_seconds() / 86400.0
                if delta_days <= 1.0:
                    crashes_24h += 1
                if delta_days <= 7.0:
                    crashes_7d += 1
            except ValueError:
                pass

            b_code_raw = kp.get("BugcheckCode", "0")
            p_stamp = str(kp.get("PowerButtonTimestamp", "0") or "0")
            try:
                b_code_int = int(b_code_raw)
            except (ValueError, TypeError):
                b_code_int = 0

            info = bugcheck_db.get(b_code_int)
            hex_code = f"0x{b_code_int:08X}" if b_code_int != 0 else "0x00000000"

            faulting_driver, driver_info = self._extract_driver_for_event(
                time_str, bugcheck_list, known_drivers
            )

            is_user_forced = (b_code_int == 0 and p_stamp != "0")
            is_sudden_power_loss = (b_code_int == 0 and p_stamp == "0")

            events_timeline.append({
                "time": time_str,
                "bugcheck_code_int": b_code_int,
                "bugcheck_code_hex": hex_code,
                "name": info["name"] if info else ("강제 종료(전원버튼)" if is_user_forced else ("순간 전력 차단" if is_sudden_power_loss else "알 수 없는 코드")),
                "title": info["title"] if info else ("사용자 전원 버튼 강제 종료" if is_user_forced else "갑작스러운 전원 공급 중단"),
                "category": info["category"] if info else ("USER_ACTION" if is_user_forced else "HARDWARE"),
                "component": info["component"] if info else ("USER" if is_user_forced else "PSU_OR_POWER"),
                "summary": info["summary"] if info else ("전원 버튼을 길게 눌러 PC를 강제 종료했습니다." if is_user_forced else "전원이 즉시 끊어져 덤프를 남기지 못했습니다."),
                "faulting_driver": faulting_driver,
                "driver_info": driver_info,
                "is_user_forced": is_user_forced,
                "is_sudden_power_loss": is_sudden_power_loss,
            })

        latest_event = events_timeline[0] if events_timeline else None

        # WER 1001에서 드라이버를 못 찾았을 때 최신 미니덤프 헤더 보조 스캔
        minidump_driver = None
        if latest_event and not latest_event.get("faulting_driver") and minidumps:
            dmp_path = minidumps[0].get("FullName")
            if dmp_path:
                drv, drv_info = self.inspect_minidump_for_driver(dmp_path, known_drivers)
                if drv:
                    minidump_driver = drv
                    latest_event["faulting_driver"] = drv
                    latest_event["driver_info"] = drv_info

        hw_score = 0
        sw_score = 0
        component_scores: Dict[str, int] = defaultdict(int)
        evidence_list: List[str] = []

        if self.raw_data.get("error"):
            evidence_list.append(f"시스템 로그 수집 중 경고가 발생했습니다: {self.raw_data['error']}")

        if whea_list:
            hw_score += 15
            component_scores["CPU_OR_MAINBOARD"] += 15
            evidence_list.append(f"WHEA-Logger 하드웨어 치명적 에러 감지됨 ({len(whea_list)}건)")

        if thermal_list:
            hw_score += 14
            component_scores["CPU_OR_MAINBOARD"] += 14
            evidence_list.append(f"과열 긴급 셧다운(Thermal Shutdown) 이벤트 감지됨 ({len(thermal_list)}건)")

        unhealthy_disks = [d for d in disks if d.get("HealthStatus", "Healthy") not in ("Healthy", "OK")]
        if unhealthy_disks:
            hw_score += 12
            component_scores["STORAGE"] += 12
            evidence_list.append(f"디스크 하드웨어 결함 감지: {unhealthy_disks[0].get('FriendlyName')}")

        if unexp_list:
            evidence_list.append(f"예기치 않은 시스템 종료 기록(Event ID 6008) {len(unexp_list)}건 감지됨")
            if not events_timeline:
                hw_score += 6
                component_scores["PSU_OR_POWER"] += 6

        if latest_event:
            cat = latest_event["category"]
            b_int = latest_event["bugcheck_code_int"]
            comp = latest_event["component"]
            f_driver = latest_event["faulting_driver"]

            if cat == "HARDWARE":
                hw_score += 10
                component_scores[comp] += 10
                evidence_list.append(f"최근 이벤트가 하드웨어 결함형 오류({latest_event['title']})입니다.")
            elif cat == "SOFTWARE":
                sw_score += 10
                component_scores[comp] += 8
                evidence_list.append(f"최근 이벤트가 소프트웨어/드라이버 오류({latest_event['title']})입니다.")
            elif cat == "COMPLEX":
                if b_int in (0x116, 0x117, 0x119):
                    component_scores["GPU"] += 10
                    sw_score += 6
                    hw_score += 4
                    evidence_list.append("그래픽카드 드라이버 응답 대기 초과(TDR). 드라이버 충돌 또는 GPU 노후화/과열.")
                elif b_int in (0x1A, 0x50):
                    component_scores["RAM"] += 10
                    hw_score += 7
                    sw_score += 3
                    evidence_list.append("메모리 관리자 오류. 램 슬롯 접촉 불량 또는 램 불량 가능성 높음.")
                else:
                    component_scores[comp] += 6
                    sw_score += 5
                    hw_score += 5

            if latest_event["is_sudden_power_loss"]:
                hw_score += 10
                component_scores["PSU_OR_POWER"] += 10
                evidence_list.append("블루스크린 없이 전원이 픽 꺼짐 (파워서플라이 전력 차단 또는 과열 셧다운 의심)")

            if f_driver:
                src = "미니덤프(.dmp) 스캔" if minidump_driver == f_driver else "이벤트 로그"
                evidence_list.append(f"충돌 유발 드라이버 감지 ({src}): {f_driver}")
                if latest_event.get("driver_info"):
                    component_scores[latest_event["driver_info"].get("component", "DRIVER")] += 5

        if fast_startup_enabled:
            evidence_list.append("Windows '빠른 시작 켜기'가 활성화되어 있어 드라이버 절전 복귀 오류 발생 가능성이 있습니다.")

        if not evidence_list:
            evidence_list.append("최근 비정상 종료나 치명적 시스템 오류가 감지되지 않았습니다.")

        primary_component = (
            max(component_scores.items(), key=lambda kv: kv[1])[0]
            if component_scores
            else "UNKNOWN"
        )

        if hw_score > sw_score:
            verdict = "HARDWARE"
            verdict_title = "하드웨어 부품 이상 또는 전력 공급 결함 의심"
            confidence = "높음" if hw_score >= 15 else "보통"
        elif sw_score > hw_score:
            verdict = "SOFTWARE"
            verdict_title = "소프트웨어 충돌, 드라이버 오류 또는 시스템 손상"
            confidence = "높음" if sw_score >= 10 else "보통"
        elif latest_event and latest_event["is_user_forced"]:
            verdict = "USER_ACTION"
            verdict_title = "사용자에 의한 강제 전원 끄기"
            confidence = "높음"
        elif not events_timeline and not whea_list and not thermal_list and not unhealthy_disks and not unexp_list:
            verdict = "HEALTHY"
            verdict_title = "최근 비정상 꺼짐 이력이 감지되지 않음"
            confidence = "높음"
        else:
            verdict = "COMPLEX"
            verdict_title = "소프트웨어 및 하드웨어 복합 요인"
            confidence = "보통"

        is_hardware_fault = (verdict in ("HARDWARE", "COMPLEX") or hw_score >= 5)
        is_software_fault = (verdict in ("SOFTWARE", "COMPLEX") or sw_score >= 4 or fast_startup_enabled)

        result = {
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "verdict": verdict,
            "verdict_title": verdict_title,
            "confidence": confidence,
            "primary_component": primary_component,
            "is_hardware_fault": is_hardware_fault,
            "is_software_fault": is_software_fault,
            "latest_event": latest_event,
            "events_timeline": events_timeline,
            "evidence_list": evidence_list,
            "system_info": system_info,
            "statistics": {
                "total_recorded": len(events_timeline),
                "crashes_24h": crashes_24h,
                "crashes_7d": crashes_7d,
                "minidump_count": len(minidumps),
                "unexpected_shutdown_count": len(unexp_list),
            },
            "system_state": {
                "fast_startup_enabled": fast_startup_enabled,
                "disks": disks,
                "minidumps": minidumps,
                "thermal_events_count": len(thermal_list),
            },
        }

        self.last_analysis = result
        return result
