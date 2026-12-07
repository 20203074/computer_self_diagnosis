# -*- coding: utf-8 -*-
"""
시스템 꺼짐 원인 정밀 진단 분석 엔진 (Diagnostic Analyzer)
- Windows 이벤트 로그(Kernel-Power 41, Event 6008, WER 1001, WHEA, Thermal Shutdown 86/125) 수집
- 시스템 하드웨어 사양(OS/빌드/업타임, CPU, GPU+드라이버 버전, RAM, 메인보드) 자동 수집
- 시간 윈도우(±60초) 기반 드라이버 매칭 + 미니덤프(.dmp) 경량 드라이버 보조 스캔
- 판정 문장은 이번 꺼짐의 코드와 시각에서 만듭니다
"""

from datetime import datetime
import json
import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from core.data_loader import load_bugcheck_database, load_known_drivers
from core.form_factor import classify_form_factor
from core.driver_advisor import DriverAdvisor
from core.minidump_analyzer import MinidumpAnalyzer
from core.sensors import HardwareSensorCollector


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
    InstalledDrivers = @()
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

# 5. 과열 긴급 셧다운 (Kernel-Power Event ID 86 전용 — Event ID 125는 정상 부팅 시 ACPI 열 영역 열거 로그이므로 제외)
$thermal = Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=86}} -MaxEvents 10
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
$enc = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1
$chassis = @()
if ($enc -and $enc.ChassisTypes) {{ $chassis = @($enc.ChassisTypes) }}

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
    Manufacturer = if ($csObj) {{ $csObj.Manufacturer }} else {{ "" }}
    Model = if ($csObj) {{ $csObj.Model }} else {{ "" }}
    PCSystemType = if ($csObj -and $null -ne $csObj.PCSystemType) {{ [int]$csObj.PCSystemType }} else {{ $null }}
    ChassisTypes = $chassis
    GPUs = $gpuList
}}

# 10. 주요 장치 드라이버 버전 및 배포일 (구버전 경고 및 제조사 링크 매칭용)
$pnpDrivers = Get-CimInstance Win32_PnPSignedDriver | Where-Object {{
    $_.DeviceClass -in @('DISPLAY','NET','SCSIADAPTER','HDC','MEDIA') -and $_.DriverVersion -and $_.DeviceName
}} | Select-Object -First 30
if ($pnpDrivers) {{
    $result.InstalledDrivers = @($pnpDrivers | ForEach-Object {{
        $dDate = if ($_.DriverDate) {{ $_.DriverDate.ToString('yyyy-MM-dd') }} else {{ "" }}
        @{{
            DeviceClass = $_.DeviceClass
            DeviceName = $_.DeviceName
            Manufacturer = $_.Manufacturer
            DriverVersion = $_.DriverVersion
            DriverDate = $dDate
        }}
    }})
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

        # 실시간 하드웨어 온도/전압 센서 수집 (LibreHardwareMonitor / nvidia-smi / WMI)
        try:
            self.raw_data["Sensors"] = HardwareSensorCollector.collect()
        except Exception:
            self.raw_data["Sensors"] = {}

        return self.raw_data

    @staticmethod
    def _ensure_list(value: Any) -> List[Dict[str, Any]]:
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            return [value]
        return []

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

    @staticmethod
    def _classify_whea(event: Dict[str, Any]) -> str:
        """WHEA 이벤트를 치명(fatal)과 복구됨(corrected)으로 나눕니다.

        Event ID 17·19와 'corrected' 기록은 장치가 오류를 스스로 고친 경고입니다.
        꺼짐이나 블루스크린 없이 이것만으로 하드웨어 결함 판정을 내리지 않습니다.
        """
        try:
            event_id = int(event.get("Id") or 0)
        except (TypeError, ValueError):
            event_id = 0
        message = str(event.get("Message") or "").lower()
        if any(word in message for word in ("fatal", "uncorrectable", "uncorrected", "치명")):
            return "fatal"
        if "corrected" in message or "수정된" in message or "복구" in message:
            return "corrected"
        if event_id in (18, 47):
            return "fatal"
        if event_id in (17, 19):
            return "corrected"
        return "other"

    @staticmethod
    def _lookup_driver_service(driver_name: str) -> Dict[str, str]:
        """원인 드라이버와 같은 이름의 커널 서비스만 읽습니다. 실행 중인 프로세스는 보지 않습니다."""
        stem = os.path.splitext(os.path.basename(str(driver_name or "")))[0]
        if not re.fullmatch(r"[A-Za-z0-9_\-]+", stem):
            return {}
        try:
            import winreg
        except ImportError:
            return {}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{stem}") as key:
                display, _ = winreg.QueryValueEx(key, "DisplayName")
        except OSError:
            return {}
        display_name = str(display or "").strip()
        if not display_name or display_name.startswith("@"):
            return {}
        return {"display_name": display_name}

    @classmethod
    def _build_incident_names(
        cls,
        latest_event: Optional[Dict[str, Any]],
        minidump_analysis: Optional[Dict[str, Any]],
        unexp_list: List[Dict[str, Any]],
        known_drivers: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        """이번 꺼짐 기록에 남은 프로세스·원인 드라이버·그 드라이버 제품만 모읍니다."""
        dump = minidump_analysis or {}
        deep = dump.get("deep_analysis") or {}
        header = dump.get("header") or {}
        has_dump = bool(header or deep or dump.get("faulting_driver"))
        has_event = bool(latest_event)
        has_unexp = bool(unexp_list)
        if not has_dump and not has_event and not has_unexp:
            return {"present": False}

        process_name = str(deep.get("process_name") or "").strip() or None
        driver = None
        if latest_event and latest_event.get("faulting_driver"):
            driver = str(latest_event["faulting_driver"]).lower()
        elif dump.get("faulting_driver"):
            driver = str(dump["faulting_driver"]).lower()
        elif deep.get("faulting_driver"):
            driver = str(deep["faulting_driver"]).lower()

        product = None
        service_display_name = None
        if driver:
            meta = known_drivers.get(driver) or {}
            product = str(meta.get("name") or "").strip() or None
            service_display_name = cls._lookup_driver_service(driver).get("display_name") or None
            if not product:
                product = service_display_name

        if latest_event:
            when = latest_event.get("time")
            title = latest_event.get("title")
        elif has_dump:
            when = None
            code = header.get("bugcheck_code_hex") or ""
            title = f"미니덤프 {code}".strip()
        else:
            when = unexp_list[0].get("Time")
            title = "예기치 않은 시스템 종료"

        return {
            "present": True,
            "time": when,
            "title": title,
            "process_name": process_name,
            "faulting_driver": driver,
            "driver_product": product,
            "service_display_name": service_display_name,
        }

    @staticmethod
    def _seconds_apart(left: str, right: str) -> Optional[float]:
        try:
            a = datetime.strptime(str(left or ""), "%Y-%m-%d %H:%M:%S")
            b = datetime.strptime(str(right or ""), "%Y-%m-%d %H:%M:%S")
        except (TypeError, ValueError):
            return None
        return abs((a - b).total_seconds())

    @classmethod
    def _near(cls, when: Optional[str], rows: List[Dict[str, Any]], window_seconds: int = 60) -> List[Dict[str, Any]]:
        if not when:
            return []
        found = []
        for row in rows:
            gap = cls._seconds_apart(when, str(row.get("Time") or ""))
            if gap is not None and gap <= window_seconds:
                found.append(row)
        return found

    @staticmethod
    def _component_from_whea_message(message: str) -> Optional[str]:
        text = (message or "").lower()
        if any(key in text for key in ("cpu", "processor", "cache")):
            return "CPU_OR_MAINBOARD"
        if any(key in text for key in ("pci", "pcie", "graphics", "gpu")):
            return "GPU"
        if any(key in text for key in ("memory", "ram", "dimm")):
            return "RAM"
        if any(key in text for key in ("disk", "nvme", "sata", "storage")):
            return "STORAGE"
        return None

    @staticmethod
    def _compose_incident_title(event: Dict[str, Any], notes: List[str]) -> str:
        when = str(event.get("time") or "").strip()
        code = str(event.get("bugcheck_code_hex") or "").strip()
        if event.get("is_user_forced"):
            base = f"{when} 전원 버튼으로 끈 기록".strip()
        elif event.get("is_sudden_power_loss"):
            base = f"{when} 덤프 없는 순간 종료 ({code})".strip()
        else:
            name = event.get("name") or event.get("title") or "오류"
            base = f"{when} {code} {name}".strip()
        if notes:
            return base + ". " + ". ".join(notes)
        return base

    @staticmethod
    def _support_url_for_driver(links: List[Dict[str, Any]], form_factor: str, driver: Optional[str]) -> Optional[str]:
        if form_factor == "laptop":
            for link in links:
                blob = f"{link.get('name', '')} {link.get('reason', '')}"
                if "메인보드" in blob or "BIOS" in blob:
                    url = str(link.get("url") or "")
                    if url:
                        return url
        stem = os.path.splitext(driver or "")[0].lower()
        for link in links:
            blob = f"{link.get('name', '')} {link.get('reason', '')}".lower()
            if stem and stem in blob:
                return str(link.get("url") or "") or None
            if any(word in blob for word in ("그래픽", "nvidia", "amd", "intel")):
                return str(link.get("url") or "") or None
        return None

    @classmethod
    def _recommended_action(
        cls,
        verdict: str,
        event: Optional[Dict[str, Any]],
        form_factor: str,
        system_info: Dict[str, Any],
        links: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """이번 꺼짐에 대한 다음 조치 하나. 기록이 없으면 수리와 교체를 권하지 않습니다."""
        none = {
            "kind": "none",
            "title": "이번 기록에는 수리나 부품 교체를 권하지 않습니다",
            "detail": "꺼짐·블루스크린·예기치 않은 종료가 없으면 통합 수리와 부품 교체를 제안하지 않습니다.",
            "task_id": None,
            "component": None,
            "support_url": None,
        }
        if verdict in ("NOTICE", "HEALTHY", "USER_ACTION") or not event:
            if verdict == "USER_ACTION":
                none["title"] = "전원 버튼으로 끈 기록입니다. 수리나 부품 교체를 권하지 않습니다"
                none["detail"] = "사용자가 전원을 끈 기록이며, 고장 조치로 연결하지 않습니다."
            return none

        code = int(event.get("bugcheck_code_int") or 0)
        driver = str(event.get("faulting_driver") or "").lower() or None
        gpu_drivers = {"nvlddmkm.sys", "amdkmdag.sys", "igdkmd64.sys", "igdkmdn64.sys", "dxgkrnl.sys"}
        model = " ".join(
            part for part in (str(system_info.get("Manufacturer") or ""), str(system_info.get("Model") or "")) if part
        ).strip()
        if driver in gpu_drivers or code in (0x116, 0x117, 0x119):
            if form_factor == "laptop":
                title = "이 노트북 제조사의 그래픽 드라이버 패키지를 설치합니다"
                detail = "범용 최신 버전이 아니라 이 모델용 패키지입니다."
                if model:
                    detail = f"{model} 지원 페이지의 그래픽 패키지입니다. " + detail
            else:
                title = "이번 꺼짐의 그래픽 드라이버를 그 장치 제조사 페이지에서 다시 설치합니다"
                detail = "덤프나 버그체크가 가리킨 그래픽 드라이버가 이번 조치입니다."
            return {
                "kind": "oem_driver",
                "title": title,
                "detail": detail,
                "task_id": None,
                "component": "GPU",
                "support_url": cls._support_url_for_driver(links, form_factor, driver),
            }
        if code in (0x1A, 0x50) and not driver:
            return {
                "kind": "memory_diagnostic",
                "title": "Windows 메모리 진단을 실행합니다",
                "detail": "메모리 버그체크만 있고 원인 드라이버는 없습니다.",
                "task_id": None,
                "component": "RAM",
                "support_url": None,
            }
        category = event.get("category")
        if category == "SOFTWARE" or (driver and category != "HARDWARE"):
            return {
                "kind": "system_file_check",
                "title": "시스템 파일 검사(SFC)만 실행합니다",
                "detail": "이번 코드는 소프트웨어 쪽입니다. 통합 수리와 네트워크 초기화는 이번 조치가 아닙니다.",
                "task_id": "sfc",
                "component": event.get("component"),
                "support_url": None,
            }
        component = event.get("component") or "UNKNOWN"
        if form_factor == "laptop" and component == "PSU_OR_POWER":
            detail = "이 기계는 노트북입니다. 교체용 ATX 파워가 아니라 어댑터·배터리·통풍을 봅니다."
        elif component == "PSU_OR_POWER":
            detail = "덤프 없는 순간 종료입니다. 데스크톱이면 전원 공급 장치를 점검합니다."
        else:
            detail = "이번 코드가 가리키는 부품만 점검합니다."
        return {
            "kind": "hardware_check",
            "title": "이번 기록의 부품 점검 안내를 엽니다",
            "detail": detail,
            "task_id": None,
            "component": component,
            "support_url": None,
        }

    def analyze(
        self,
        force_refresh: bool = True,
        enable_cdb: bool = True,
        use_online_symbols: bool = True,
    ) -> Dict[str, Any]:
        """수집된 데이터를 심층 분석하여 원인, 실시간 센서, 미니덤프, 드라이버 감사, 수리 지침을 도출합니다."""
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
        installed_drivers = self._ensure_list(self.raw_data.get("InstalledDrivers"))
        system_info = dict(self.raw_data.get("SystemInfo") or {}) if isinstance(self.raw_data.get("SystemInfo"), dict) else {}
        system_info["FormFactor"] = classify_form_factor(system_info)
        sensors = self.raw_data.get("Sensors") if isinstance(self.raw_data.get("Sensors"), dict) else {}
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

            # BugCheck 0x0이 사전에 등록되어 있더라도 전원 버튼 강제 종료(PowerButtonTimestamp != 0)가 최우선
            if is_user_forced:
                ev_name = "강제 종료(전원버튼)"
                ev_title = "사용자 전원 버튼 강제 종료"
                ev_category = "USER_ACTION"
                ev_component = "USER"
                ev_summary = "전원 버튼을 길게 눌러 PC를 강제 종료했습니다."
            elif info:
                ev_name = info["name"]
                ev_title = info["title"]
                ev_category = info["category"]
                ev_component = info["component"]
                ev_summary = info["summary"]
            else:
                ev_name = "순간 전력 차단" if is_sudden_power_loss else "알 수 없는 코드"
                ev_title = "갑작스러운 전원 공급 중단" if is_sudden_power_loss else f"알 수 없는 오류 ({hex_code})"
                ev_category = "HARDWARE" if is_sudden_power_loss else "COMPLEX"
                ev_component = "PSU_OR_POWER" if is_sudden_power_loss else "UNKNOWN"
                ev_summary = (
                    "전원이 즉시 끊어져 덤프를 남기지 못했습니다."
                    if is_sudden_power_loss
                    else "표준 사전에 등록되지 않은 시스템 오류 코드입니다."
                )

            events_timeline.append({
                "time": time_str,
                "bugcheck_code_int": b_code_int,
                "bugcheck_code_hex": hex_code,
                "name": ev_name,
                "title": ev_title,
                "category": ev_category,
                "component": ev_component,
                "summary": ev_summary,
                "faulting_driver": faulting_driver,
                "driver_info": driver_info,
                "is_user_forced": is_user_forced,
                "is_sudden_power_loss": is_sudden_power_loss,
            })

        latest_event = events_timeline[0] if events_timeline else None

        # 최신 미니덤프(.dmp) 구조적 바이너리 헤더 파싱 + (설치 시) cdb.exe !analyze -v 심층 스택 분석
        minidump_driver = None
        minidump_analysis: Optional[Dict[str, Any]] = None
        if minidumps:
            dmp_path = minidumps[0].get("FullName")
            if dmp_path:
                minidump_analysis = MinidumpAnalyzer.analyze_minidump(
                    dmp_path,
                    enable_cdb=enable_cdb,
                    use_online_symbols=use_online_symbols,
                )
                cdb_drv = minidump_analysis.get("faulting_driver")
                if latest_event and not latest_event.get("faulting_driver") and cdb_drv:
                    minidump_driver = cdb_drv
                    latest_event["faulting_driver"] = cdb_drv
                    latest_event["driver_info"] = known_drivers.get(cdb_drv.lower())

        evidence_list: List[str] = []

        if self.raw_data.get("error"):
            evidence_list.append(f"시스템 로그 수집 중 경고가 발생했습니다: {self.raw_data['error']}")

        incident_time = None
        if latest_event:
            incident_time = latest_event.get("time")
        elif unexp_list:
            incident_time = unexp_list[0].get("Time")

        fatal_whea = [w for w in whea_list if self._classify_whea(w) == "fatal"]
        corrected_whea = [w for w in whea_list if self._classify_whea(w) == "corrected"]
        other_whea = [w for w in whea_list if self._classify_whea(w) == "other"]
        near_fatal = self._near(incident_time, fatal_whea)
        near_thermal = self._near(incident_time, thermal_list)
        if corrected_whea:
            evidence_list.append(
                f"WHEA-Logger 복구된 오류 {len(corrected_whea)}건 "
                "(장치가 스스로 고친 기록이며, 꺼짐·블루스크린의 근거는 아닙니다)"
            )
        if other_whea:
            evidence_list.append(
                f"WHEA-Logger 참고 기록 {len(other_whea)}건 "
                "(치명 오류로 확인되지 않아 하드웨어 결함으로 보지 않습니다)"
            )
        if near_fatal:
            evidence_list.append(f"이번 꺼짐 시각(±60초)의 WHEA 치명 오류 {len(near_fatal)}건")
        elif fatal_whea and incident_time:
            evidence_list.append("WHEA 치명 기록은 있으나 이번 꺼짐 시각과 60초보다 멀리 있어 원인으로 보지 않습니다")
        elif fatal_whea:
            evidence_list.append(f"WHEA-Logger 치명 오류 {len(fatal_whea)}건. 꺼짐 기록은 따로 없습니다")

        if near_thermal:
            evidence_list.append("이번 꺼짐 시각(±60초)의 과열 긴급 셧다운(Event ID 86)")
        elif thermal_list and not incident_time:
            evidence_list.append(f"과열 긴급 셧다운(Kernel-Power Event ID 86) {len(thermal_list)}건")

        for sw in sensors.get("warnings", []) if isinstance(sensors, dict) else []:
            evidence_list.append(
                f"[지금 측정 {sw.get('severity', 'WARNING')}] {sw.get('message', '')} "
                "(꺼짐 시각의 온도·전압은 아닙니다)"
            )

        unhealthy_disks = [d for d in disks if d.get("HealthStatus", "Healthy") not in ("Healthy", "OK")]
        if unhealthy_disks:
            evidence_list.append(f"디스크 상태 이상: {unhealthy_disks[0].get('FriendlyName')}")

        if unexp_list:
            evidence_list.append(f"예기치 않은 시스템 종료 기록(Event ID 6008) {len(unexp_list)}건")

        if latest_event:
            if latest_event["is_user_forced"]:
                evidence_list.append(f"{latest_event['time']} 전원 버튼으로 끈 기록")
            elif latest_event["is_sudden_power_loss"]:
                evidence_list.append(f"{latest_event['time']} 덤프 없는 순간 종료 ({latest_event['bugcheck_code_hex']})")
            else:
                evidence_list.append(
                    f"{latest_event['time']} {latest_event['bugcheck_code_hex']} {latest_event['name']}"
                )
            if latest_event.get("faulting_driver"):
                src = "미니덤프" if minidump_driver == latest_event["faulting_driver"] else "이벤트 로그"
                evidence_list.append(f"이 기록의 원인 드라이버 ({src}): {latest_event['faulting_driver']}")

        if minidump_analysis and minidump_analysis.get("header"):
            hdr = minidump_analysis["header"]
            evidence_list.append(
                f"최신 미니덤프 헤더 파싱({hdr.get('name')}): 코드 {hdr.get('bugcheck_code_hex')} · "
                f"OS Build {hdr.get('os_build')} ({hdr.get('architecture')})"
            )

        cdb_avail = bool(
            (minidump_analysis or {}).get("cdb_available")
            if minidump_analysis is not None
            else MinidumpAnalyzer.find_cdb_executable()
        )
        driver_audit = DriverAdvisor.evaluate(
            installed_drivers=installed_drivers,
            system_info=system_info,
            disks=disks,
            latest_event=latest_event,
            sensors=sensors,
            cdb_available=cdb_avail,
        )
        for dw in driver_audit.get("warnings", []):
            evidence_list.append(
                f"[드라이버 참고] {dw.get('device_name')}: {dw.get('reason')}"
            )

        if fast_startup_enabled:
            evidence_list.append("Windows '빠른 시작 켜기'가 켜져 있습니다. 이것만으로 고장 판정을 내리지는 않습니다.")

        if not evidence_list:
            evidence_list.append("최근 비정상 종료나 치명적 시스템 오류가 감지되지 않았습니다.")

        incident_names = self._build_incident_names(
            latest_event=latest_event,
            minidump_analysis=minidump_analysis,
            unexp_list=unexp_list,
            known_drivers=known_drivers,
        )

        action_event = latest_event
        notes: List[str] = []
        if latest_event:
            if near_fatal:
                hinted = self._component_from_whea_message(str(near_fatal[0].get("Message") or ""))
                if hinted:
                    latest_event["component"] = hinted
                notes.append("같은 시각의 WHEA 치명 오류")
            if near_thermal and not latest_event.get("is_user_forced"):
                if latest_event.get("component") in ("PSU_OR_POWER", "UNKNOWN", None):
                    latest_event["component"] = "CPU_OR_MAINBOARD"
                notes.append("같은 시각의 과열 셧다운 기록")
            if incident_names.get("process_name"):
                notes.append(f"프로세스 {incident_names['process_name']}")
            if latest_event.get("is_user_forced"):
                verdict = "USER_ACTION"
            else:
                verdict = {
                    "HARDWARE": "HARDWARE",
                    "SOFTWARE": "SOFTWARE",
                    "COMPLEX": "COMPLEX",
                    "USER_ACTION": "USER_ACTION",
                }.get(latest_event.get("category"), "COMPLEX")
            verdict_title = self._compose_incident_title(latest_event, notes)
            confidence = "기록"
            primary_component = latest_event.get("component") or "UNKNOWN"
        elif minidump_analysis and (minidump_analysis.get("header") or minidump_analysis.get("faulting_driver")):
            header = minidump_analysis.get("header") or {}
            try:
                code_int = int(str(header.get("bugcheck_code_hex") or "0"), 16)
            except ValueError:
                code_int = 0
            info = bugcheck_db.get(code_int) or {}
            action_event = {
                "time": None,
                "bugcheck_code_int": code_int,
                "bugcheck_code_hex": header.get("bugcheck_code_hex") or f"0x{code_int:08X}",
                "name": info.get("name") or "미니덤프",
                "title": info.get("title") or "미니덤프",
                "category": info.get("category") or "COMPLEX",
                "component": info.get("component") or "UNKNOWN",
                "faulting_driver": minidump_analysis.get("faulting_driver"),
                "is_user_forced": False,
                "is_sudden_power_loss": False,
            }
            verdict = {
                "HARDWARE": "HARDWARE",
                "SOFTWARE": "SOFTWARE",
                "COMPLEX": "COMPLEX",
            }.get(action_event["category"], "COMPLEX")
            verdict_title = self._compose_incident_title(action_event, notes)
            confidence = "기록"
            primary_component = action_event["component"]
        elif unexp_list:
            when = str(unexp_list[0].get("Time") or "")
            action_event = {
                "time": when,
                "bugcheck_code_int": 0,
                "bugcheck_code_hex": "0x00000000",
                "name": "순간 종료",
                "category": "HARDWARE",
                "component": "PSU_OR_POWER",
                "faulting_driver": None,
                "is_user_forced": False,
                "is_sudden_power_loss": True,
            }
            verdict = "HARDWARE"
            verdict_title = f"{when} 예기치 않은 종료 (6008). 덤프 없는 순간 종료".strip()
            confidence = "기록"
            primary_component = "PSU_OR_POWER"
        elif thermal_list:
            when = str(thermal_list[0].get("Time") or "")
            action_event = {
                "time": when,
                "bugcheck_code_int": 0,
                "bugcheck_code_hex": "",
                "name": "과열 긴급 셧다운",
                "category": "HARDWARE",
                "component": "CPU_OR_MAINBOARD",
                "faulting_driver": None,
                "is_user_forced": False,
                "is_sudden_power_loss": False,
            }
            verdict = "HARDWARE"
            verdict_title = f"{when} 과열 긴급 셧다운 (Event 86)".strip()
            confidence = "기록"
            primary_component = "CPU_OR_MAINBOARD"
        elif fatal_whea:
            hinted = self._component_from_whea_message(str(fatal_whea[0].get("Message") or "")) or "CPU_OR_MAINBOARD"
            when = str(fatal_whea[0].get("Time") or "")
            action_event = {
                "time": when,
                "bugcheck_code_int": 0,
                "bugcheck_code_hex": "",
                "name": "WHEA 치명 오류",
                "category": "HARDWARE",
                "component": hinted,
                "faulting_driver": None,
                "is_user_forced": False,
                "is_sudden_power_loss": False,
            }
            verdict = "HARDWARE"
            verdict_title = f"{when} WHEA 치명 오류".strip()
            confidence = "기록"
            primary_component = hinted
        elif unhealthy_disks:
            action_event = {
                "time": None,
                "bugcheck_code_int": 0,
                "bugcheck_code_hex": "",
                "name": "디스크 상태 이상",
                "category": "HARDWARE",
                "component": "STORAGE",
                "faulting_driver": None,
                "is_user_forced": False,
                "is_sudden_power_loss": False,
            }
            verdict = "HARDWARE"
            verdict_title = f"디스크 상태 이상: {unhealthy_disks[0].get('FriendlyName')}"
            confidence = "기록"
            primary_component = "STORAGE"
        elif corrected_whea or other_whea or driver_audit.get("warnings") or (sensors.get("warnings") if isinstance(sensors, dict) else None):
            verdict = "NOTICE"
            verdict_title = "비정상 종료 기록 없음. 드라이버·복구된 오류·지금 측정값은 참고 항목입니다"
            confidence = "참고"
            primary_component = "UNKNOWN"
        else:
            verdict = "HEALTHY"
            verdict_title = "최근 비정상 꺼짐 이력이 감지되지 않음"
            confidence = "높음"
            primary_component = "UNKNOWN"

        recommended_action = self._recommended_action(
            verdict,
            action_event,
            system_info.get("FormFactor") or "unknown",
            system_info,
            driver_audit.get("official_links") or [],
        )
        if recommended_action.get("component") and verdict not in ("NOTICE", "HEALTHY", "USER_ACTION"):
            primary_component = recommended_action["component"]
        is_hardware_fault = recommended_action.get("kind") == "hardware_check"
        is_software_fault = recommended_action.get("kind") in ("system_file_check", "oem_driver")

        result = {
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "verdict": verdict,
            "verdict_title": verdict_title,
            "confidence": confidence,
            "primary_component": primary_component,
            "is_hardware_fault": is_hardware_fault,
            "is_software_fault": is_software_fault,
            "recommended_action": recommended_action,
            "latest_event": latest_event,
            "incident_names": incident_names,
            "events_timeline": events_timeline,
            "evidence_list": evidence_list,
            "system_info": system_info,
            "sensors": sensors,
            "minidump_analysis": minidump_analysis,
            "driver_audit": driver_audit,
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
