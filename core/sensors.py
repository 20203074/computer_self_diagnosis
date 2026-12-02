# -*- coding: utf-8 -*-
"""
실시간 CPU/GPU 온도·전압·전력 센서 연동 모듈 (HardwareSensorCollector).
- 다계층 무의존성(Zero-Dependency) 수집 구조:
  1) LibreHardwareMonitor / OpenHardwareMonitor WMI (root\\LibreHardwareMonitor, root\\OpenHardwareMonitor)
     -> CPU 패키지/코어 온도, VCore, +12V/+5V/+3.3V 전압, GPU 온도/전력, NVMe 온도
  2) NVIDIA 공식 CLI (nvidia-smi) -> 일반 권한에서도 별도 앱 없이 GPU 온도/소비전력/팬 속도 즉시 측정
  3) Windows 기본 WMI (MSAcpi_ThermalZoneTemperature, Win32_TemperatureProbe, Win32_VoltageProbe) 폴백
- ATX 전원 규격(±5%) 및 과열 임계치(CPU/GPU 80°C 경고, 90°C/88°C 위험, SSD 70°C 경고)를 자동 판정합니다.
"""

import json
import shutil
import subprocess
from typing import Any, Dict, List, Optional


def _hidden_startupinfo():
    if not hasattr(subprocess, "STARTUPINFO"):
        return None
    info = subprocess.STARTUPINFO()
    info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 0
    return info


class HardwareSensorCollector:
    CPU_WARN_C = 80.0
    CPU_CRIT_C = 90.0
    GPU_WARN_C = 80.0
    GPU_CRIT_C = 88.0
    STORAGE_WARN_C = 70.0

    # ATX 전원 레일 표준 허용 범위 (±5%)
    ATX_RAIL_BOUNDS = {
        "+12V": (11.40, 12.60),
        "+5V": (4.75, 5.25),
        "+3.3V": (3.135, 3.465),
    }

    @staticmethod
    def _safe_float(value: Any) -> Optional[float]:
        if value is None:
            return None
        txt = str(value).strip()
        if not txt or txt.upper() in ("N/A", "[N/A]", "[NOT SUPPORTED]", "NONE"):
            return None
        try:
            return float(txt)
        except ValueError:
            return None

    @classmethod
    def parse_nvidia_smi_output(cls, stdout: str) -> List[Dict[str, Any]]:
        """nvidia-smi CSV 출력을 파싱합니다(소수점 온도 포함)."""
        gpus: List[Dict[str, Any]] = []
        for raw_line in (stdout or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 5:
                continue
            gpus.append({
                "name": parts[0],
                "temp_c": cls._safe_float(parts[1]),
                "power_w": cls._safe_float(parts[2]),
                "fan_pct": cls._safe_float(parts[3]),
                "driver_version": parts[4] if parts[4] and parts[4].upper() != "N/A" else None,
            })
        return gpus

    @classmethod
    def collect_nvidia_smi(cls) -> List[Dict[str, Any]]:
        exe = shutil.which("nvidia-smi")
        if not exe:
            return []
        try:
            res = subprocess.run(
                [
                    exe,
                    "--query-gpu=name,temperature.gpu,power.draw,fan.speed,driver_version",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                startupinfo=_hidden_startupinfo(),
            )
            if res.returncode != 0:
                return []
            return cls.parse_nvidia_smi_output(res.stdout)
        except Exception:
            return []

    @classmethod
    def collect_wmi_sensors_raw(cls) -> Dict[str, Any]:
        """PowerShell로 LibreHardwareMonitor / OpenHardwareMonitor / Windows WMI 센서를 조회합니다."""
        ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'

$out = @{
    Provider = $null
    Sensors = @()
    AcpiTemps = @()
    WmiVoltages = @()
}

foreach ($ns in @('root\LibreHardwareMonitor', 'root\OpenHardwareMonitor')) {
    $sensors = Get-CimInstance -Namespace $ns -ClassName Sensor
    if ($sensors) {
        $out.Provider = if ($ns -like '*Libre*') { 'LibreHardwareMonitor' } else { 'OpenHardwareMonitor' }
        $hwMap = @{}
        $hws = Get-CimInstance -Namespace $ns -ClassName Hardware
        foreach ($h in $hws) {
            if ($h.Identifier) { $hwMap[$h.Identifier] = @{ Name = $h.Name; Type = $h.HardwareType } }
        }
        $out.Sensors = @($sensors | Where-Object { $_.SensorType -in @('Temperature','Voltage','Power','Fan') } | ForEach-Object {
            $hwInfo = if ($_.Parent -and $hwMap.ContainsKey($_.Parent)) { $hwMap[$_.Parent] } else { @{ Name = ''; Type = '' } }
            @{
                Name = $_.Name
                SensorType = $_.SensorType
                Value = $_.Value
                Parent = $_.Parent
                HardwareName = $hwInfo.Name
                HardwareType = $hwInfo.Type
            }
        })
        break
    }
}

$acpi = Get-CimInstance -Namespace root\WMI -ClassName MSAcpi_ThermalZoneTemperature
if ($acpi) {
    $out.AcpiTemps = @($acpi | ForEach-Object {
        @{
            Name = $_.InstanceName
            RawDeciKelvin = $_.CurrentTemperature
        }
    })
}

$vprobes = Get-CimInstance Win32_VoltageProbe
if ($vprobes) {
    $out.WmiVoltages = @($vprobes | Where-Object { $_.CurrentReading } | ForEach-Object {
        @{
            Name = $_.Description
            MilliVolts = $_.CurrentReading
        }
    })
}

$out | ConvertTo-Json -Depth 5 -Compress
"""
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                startupinfo=_hidden_startupinfo(),
            )
            raw = (res.stdout or "").strip()
            if not raw:
                return {}
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    @staticmethod
    def _ensure_list(val: Any) -> List[Dict[str, Any]]:
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
        if isinstance(val, dict):
            return [val]
        return []

    @classmethod
    def _classify_rail_name(cls, name: str) -> Optional[str]:
        n = (name or "").upper().replace(" ", "")
        if "+12V" in n or n == "12V":
            return "+12V"
        if "+5V" in n or n == "5V":
            return "+5V"
        if "+3.3V" in n or "3.3V" in n or "3VCC" in n or "AVCC" in n:
            return "+3.3V"
        return None

    @classmethod
    def normalize_and_evaluate(
        cls,
        wmi_payload: Dict[str, Any],
        nvidia_gpus: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """WMI 센서와 nvidia-smi 원시 데이터를 통합·정규화하고 과열/전압 경고를 평가합니다."""
        sources: List[str] = []
        temperatures: List[Dict[str, Any]] = []
        voltages: List[Dict[str, Any]] = []
        warnings: List[Dict[str, Any]] = []

        cpu_temps: List[float] = []
        gpu_temps: List[float] = []
        storage_temps: List[float] = []
        gpu_power_w: Optional[float] = None
        gpu_fan_pct: Optional[float] = None
        gpu_name: Optional[str] = None
        gpu_driver_version: Optional[str] = None
        lhm_connected = False

        # 1) LibreHardwareMonitor / OpenHardwareMonitor WMI
        provider = wmi_payload.get("Provider")
        lhm_sensors = cls._ensure_list(wmi_payload.get("Sensors"))
        if provider and lhm_sensors:
            lhm_connected = True
            sources.append(str(provider))
            for s in lhm_sensors:
                stype = str(s.get("SensorType") or "")
                sname = str(s.get("Name") or "")
                hw_type = str(s.get("HardwareType") or "").lower()
                hw_name = str(s.get("HardwareName") or "")
                val = cls._safe_float(s.get("Value"))
                if val is None:
                    continue

                if stype == "Temperature" and 1.0 <= val <= 130.0:
                    cat = "OTHER"
                    if "cpu" in hw_type or "cpu" in sname.lower() or "package" in sname.lower() or "tctl" in sname.lower():
                        cat = "CPU"
                        cpu_temps.append(val)
                    elif "gpu" in hw_type or "gpu" in sname.lower():
                        cat = "GPU"
                        gpu_temps.append(val)
                        if not gpu_name and hw_name:
                            gpu_name = hw_name
                    elif "storage" in hw_type or "nvme" in hw_name.lower() or "ssd" in hw_name.lower():
                        cat = "STORAGE"
                        storage_temps.append(val)

                    temperatures.append({
                        "name": f"{hw_name} {sname}".strip() if hw_name else sname,
                        "value_c": round(val, 1),
                        "category": cat,
                        "source": str(provider),
                    })
                elif stype == "Voltage" and 0.1 <= val <= 20.0:
                    rail = cls._classify_rail_name(sname)
                    status = "OK"
                    if rail and rail in cls.ATX_RAIL_BOUNDS:
                        lo, hi = cls.ATX_RAIL_BOUNDS[rail]
                        if val < lo or val > hi:
                            status = "WARNING"
                    voltages.append({
                        "name": sname,
                        "rail": rail,
                        "value_v": round(val, 3),
                        "status": status,
                        "source": str(provider),
                    })
                elif stype == "Power" and "gpu" in hw_type and gpu_power_w is None:
                    gpu_power_w = round(val, 1)
                elif stype == "Fan" and "gpu" in hw_type and gpu_fan_pct is None:
                    gpu_fan_pct = round(val, 1)

        # 2) nvidia-smi 실시간 GPU 텔레메트리
        if nvidia_gpus:
            if "nvidia-smi" not in sources:
                sources.append("nvidia-smi")
            primary_gpu = nvidia_gpus[0]
            if primary_gpu.get("name"):
                gpu_name = primary_gpu["name"]
            if primary_gpu.get("driver_version"):
                gpu_driver_version = primary_gpu["driver_version"]
            if primary_gpu.get("temp_c") is not None and 1.0 <= primary_gpu["temp_c"] <= 130.0:
                t_val = round(primary_gpu["temp_c"], 1)
                if not gpu_temps:
                    gpu_temps.append(t_val)
                    temperatures.append({
                        "name": primary_gpu.get("name") or "NVIDIA GPU",
                        "value_c": t_val,
                        "category": "GPU",
                        "source": "nvidia-smi",
                    })
            if primary_gpu.get("power_w") is not None and gpu_power_w is None:
                gpu_power_w = round(primary_gpu["power_w"], 1)
            if primary_gpu.get("fan_pct") is not None and gpu_fan_pct is None:
                gpu_fan_pct = round(primary_gpu["fan_pct"], 1)

        # 3) Windows WMI ACPI Thermal Zone 폴백 (CPU 온도가 아직 없을 때만)
        acpi_list = cls._ensure_list(wmi_payload.get("AcpiTemps"))
        if not cpu_temps and acpi_list:
            for item in acpi_list:
                raw_dk = cls._safe_float(item.get("RawDeciKelvin"))
                if raw_dk is None:
                    continue
                celsius = round((raw_dk / 10.0) - 273.15, 1)
                if 5.0 <= celsius <= 125.0:
                    cpu_temps.append(celsius)
                    temperatures.append({
                        "name": str(item.get("Name") or "ACPI Thermal Zone"),
                        "value_c": celsius,
                        "category": "ACPI",
                        "source": "Windows WMI",
                    })
            if cpu_temps and "Windows WMI" not in sources:
                sources.append("Windows WMI")

        # 4) Win32_VoltageProbe 폴백
        wmi_volts = cls._ensure_list(wmi_payload.get("WmiVoltages"))
        if not voltages and wmi_volts:
            for item in wmi_volts:
                mv = cls._safe_float(item.get("MilliVolts"))
                if mv is None or mv <= 0:
                    continue
                val_v = round(mv / 1000.0, 3)
                if 0.1 <= val_v <= 20.0:
                    sname = str(item.get("Name") or "Voltage Probe")
                    rail = cls._classify_rail_name(sname)
                    status = "OK"
                    if rail and rail in cls.ATX_RAIL_BOUNDS:
                        lo, hi = cls.ATX_RAIL_BOUNDS[rail]
                        if val_v < lo or val_v > hi:
                            status = "WARNING"
                    voltages.append({
                        "name": sname,
                        "rail": rail,
                        "value_v": val_v,
                        "status": status,
                        "source": "Windows WMI",
                    })
            if voltages and "Windows WMI" not in sources:
                sources.append("Windows WMI")

        cpu_temp_c = round(max(cpu_temps), 1) if cpu_temps else None
        gpu_temp_c = round(max(gpu_temps), 1) if gpu_temps else None
        storage_temp_c = round(max(storage_temps), 1) if storage_temps else None

        # 5) 과열 및 전압 이상 경고 판정
        if cpu_temp_c is not None:
            if cpu_temp_c >= cls.CPU_CRIT_C:
                warnings.append({
                    "component": "CPU_OR_MAINBOARD",
                    "severity": "CRITICAL",
                    "message": f"CPU 실시간 온도가 위험 수준입니다 ({cpu_temp_c}°C ≥ {cls.CPU_CRIT_C}°C). 쿨러/서멀구리스 즉시 점검 필요.",
                })
            elif cpu_temp_c >= cls.CPU_WARN_C:
                warnings.append({
                    "component": "CPU_OR_MAINBOARD",
                    "severity": "WARNING",
                    "message": f"CPU 실시간 온도가 높습니다 ({cpu_temp_c}°C). 고부하 시 과열 셧다운 위험이 있습니다.",
                })

        if gpu_temp_c is not None:
            if gpu_temp_c >= cls.GPU_CRIT_C:
                warnings.append({
                    "component": "GPU",
                    "severity": "CRITICAL",
                    "message": f"GPU 실시간 온도가 위험 수준입니다 ({gpu_temp_c}°C ≥ {cls.GPU_CRIT_C}°C). 냉각팬/서멀 점검 필요.",
                })
            elif gpu_temp_c >= cls.GPU_WARN_C:
                warnings.append({
                    "component": "GPU",
                    "severity": "WARNING",
                    "message": f"GPU 실시간 온도가 높습니다 ({gpu_temp_c}°C). 통풍 및 팬 속도를 점검하세요.",
                })

        if storage_temp_c is not None and storage_temp_c >= cls.STORAGE_WARN_C:
            warnings.append({
                "component": "STORAGE",
                "severity": "WARNING",
                "message": f"저장장치(SSD) 온도가 높습니다 ({storage_temp_c}°C ≥ {cls.STORAGE_WARN_C}°C). M.2 방열판 점검 권장.",
            })

        for v in voltages:
            if v.get("status") == "WARNING" and v.get("rail"):
                lo, hi = cls.ATX_RAIL_BOUNDS[v["rail"]]
                warnings.append({
                    "component": "PSU_OR_POWER",
                    "severity": "CRITICAL",
                    "message": (
                        f"전원 {v['rail']} 레일 전압이 ATX 허용 범위({lo}V~{hi}V)를 벗어났습니다: "
                        f"{v['value_v']}V (파워서플라이 이상 의심)"
                    ),
                })

        available = bool(sources)
        if lhm_connected:
            guidance = f"{sources[0]} WMI 실시간 센서 연동 완료 (온도/전압 정밀 측정 중)"
        elif available:
            guidance = "GPU 실시간 센서 연동됨 · CPU/전압 정밀 측정을 원하면 LibreHardwareMonitor 실행 시 자동 연동됩니다."
        else:
            guidance = "실시간 CPU/GPU 온도·전압 정밀 측정을 위해 LibreHardwareMonitor를 실행하면 WMI로 자동 연동됩니다."

        return {
            "available": available,
            "lhm_connected": lhm_connected,
            "sources": sources,
            "cpu_temp_c": cpu_temp_c,
            "gpu_temp_c": gpu_temp_c,
            "gpu_power_w": gpu_power_w,
            "gpu_fan_pct": gpu_fan_pct,
            "gpu_name": gpu_name,
            "gpu_driver_version": gpu_driver_version,
            "storage_temp_c": storage_temp_c,
            "voltages": voltages[:12],
            "temperatures": temperatures[:12],
            "warnings": warnings,
            "guidance": guidance,
        }

    @classmethod
    def collect(cls) -> Dict[str, Any]:
        """실시간 하드웨어 센서를 수집·평가합니다."""
        wmi_payload = cls.collect_wmi_sensors_raw()
        nvidia_gpus = cls.collect_nvidia_smi()
        return cls.normalize_and_evaluate(wmi_payload, nvidia_gpus)
