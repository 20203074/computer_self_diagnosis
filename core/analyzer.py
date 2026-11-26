# -*- coding: utf-8 -*-
"""
시스템 꺼짐 원인 정밀 진단 분석 엔진 (Diagnostic Analyzer)
"""

import os
import re
import json
import subprocess
from datetime import datetime
from typing import Dict, List, Any, Optional

from core.constants import BUGCHECK_DATABASE, KNOWN_DRIVERS


class SystemShutdownAnalyzer:
    def __init__(self):
        self.raw_data: Dict[str, Any] = {}
        self.last_analysis: Optional[Dict[str, Any]] = None

    def collect_system_logs(self) -> Dict[str, Any]:
        """PowerShell을 통해 Windows 이벤트 로그 및 시스템 진단 정보를 안전하게 수집합니다."""
        ps_script = """
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'

$result = @{
    KernelPower = @()
    UnexpectedShutdowns = @()
    BugChecks = @()
    WheaErrors = @()
    ThermalEvents = @()
    Disks = @()
    FastStartup = $null
    Minidumps = @()
}

# 1. Kernel-Power (Event ID 41)
$kpEvents = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41} -MaxEvents 25
if ($kpEvents) {
    $result.KernelPower = @($kpEvents | ForEach-Object {
        $xml = [xml]$_.ToXml()
        @{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            BugcheckCode = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BugcheckCode' }).'#text'
            BugcheckParam1 = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BugcheckParameter1' }).'#text'
            BugcheckParam2 = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BugcheckParameter2' }).'#text'
            BugcheckParam3 = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BugcheckParameter3' }).'#text'
            BugcheckParam4 = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BugcheckParameter4' }).'#text'
            PowerButtonTimestamp = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'PowerButtonTimestamp' }).'#text'
        }
    })
}

# 2. Unexpected Shutdowns (Event ID 6008)
$unexpEvents = Get-WinEvent -FilterHashtable @{LogName='System'; Id=6008} -MaxEvents 15
if ($unexpEvents) {
    $result.UnexpectedShutdowns = @($unexpEvents | ForEach-Object {
        @{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Message = $_.Message
        }
    })
}

# 3. BugCheck WER (Event ID 1001)
$bcEvents = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'} -MaxEvents 15
if ($bcEvents) {
    $result.BugChecks = @($bcEvents | ForEach-Object {
        @{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Message = $_.Message
        }
    })
}

# 4. WHEA-Logger (하드웨어 에러)
$whea = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'} -MaxEvents 10
if ($whea) {
    $result.WheaErrors = @($whea | ForEach-Object {
        @{
            Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Id = $_.Id
            Message = $_.Message
        }
    })
}

# 5. Fast Startup 레지스트리 상태
$fs = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled'
if ($fs) {
    $result.FastStartup = $fs.HiberbootEnabled
}

# 6. 디스크 드라이브 SMART 상태
$disks = Get-PhysicalDisk
if ($disks) {
    $result.Disks = @($disks | ForEach-Object {
        @{
            FriendlyName = $_.FriendlyName
            MediaType = $_.MediaType
            OperationalStatus = $_.OperationalStatus
            HealthStatus = $_.HealthStatus
            SizeGB = [math]::Round($_.Size / 1GB, 1)
        }
    })
}

# 7. 미니덤프 파일 목록
if (Test-Path 'C:\Windows\Minidump') {
    $dumps = Get-ChildItem 'C:\Windows\Minidump\*.dmp' | Sort-Object LastWriteTime -Descending | Select-Object -First 10
    if ($dumps) {
        $result.Minidumps = @($dumps | ForEach-Object {
            @{
                Name = $_.Name
                LastWriteTime = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
                SizeKB = [math]::Round($_.Length / 1KB, 1)
            }
        })
    }
}

$result | ConvertTo-Json -Depth 5 -Compress
"""
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25
            )
            raw = res.stdout.strip()
            if raw:
                self.raw_data = json.loads(raw)
            else:
                self.raw_data = {}
        except Exception as e:
            self.raw_data = {"error": str(e)}

        return self.raw_data

    def analyze(self) -> Dict[str, Any]:
        """수집된 데이터를 심층 분석하여 원인, 하드웨어/소프트웨어 분류, 교체/수리 지침을 도출합니다."""
        if not self.raw_data:
            self.collect_system_logs()

        kp_list = self.raw_data.get("KernelPower", [])
        if isinstance(kp_list, dict):
            kp_list = [kp_list]

        bugcheck_list = self.raw_data.get("BugChecks", [])
        if isinstance(bugcheck_list, dict):
            bugcheck_list = [bugcheck_list]

        whea_list = self.raw_data.get("WheaErrors", [])
        if isinstance(whea_list, dict):
            whea_list = [whea_list]

        disks = self.raw_data.get("Disks", [])
        if isinstance(disks, dict):
            disks = [disks]

        minidumps = self.raw_data.get("Minidumps", [])
        if isinstance(minidumps, dict):
            minidumps = [minidumps]

        fast_startup_enabled = self.raw_data.get("FastStartup", 0) == 1

        # 1. 종료 통계 산출
        now = datetime.now()
        crashes_24h = 0
        crashes_7d = 0
        events_timeline = []

        for kp in kp_list:
            time_str = kp.get("Time", "")
            try:
                event_dt = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
                delta_days = (now - event_dt).total_seconds() / 86400.0
                if delta_days <= 1.0:
                    crashes_24h += 1
                if delta_days <= 7.0:
                    crashes_7d += 1
            except Exception:
                pass

            # 세부 코드 해석
            b_code_raw = kp.get("BugcheckCode", "0")
            p_stamp = kp.get("PowerButtonTimestamp", "0")
            try:
                b_code_int = int(b_code_raw)
            except ValueError:
                b_code_int = 0

            # 매핑 데이터 조회
            info = BUGCHECK_DATABASE.get(b_code_int)
            hex_code = f"0x{b_code_int:08X}" if b_code_int != 0 else "0x00000000"

            # BugCheck 1001 이벤트와 시간대 매칭하여 드라이버 추적
            faulting_driver = None
            driver_info = None
            for bc in bugcheck_list:
                bc_msg = bc.get("Message", "")
                bc_time = bc.get("Time", "")
                # 근접한 시간대(10초 이내)인지 확인
                matched = False
                if time_str and bc_time:
                    try:
                        t1 = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
                        t2 = datetime.strptime(bc_time, "%Y-%m-%d %H:%M:%S")
                        if abs((t1 - t2).total_seconds()) <= 20:
                            matched = True
                    except Exception:
                        pass
                
                # 메시지 내 드라이버 추출
                driver_match = re.search(r"([a-zA-Z0-9_\-]+\.(?:sys|exe|dll))", bc_msg, re.IGNORECASE)
                if driver_match:
                    found_driver = driver_match.group(1).lower()
                    if matched or not faulting_driver:
                        faulting_driver = found_driver
                        if found_driver in KNOWN_DRIVERS:
                            driver_info = KNOWN_DRIVERS[found_driver]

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

        # 2. 가장 최근 및 가장 빈번한 원인 심층 분석
        latest_event = events_timeline[0] if events_timeline else None

        # 원인 판별 점수 산정
        hw_score = 0
        sw_score = 0
        primary_component = "UNKNOWN"
        evidence_list = []

        # WHEA 하드웨어 에러 확인
        if whea_list:
            hw_score += 15
            primary_component = "CPU_OR_MAINBOARD"
            evidence_list.append(f"WHEA-Logger 하드웨어 치명적 에러 감지됨 ({len(whea_list)}건)")

        # 디스크 SMART 건강 상태 확인
        unhealthy_disks = [d for d in disks if d.get("HealthStatus", "Healthy") not in ("Healthy", "OK")]
        if unhealthy_disks:
            hw_score += 12
            primary_component = "STORAGE"
            evidence_list.append(f"디스크 하드웨어 결함 감지: {unhealthy_disks[0].get('FriendlyName')}")

        # 최근 이벤트 분석
        if latest_event:
            cat = latest_event["category"]
            b_int = latest_event["bugcheck_code_int"]
            comp = latest_event["component"]
            f_driver = latest_event["faulting_driver"]

            if cat == "HARDWARE":
                hw_score += 10
                primary_component = comp
                evidence_list.append(f"최근 이벤트가 하드웨어 결함형 오류({latest_event['title']})입니다.")
            elif cat == "SOFTWARE":
                sw_score += 10
                primary_component = comp
                evidence_list.append(f"최근 이벤트가 소프트웨어/드라이버 오류({latest_event['title']})입니다.")
            elif cat == "COMPLEX":
                # 드라이버 충돌이 먼저인지 하드웨어 불량인지 판별
                # 예: 0x116 VIDEO_TDR_FAILURE + nvlddmkm.sys
                if b_int in (0x116, 0x117, 0x119):
                    primary_component = "GPU"
                    sw_score += 6
                    hw_score += 4
                    evidence_list.append("그래픽카드 드라이버 응답 대기 초과(TDR). 드라이버 충돌 또는 GPU 노후화/과열.")
                elif b_int in (0x1A, 0x50):
                    primary_component = "RAM"
                    hw_score += 7
                    sw_score += 3
                    evidence_list.append("메모리 관리자 오류. 램 슬롯 접촉 불량 또는 램 불량 가능성 높음.")
                else:
                    sw_score += 5
                    hw_score += 5

            if latest_event["is_sudden_power_loss"]:
                hw_score += 10
                primary_component = "PSU_OR_POWER"
                evidence_list.append("블루스크린 없이 전원이 픽 꺼짐 (파워서플라이 전력 차단 또는 과열 셧다운 의심)")

            if f_driver:
                evidence_list.append(f"충돌 유발 드라이버 감지: {f_driver}")

        # 빠른 시작 켜기 활성화 여부
        if fast_startup_enabled:
            evidence_list.append("Windows '빠른 시작 켜기'가 활성화되어 있어 드라이버 절전 복귀 오류 발생 가능성이 있습니다.")

        # 최종 진단 판정
        if hw_score > sw_score:
            verdict = "HARDWARE"
            verdict_title = "하드웨어 부품 이상 또는 전력 공급 결함 의심"
            confidence = "높음" if hw_score >= 15 else "보통"
        elif sw_score > hw_score:
            verdict = "SOFTWARE"
            verdict_title = "소프트웨어 충돌, 드라이버 오류 또는 시스템 손상"
            confidence = "높음" if sw_score >= 10 else "보통"
        else:
            if latest_event and latest_event["is_user_forced"]:
                verdict = "USER_ACTION"
                verdict_title = "사용자에 의한 강제 전원 끄기"
                confidence = "높음"
            else:
                verdict = "COMPLEX"
                verdict_title = "소프트웨어 및 하드웨어 복합 요인"
                confidence = "보통"

        # 추천 수리 및 하드웨어 교체 플래그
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
            "statistics": {
                "total_recorded": len(events_timeline),
                "crashes_24h": crashes_24h,
                "crashes_7d": crashes_7d,
                "minidump_count": len(minidumps)
            },
            "system_state": {
                "fast_startup_enabled": fast_startup_enabled,
                "disks": disks,
                "minidumps": minidumps
            }
        }

        self.last_analysis = result
        return result
