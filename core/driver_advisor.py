# -*- coding: utf-8 -*-
"""
드라이버 버전 기반 구버전 경고 및 공식 제조사 지원 링크 자동 매칭 엔진 (DriverAdvisor).
- data/driver_policies.json 및 data/drivers.json 기반으로 동작하므로
  규칙 DB 자동 동기화(RulesSyncManager)만으로 최신 권장 드라이버 버전 기준과 공식 링크를 갱신할 수 있습니다.
- NVIDIA WDDM 버전(예: 32.0.16.2124 -> 621.24, 31.0.15.5186 -> 551.86) 자동 정규화 지원.
- 모든 외부 링크는 HTTPS 프로토콜 검증을 통과한 공식 제조사 URL만 제공합니다.
"""

from datetime import datetime
import re
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse

from core.data_loader import load_driver_policies, load_known_drivers
from core.form_factor import classify_form_factor


def is_safe_https_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        return parsed.scheme == "https" and bool(parsed.netloc)
    except Exception:
        return False


def parse_version_tuple(version_str: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", str(version_str or ""))
    return tuple(int(n) for n in nums) if nums else ()


def compare_versions(v1: str, v2: str) -> int:
    """v1 < v2 이면 -1, 같으면 0, v1 > v2 이면 1을 반환합니다."""
    t1 = parse_version_tuple(v1)
    t2 = parse_version_tuple(v2)
    if not t1 or not t2:
        return 0
    max_len = max(len(t1), len(t2))
    p1 = t1 + (0,) * (max_len - len(t1))
    p2 = t2 + (0,) * (max_len - len(t2))
    if p1 < p2:
        return -1
    if p1 > p2:
        return 1
    return 0


def normalize_nvidia_version(raw_version: str) -> Optional[str]:
    """
    Windows WDDM NVIDIA 드라이버 버전을 사용자 친화적 지포스 버전으로 변환합니다.
    예: '32.0.16.2124' -> '621.24', '31.0.15.5186' -> '551.86', '566.36' -> '566.36'
    """
    raw = (raw_version or "").strip()
    if not raw:
        return None
    parts = raw.split(".")
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        return f"{parts[0]}.{parts[1]}"
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        # WDDM 형식: <WDDM>.0.<1X>.<YYYY> -> 마지막 5자리(XYY.YY)
        p2 = parts[2]
        p3 = parts[3].zfill(4)
        five_digits = (p2[-1] + p3)[-5:]
        if len(five_digits) == 5:
            return f"{five_digits[:3]}.{five_digits[3:]}"
    return raw


class DriverAdvisor:
    @staticmethod
    def _parse_driver_date(date_str: Any) -> Optional[datetime]:
        if not date_str:
            return None
        s = str(date_str).strip()
        for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d", "%Y%m%d"):
            try:
                return datetime.strptime(s[: len(fmt.replace("%Y", "2026").replace("%m", "01").replace("%d", "01").replace("%H", "00").replace("%M", "00").replace("%S", "00"))], fmt)
            except ValueError:
                continue
        m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
        if m:
            try:
                return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            except ValueError:
                return None
        return None

    @staticmethod
    def _detect_vendor_key(text: str, vendors: Dict[str, Dict[str, Any]]) -> Optional[str]:
        low = (text or "").lower()
        if not low:
            return None
        for vkey, vinfo in vendors.items():
            for kw in vinfo.get("keywords", []):
                if kw.lower() in low:
                    return vkey
        return None

    @classmethod
    def evaluate(
        cls,
        installed_drivers: List[Dict[str, Any]],
        system_info: Dict[str, Any],
        disks: Optional[List[Dict[str, Any]]] = None,
        latest_event: Optional[Dict[str, Any]] = None,
        sensors: Optional[Dict[str, Any]] = None,
        cdb_available: bool = False,
        reference_now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        설치된 주요 드라이버의 버전/연식을 점검해 구버전 경고를 생성하고,
        현재 PC 하드웨어 및 감지된 원인에 맞는 공식 제조사 지원 링크를 자동 구성합니다.
        """
        policies = load_driver_policies()
        known_drivers = load_known_drivers()
        vendors: Dict[str, Dict[str, Any]] = policies.get("vendors") or {}
        age_thresholds: Dict[str, int] = policies.get("age_thresholds_days") or {}
        gpu_baselines: Dict[str, Dict[str, Any]] = policies.get("gpu_min_recommended") or {}

        now = reference_now or datetime.now()
        warnings: List[Dict[str, Any]] = []
        links_map: Dict[str, Dict[str, str]] = {}

        def _add_vendor_link(vkey: str, reason: str) -> None:
            info = vendors.get(vkey)
            if not info:
                return
            url = str(info.get("url") or "")
            if not is_safe_https_url(url):
                return
            if vkey not in links_map:
                links_map[vkey] = {
                    "vendor": vkey,
                    "name": str(info.get("name") or vkey),
                    "url": url,
                    "reason": reason,
                }

        # 1) 설치된 드라이버(Win32_PnPSignedDriver) 구버전 검사
        seen_devices = set()
        for drv in installed_drivers or []:
            dev_name = str(drv.get("DeviceName") or "").strip()
            dev_class = str(drv.get("DeviceClass") or "").upper().strip()
            manufacturer = str(drv.get("Manufacturer") or "").strip()
            raw_ver = str(drv.get("DriverVersion") or "").strip()
            drv_date_str = str(drv.get("DriverDate") or "").strip()

            if not dev_name or not raw_ver:
                continue
            dedup_key = (dev_class, dev_name.lower())
            if dedup_key in seen_devices:
                continue
            seen_devices.add(dedup_key)

            # Windows 기본 내장(Inbox, 2006-06-21 고정 날짜 포함) 및 가상 어댑터 드라이버는 오탐 방지를 위해 건너뜀
            mfr_low = manufacturer.lower()
            dev_low = dev_name.lower()
            is_inbox_ms = (
                "microsoft" in mfr_low
                or "standard" in mfr_low
                or "표준" in manufacturer
                or "compatible device" in mfr_low
                or drv_date_str.startswith("2006-06-21")
            )
            is_virtual_device = any(
                kw in dev_low
                for kw in (
                    "vmware",
                    "virtualbox",
                    "hyper-v",
                    "wan miniport",
                    "xvdd",
                    "loopback",
                    "tap-windows",
                    "bluetooth device",
                )
            )
            if is_virtual_device:
                continue
            vendor_key = cls._detect_vendor_key(f"{dev_name} {manufacturer}", vendors)

            if vendor_key and dev_class in ("DISPLAY", "NET", "SCSIADAPTER", "MEDIA"):
                label_map = {
                    "DISPLAY": "장착된 그래픽카드 공식 드라이버",
                    "NET": "장착된 네트워크(LAN/Wi-Fi) 드라이버",
                    "SCSIADAPTER": "저장장치 컨트롤러 드라이버",
                    "MEDIA": "오디오 드라이버",
                }
                _add_vendor_link(vendor_key, label_map.get(dev_class, "설치된 장치 공식 지원"))

            drv_dt = cls._parse_driver_date(drv_date_str)
            age_days = (now - drv_dt).days if drv_dt else None
            display_ver = raw_ver
            reasons: List[str] = []
            severity = "INFO"
            laptop = classify_form_factor(system_info) == "laptop"

            if laptop and dev_class == "DISPLAY":
                reasons.append(
                    "노트북 그래픽 드라이버는 이 모델의 제조사 패키지 기준입니다. "
                    "범용 최소 버전이나 날짜만으로 고장으로 보지 않습니다."
                )
            elif dev_class == "DISPLAY" and vendor_key in gpu_baselines:
                base = gpu_baselines[vendor_key]
                min_ver = str(base.get("min_version") or "")
                compare_ver = normalize_nvidia_version(raw_ver) if vendor_key == "nvidia" else raw_ver
                if compare_ver:
                    display_ver = compare_ver
                if min_ver and compare_ver and compare_versions(compare_ver, min_ver) < 0:
                    severity = "WARNING"
                    reasons.append(f"권장 최소 버전({min_ver}) 미만 구버전({compare_ver})")

            # 드라이버 연식(Age) 기준 검사 (Microsoft 기본 내장 비-GPU 드라이버 제외)
            threshold_days = int(age_thresholds.get(dev_class, 730))
            if (
                not (laptop and dev_class == "DISPLAY")
                and age_days is not None
                and age_days > threshold_days
                and not (is_inbox_ms and dev_class != "DISPLAY")
            ):
                if severity != "WARNING":
                    severity = "INFO"
                years_txt = f"{age_days // 365}년 이상" if age_days >= 365 else f"{age_days}일 경과"
                reasons.append(f"드라이버 배포일({drv_date_str[:10]}) 기준 {years_txt} 경과")

            if reasons:
                vinfo = vendors.get(vendor_key) if vendor_key else None
                url = str(vinfo.get("url")) if (vinfo and is_safe_https_url(str(vinfo.get("url")))) else ""
                warnings.append({
                    "device_name": dev_name,
                    "device_class": dev_class,
                    "manufacturer": manufacturer,
                    "raw_version": raw_ver,
                    "display_version": display_ver,
                    "driver_date": drv_date_str[:10] if drv_date_str else "-",
                    "age_days": age_days,
                    "severity": severity,
                    "reason": " / ".join(reasons),
                    "vendor_key": vendor_key,
                    "vendor_name": str(vinfo.get("name")) if vinfo else manufacturer,
                    "support_url": url,
                })

        # 2) 시스템 사양(GPU/메인보드/CPU/SSD) 기반 공식 제조사 링크 자동 매칭
        gpus = system_info.get("GPUs") or []
        if isinstance(gpus, dict):
            gpus = [gpus]
        for g in gpus:
            g_name = str(g.get("Name") or "")
            g_ver = str(g.get("DriverVersion") or "")
            vkey = cls._detect_vendor_key(g_name, vendors)
            if vkey:
                _add_vendor_link(vkey, f"그래픽카드({g_name}) 공식 드라이버")
                # installed_drivers에 DISPLAY가 비어 있었을 때 GPU 버전 기준선 보조 검사
                if (
                    classify_form_factor(system_info) != "laptop"
                    and not any(w.get("device_class") == "DISPLAY" for w in warnings)
                    and vkey in gpu_baselines
                    and g_ver
                ):
                    min_ver = str(gpu_baselines[vkey].get("min_version") or "")
                    c_ver = normalize_nvidia_version(g_ver) if vkey == "nvidia" else g_ver
                    if min_ver and c_ver and compare_versions(c_ver, min_ver) < 0:
                        warnings.append({
                            "device_name": g_name,
                            "device_class": "DISPLAY",
                            "manufacturer": vkey.upper(),
                            "raw_version": g_ver,
                            "display_version": c_ver,
                            "driver_date": "-",
                            "age_days": None,
                            "severity": "WARNING",
                            "reason": f"권장 최소 버전({min_ver}) 미만 구버전({c_ver})",
                            "vendor_key": vkey,
                            "vendor_name": str(vendors[vkey].get("name", vkey)),
                            "support_url": str(vendors[vkey].get("url", "")),
                        })

        mb = str(system_info.get("Mainboard") or "")
        mb_vkey = cls._detect_vendor_key(mb, vendors)
        if mb_vkey:
            _add_vendor_link(mb_vkey, f"메인보드({mb}) 공식 BIOS·칩셋 지원")

        cpu = str(system_info.get("CPU") or "")
        cpu_vkey = cls._detect_vendor_key(cpu, vendors)
        if cpu_vkey:
            _add_vendor_link(cpu_vkey, f"CPU({cpu}) 칩셋 공식 드라이버")

        for disk in disks or []:
            d_name = str(disk.get("FriendlyName") or "")
            d_vkey = cls._detect_vendor_key(d_name, vendors)
            if d_vkey:
                _add_vendor_link(d_vkey, f"저장장치({d_name}) 펌웨어·진단 도구")

        # 3) 감지된 충돌 드라이버 / GPU 이슈 / 보조 도구 링크 추가
        if latest_event:
            f_drv = str(latest_event.get("faulting_driver") or "").lower()
            if f_drv:
                drv_meta = known_drivers.get(f_drv) or {}
                drv_vkey = drv_meta.get("vendor") or cls._detect_vendor_key(f_drv, vendors)
                if drv_vkey:
                    _add_vendor_link(drv_vkey, f"충돌 감지 드라이버({f_drv}) 공식 지원")
            if latest_event.get("component") == "GPU" or latest_event.get("bugcheck_code_int") in (0x116, 0x117, 0x119):
                _add_vendor_link("ddu", "그래픽 드라이버 완전 제거(클린 설치 권장)")

        if sensors and not sensors.get("lhm_connected"):
            _add_vendor_link("lhm", "CPU 온도·전압 실시간 센서 자동 연동 도구")
        if not cdb_available:
            _add_vendor_link("windbg", "미니덤프 스택 트레이스 심층 분석 도구(cdb.exe)")

        # 심각도순 정렬 (WARNING 먼저)
        warnings.sort(key=lambda w: (0 if w.get("severity") == "WARNING" else 1, w.get("device_class", "")))

        return {
            "warnings": warnings,
            "outdated_count": sum(1 for w in warnings if w.get("severity") == "WARNING"),
            "official_links": list(links_map.values()),
        }
