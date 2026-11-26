# -*- coding: utf-8 -*-
"""
시스템 종료/블루스크린 코드 및 하드웨어/소프트웨어 진단 사전
"""

# 블루스크린(BugCheck) 코드 매핑 테이블
# 형식: 코드(16진수 및 10진수): (명칭, 분류[HARDWARE/SOFTWARE/COMPLEX], 의심부품/영역, 한국어 설명)
BUGCHECK_DATABASE = {
    0x0: {
        "name": "SUDDEN_POWER_LOSS",
        "category": "HARDWARE",
        "component": "PSU_OR_POWER",
        "title": "비정상 전력 차단 / 갑작스러운 전원 꺼짐 (BugCheck 0)",
        "summary": "블루스크린 덤프조차 남기지 못하고 PC 전원이 픽 꺼지거나 재부팅되었습니다.",
        "description": "파워서플라이 전력 공급 중단, 멀티탭 전원 차단, 메인보드 전원부 과부하 차단, 혹은 전원선 접촉 불량일 가능성이 매우 높습니다."
    },
    0x116: {
        "name": "VIDEO_TDR_FAILURE",
        "category": "COMPLEX",  # 드라이버 문제일 수도 있고 GPU 하드웨어 불량일 수도 있음
        "component": "GPU",
        "title": "그래픽카드 응답 시간 초과 (VIDEO_TDR_FAILURE)",
        "summary": "그래픽카드가 작업 중 응답하지 않아 Windows가 리셋을 시도했으나 복구하지 못했습니다.",
        "description": "NVIDIA/AMD 그래픽 드라이버 충돌이거나, 그래픽카드 칩셋 냉각 불량(과열), VRAM 냉납 또는 GPU 하드웨어 노후화가 주원인입니다."
    },
    0x117: {
        "name": "VIDEO_TDR_TIMEOUT_DETECTED",
        "category": "COMPLEX",
        "component": "GPU",
        "title": "그래픽 드라이버 타임아웃 감지",
        "summary": "그래픽 드라이버가 제한 시간 내에 프레임을 렌더링하지 못했습니다.",
        "description": "그래픽카드 드라이버 충돌 또는 GPU 과열 및 파워 공급 불안정으로 발생합니다."
    },
    0x119: {
        "name": "VIDEO_SCHEDULER_INTERNAL_ERROR",
        "category": "COMPLEX",
        "component": "GPU",
        "title": "비디오 스케줄러 내부 오류",
        "summary": "DirectX 및 그래픽 서브시스템 스케줄러에서 치명적 에러가 발생했습니다.",
        "description": "그래픽 드라이버 손상 또는 그래픽카드 하드웨어 이상입니다."
    },
    0x124: {
        "name": "WHEA_UNCORRECTABLE_ERROR",
        "category": "HARDWARE",
        "component": "CPU_OR_MAINBOARD",
        "title": "하드웨어 치명적 오류 (WHEA_UNCORRECTABLE_ERROR)",
        "summary": "CPU, 메인보드 버스, 캐시 메모리 또는 NVMe SSD에서 복구 불가능한 하드웨어 결함이 감지되었습니다.",
        "description": "CPU 과열, CPU 전압 부족(언더볼팅/오버클럭 실패), 메인보드 칩셋 불량, 또는 CPU 자체의 물리적 고장입니다."
    },
    0x1A: {
        "name": "MEMORY_MANAGEMENT",
        "category": "HARDWARE",
        "component": "RAM",
        "title": "메모리 관리자 치명적 오류 (MEMORY_MANAGEMENT)",
        "summary": "Windows의 메모리 관리 서브시스템이 손상된 메모리 주소나 데이터를 감지했습니다.",
        "description": "RAM(메모리) 모듈 불량, 램 슬롯 접촉 불량, XMP/EXPO 오버클럭 불안정 또는 메인보드 메모리 채널 이상입니다."
    },
    0x50: {
        "name": "PAGE_FAULT_IN_NONPAGED_AREA",
        "category": "COMPLEX",
        "component": "RAM_OR_DRIVER",
        "title": "비페이지 메모리 영역 참조 실패 (PAGE_FAULT)",
        "summary": "시스템이 유효하지 않은 메모리 주소에 접근을 시도했습니다.",
        "description": "불량 RAM 모듈, 결함 있는 시스템 서비스 드라이버, 백신 프로그램 또는 가상 메모리(페이징 파일) 손상이 원인입니다."
    },
    0x3B: {
        "name": "SYSTEM_SERVICE_EXCEPTION",
        "category": "SOFTWARE",
        "component": "DRIVER_OR_SYSTEM",
        "title": "시스템 서비스 예외 오류",
        "summary": "사용자 모드에서 실행되는 루틴이 보호된 커널 권한 영역을 침범했습니다.",
        "description": "보통 손상된 드라이버(그래픽, 사운드, 보안 프로그램), 백신 충돌 또는 윈도우 시스템 파일 손상으로 인해 발생합니다."
    },
    0xD1: {
        "name": "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        "category": "SOFTWARE",
        "component": "DRIVER",
        "title": "드라이버 IRQL 수준 부적합 오류",
        "summary": "특정 드라이버가 허용되지 않은 높은 우선순위(IRQL)에서 잘못된 메모리에 접근했습니다.",
        "description": "네트워크(Wi-Fi/LAN) 드라이버, USB 장치 드라이버, 그래픽 드라이버 또는 백신/방화벽 필터 드라이버의 버그입니다."
    },
    0x0A: {
        "name": "IRQL_NOT_LESS_OR_EQUAL",
        "category": "COMPLEX",
        "component": "RAM_OR_DRIVER",
        "title": "커널 프로세스 IRQL 위반",
        "summary": "커널 프로세스나 드라이버가 잘못된 인터럽트 수준에서 메모리 접근을 시도했습니다.",
        "description": "불량 드라이버 또는 메모리(RAM) 결함이 주원인입니다."
    },
    0x9F: {
        "name": "DRIVER_POWER_STATE_FAILURE",
        "category": "SOFTWARE",
        "component": "POWER_DRIVER",
        "title": "드라이버 전원 상태 전환 실패",
        "summary": "PC가 절전 모드로 들어가거나 깨어날 때, 또는 종료할 때 드라이버가 응답하지 못했습니다.",
        "description": "Windows 빠른 시작(Fast Startup) 기능과의 충돌, 구형 칩셋/블루투스/Wi-Fi 드라이버의 전원 관리 버그입니다."
    },
    0x7E: {
        "name": "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        "category": "SOFTWARE",
        "component": "DRIVER_OR_SYSTEM",
        "title": "시스템 스레드 예외 미처리",
        "summary": "커널 스레드가 처리되지 않은 예외를 발생시켰습니다.",
        "description": "최근 설치된 하드웨어 드라이버 손상, 윈도우 업데이트 오류, 또는 호환되지 않는 시스템 유틸리티 때문입니다."
    },
    0x7A: {
        "name": "KERNEL_DATA_INPAGE_ERROR",
        "category": "HARDWARE",
        "component": "STORAGE",
        "title": "커널 데이터 페이징 읽기 실패",
        "summary": "SSD나 하드디스크에서 필요한 시스템 데이터를 읽어 들이지 못했습니다.",
        "description": "SSD/HDD 배드섹터 또는 수명 다함, SATA/NVMe 케이블 접촉 불량, 디스크 컨트롤러 고장입니다."
    },
    0x77: {
        "name": "KERNEL_STACK_INPAGE_ERROR",
        "category": "HARDWARE",
        "component": "STORAGE",
        "title": "커널 스택 페이징 실패",
        "summary": "저장장치에서 커널 스택 페이지를 메모리로 읽어 들이는 과정에서 I/O 오류가 발생했습니다.",
        "description": "저장장치(SSD/HDD)의 물리적 고장 또는 전원 케이블 연결 불안정입니다."
    },
    0x7B: {
        "name": "INACCESSIBLE_BOOT_DEVICE",
        "category": "COMPLEX",
        "component": "STORAGE",
        "title": "부팅 디바이스 접근 불가",
        "summary": "부팅 중 Windows 시스템 드라이브를 인식하거나 읽지 못했습니다.",
        "description": "부팅 디스크(SSD) 고장, BIOS/UEFI의 AHCI/RAID 모드 변경, 부트 레코드(BCD) 손상입니다."
    },
    0x133: {
        "name": "DPC_WATCHDOG_VIOLATION",
        "category": "COMPLEX",
        "component": "STORAGE_OR_DRIVER",
        "title": "DPC 감시 타이머 초과",
        "summary": "특정 드라이버나 하드웨어가 시스템 DPC 큐를 비정상적으로 길게 독점했습니다.",
        "description": "구형 SSD 펌웨어 버그, 저장장치 드라이버(SATA AHCI), 또는 그래픽 드라이버 지연 문제입니다."
    },
    0x139: {
        "name": "KERNEL_SECURITY_CHECK_FAILURE",
        "category": "SOFTWARE",
        "component": "SYSTEM_INTEGRITY",
        "title": "커널 보안 검사 실패",
        "summary": "커널이 중요한 데이터 구조체의 오염이나 변조를 감지하여 시스템을 정지시켰습니다.",
        "description": "손상된 시스템 파일, 게임 안티치트 프로그램(Vanguard/EAC 등) 충돌, 바이러스/악성코드 후킹입니다."
    },
    0xEF: {
        "name": "CRITICAL_PROCESS_DIED",
        "category": "COMPLEX",
        "component": "STORAGE_OR_SYSTEM",
        "title": "핵심 시스템 프로세스 비정상 종료",
        "summary": "Windows 구동에 필수적인 svchost, csrss 등의 프로세스가 강제 종료되었습니다.",
        "description": "시스템 파일 손상, 또는 저장장치(SSD)가 순간적으로 인식 해제(드롭아웃)되어 파일이 읽히지 않은 경우입니다."
    },
    0x1E: {
        "name": "KMODE_EXCEPTION_NOT_HANDLED",
        "category": "SOFTWARE",
        "component": "DRIVER",
        "title": "커널 모드 예외 미처리",
        "summary": "커널 모드 프로그램이 처리기가 없는 예외를 발생시켰습니다.",
        "description": "호환되지 않는 드라이버 또는 백신/방화벽 소프트웨어 오류입니다."
    },
    0x109: {
        "name": "CRITICAL_STRUCTURE_CORRUPTION",
        "category": "COMPLEX",
        "component": "RAM_OR_SYSTEM",
        "title": "중요 커널 구조 손상 감지",
        "summary": "커널이 자신의 중요 코드나 데이터 블록이 예기치 않게 변경된 것을 발견했습니다.",
        "description": "물리 메모리(RAM) 결함, 또는 커널 패치/루트킷 충돌입니다."
    }
}

# 잘 알려진 충돌 유발 드라이버 데이터베이스
KNOWN_DRIVERS = {
    "nvlddmkm.sys": {
        "name": "NVIDIA GeForce 그래픽 드라이버",
        "component": "GPU",
        "recommendation": "NVIDIA 공식 최신 드라이버 클린 설치(DDU 권장) 또는 그래픽카드 쿨링 팬 상태 점검"
    },
    "amdkmdag.sys": {
        "name": "AMD Radeon 그래픽 드라이버",
        "component": "GPU",
        "recommendation": "AMD Adrenalin 최신 드라이버 클린 설치 또는 GPU 온도 확인"
    },
    "igdkmd64.sys": {
        "name": "Intel 내장 그래픽 드라이버",
        "component": "GPU",
        "recommendation": "인텔 드라이버 및 지원 도우미(DSA)를 통한 최신 내장 그래픽 드라이버 업데이트"
    },
    "dxgkrnl.sys": {
        "name": "Microsoft DirectX 그래픽 커널",
        "component": "GPU",
        "recommendation": "외장 그래픽 드라이버 충돌로 DirectX 커널이 죽은 경우가 많습니다. 그래픽 드라이버를 재설치하세요."
    },
    "ntoskrnl.exe": {
        "name": "Windows OS 커널 핵심 파일",
        "component": "SYSTEM_INTEGRITY",
        "recommendation": "커널 자체가 손상되었거나 불량 램으로 인한 메모리 데이터 오염입니다. SFC/DISM 수리 및 램 테스트 권장"
    },
    "tcpip.sys": {
        "name": "TCP/IP 프로토콜 네트워크 드라이버",
        "component": "NETWORK_DRIVER",
        "recommendation": "유무선 랜카드(Realtek/Intel) 최신 드라이버 설치 및 네트워크 스택 리셋"
    },
    "rt640x64.sys": {
        "name": "Realtek PCIe 기가비트 이더넷 드라이버",
        "component": "NETWORK_DRIVER",
        "recommendation": "Realtek 공식 사이트에서 최신 유선 랜 드라이버 다운로드 후 설치"
    },
    "vgk.sys": {
        "name": "Riot Vanguard (발로란트 안티치트)",
        "component": "SECURITY_SOFTWARE",
        "recommendation": "뱅가드 안티치트 삭제 후 재설치 또는 Windows 가상화/보안 부팅(Secure Boot) 설정 점검"
    },
    "easyanticheat.sys": {
        "name": "Easy Anti-Cheat 드라이버",
        "component": "SECURITY_SOFTWARE",
        "recommendation": "해당 게임의 안티치트 서비스 복구 실행 또는 백신 실시간 감시 예외 등록"
    },
    "storport.sys": {
        "name": "Microsoft 스토리지 포트 드라이버",
        "component": "STORAGE",
        "recommendation": "SSD 펌웨어 업데이트 및 메인보드 칩셋 드라이버 업데이트, SSD 배드섹터 점검"
    },
    "storahci.sys": {
        "name": "SATA AHCI 컨트롤러 드라이버",
        "component": "STORAGE",
        "recommendation": "SATA 케이블 점검, SSD 연결 포트 변경 또는 SSD 상태 검사"
    }
}
