# 🩺 PC 꺼짐 해결사 (ShutDown Doctor)

> **Windows PC가 비정상적으로 꺼졌을 때 원인을 정밀 진단하고, 실시간 온도·전압 센서 및 미니덤프 스택 분석, SQLite 이력 기반 수리 전/후 비교, 규칙 DB 자동 동기화, 최소 권한 소프트웨어 수리를 지원하는 도구입니다.**

---

## 🌟 주요 기능 및 아키텍처

1. **🔍 정밀 진단 & 센서/미니덤프/드라이버 심화 (`core/analyzer.py`, `sensors.py`, `minidump_analyzer.py`, `driver_advisor.py`)**
   - Windows 이벤트 로그(`Kernel-Power 41`, `Event 6008`, `WER 1001`, `WHEA-Logger`, **과열 긴급 셧다운 `Event ID 86` 전용**) 수집 및 UTF-8 안전 파싱
   - **실시간 온도·전압 센서 연동**: `LibreHardwareMonitor`/`OpenHardwareMonitor` WMI + `nvidia-smi` 실시간 GPU 온도·소비전력·팬 + Windows WMI 폴백, ATX 전원 레일(±5%) 및 과열 임계치 경고
   - **미니덤프(`.dmp`) 구조적 분석**: `PAGEDU64`/`PAGEDUMP` 바이너리 헤더 직접 파싱 + Windows Debugging Tools(`cdb.exe`) 설치 시 `!analyze -v; kP 12` 스택 트레이스 심층 분석(온라인 심볼 연계 토글 지원)
   - **드라이버 구버전 경고 & 공식 제조사 지원 링크**: `Win32_PnPSignedDriver` 기반 버전·연식 점검(NVIDIA WDDM 버전 자동 정규화) 및 장착 하드웨어(NVIDIA/AMD/Intel/Realtek/ASUS/MSI/GIGABYTE/ASRock/SSD 제조사 등) 공식 HTTPS 다운로드 링크 자동 연결
2. **🗄️ 로컬 SQLite 이력 & 수리 전/후 비교 (`history/store.py`, `ui/tabs/history_tab.py`)**
   - Python 표준 라이브러리 `sqlite3`(WAL 모드)로 별도 용량 증가 없이 `%LOCALAPPDATA%\PCShutDownDoctor\history\diagnosis_history.db`에 저장 (기존 JSON 이력 자동 1회 마이그레이션)
   - **수리 전/후 7일 크래시 빈도 자동 비교** 및 **기간별(7일/14일/30일/전체) · 원인 유형별 SQL 필터링** + 순수 Tkinter `Canvas` 인포그래픽 대시보드
3. **☁️ 규칙 DB 원격 자동 동기화 (`core/rules_sync.py`, `core/data_loader.py`, `data/manifest.json`)**
   - `.exe` 재설치 없이 GitHub Raw JSON의 `manifest.json` ETag(`If-None-Match`) 및 SHA-256 해시만 확인해 변경된 진단 사전(`bugchecks.json`, `drivers.json`, `hardware_guides.json`, `driver_policies.json`)만 안전하게 갱신
   - SHA-256 무결성 검증 + 스키마 유효성 검사 통과 후 원자적 캐시 반영, 오프라인 시 내장 번들 JSON으로 자동 폴백
4. **🔒 최소 권한 기반 소프트웨어 수리 (`core/repair_engine.py`)**
   - 메인 GUI는 일반 권한 유지, 승인된 화이트리스트 작업만 `ShellExecuteExW` 단발성 승격 워커(`--run-task`)로 격리 실행(프로세스 종료 감시 및 UTF-8 바이너리 증분 로그 드레인)
   - 스마트 `DISM /CheckHealth` 우선 점검, `sfc.exe` UTF-16LE 출력 자동 디코딩, `mdsched.exe` UAC 안전 실행, `wuauserv`/`bits` `try...finally` 재시작 보장
5. **📄 공유용 보고서 (`core/report_generator.py`)**
   - 시스템 사양, 실시간 센서, 미니덤프 분석, 드라이버 구버전 경고 및 공식 링크가 포함된 `.txt` 및 XSS 이스케이프 `.html` 보고서 생성

---

## 🚀 다운로드 및 실행 방법

### 방법 1: 일반 사용자 (Python 미설치 PC — GitHub Releases 권장)
1. 저장소 우측 **Releases** 탭에서 최신 `PC_ShutDown_Doctor.exe`와 `SHA256SUMS.txt`를 다운로드합니다.
2. *(선택 권장)* PowerShell에서 SHA-256 해시 및 GitHub Build Attestation을 검증합니다:
   ```powershell
   Get-FileHash .\PC_ShutDown_Doctor.exe -Algorithm SHA256
   ```
3. `PC_ShutDown_Doctor.exe`를 일반 권한으로 실행합니다. (수리 도구 사용 시에만 명령어 미리보기 후 UAC 승인)

### 방법 2: 개발자 / 소스코드 직접 실행 (Python 3.10+)
```bash
pip install -r requirements.txt

# GUI 실행 (일반 권한 보안 모드 권장)
python main.py

# 규칙 DB 원격 동기화 (CLI)
python main.py --sync-rules

# CLI 정밀 진단 및 보고서 저장 (오프라인 시 --no-cdb-symbols 추가 가능)
python main.py --cli --export-txt shutdown_report.txt --export-html shutdown_report.html

# 단위 테스트 실행
python -m unittest discover -s tests -v
```

---

## 📂 프로젝트 구조

```text
computer_self_diagnosis/
├── .github/workflows/
│   └── release.yml          # CI 테스트, manifest SHA-256 검증, 선택 코드서명, Attestation & Release
├── docs/
│   └── CODE_SIGNING.md      # Windows SmartScreen 완화 및 Authenticode 코드 서명 가이드
├── data/
│   ├── manifest.json        # 규칙 DB 버전 및 파일별 SHA-256 매니페스트
│   ├── bugchecks.json       # 블루스크린(BugCheck) 코드 사전 (20종)
│   ├── drivers.json         # 알려진 충돌 드라이버 및 제조사 매핑 사전
│   ├── driver_policies.json # 드라이버 권장 최소 버전·연식 기준 및 공식 HTTPS 지원 링크
│   └── hardware_guides.json # 부품별 자가 점검·교체 가이드
├── core/
│   ├── data_loader.py       # 캐시 우선 / 번들 폴백 JSON 로더 및 SHA-256 유틸
│   ├── rules_sync.py        # GitHub Raw JSON ETag·SHA-256 자동 동기화 엔진
│   ├── sensors.py           # LibreHardwareMonitor / nvidia-smi / WMI 실시간 온도·전압 센서
│   ├── minidump_analyzer.py # PAGEDU64/PAGEDUMP 바이너리 헤더 + cdb.exe !analyze -v 스택 분석기
│   ├── driver_advisor.py    # 드라이버 버전·연식 경고 및 공식 제조사 링크 매칭기
│   ├── analyzer.py          # 통합 시스템 진단 엔진
│   ├── repair_engine.py     # 최소 권한 화이트리스트 수리 엔진
│   └── report_generator.py  # XSS 안전 HTML/TXT 보고서 생성기
├── history/
│   └── store.py             # 로컬 SQLite3 이력 DB, 자동 마이그레이션, 수리 전/후 비교 및 필터링
├── controller/
│   ├── theme.py             # UI/UX 디자인 토큰
│   └── app_controller.py    # 상태·락·SQLite 이력·규칙 동기화·권한 분리 컨트롤러
├── ui/
│   ├── app.py               # CustomTkinter 메인 윈도우
│   └── tabs/                # 5개 모듈 탭 (진단/수리/하드웨어/이력 대시보드/보고서)
└── tests/
    └── test_core.py         # 핵심 로직·보안·SQLite·동기화·센서·미니덤프·드라이버 단위 테스트
```

---

## 📦 릴리스(.exe) 및 코드 서명 정책

- 빌드된 `.exe` 바이너리는 **Git 브랜치에 커밋하지 않고** 태그(`git tag v1.0.0 && git push origin v1.0.0`) 기반 **GitHub Releases**로만 배포합니다.
- 모든 릴리스에는 `SHA256SUMS.txt`와 **GitHub Artifact Build Provenance Attestation**이 자동 첨부되며, Authenticode 코드 서명 인증서 시크릿을 등록하면 자동 서명됩니다. 자세한 내용은 [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)를 참고하세요.
