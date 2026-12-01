# 🩺 PC 꺼짐 해결사 (ShutDown Doctor)

> **Windows PC가 비정상적으로 꺼졌을 때 원인을 진단하고, 하드웨어 점검·교체 가이드를 제공하며, 최소 권한 원칙으로 소프트웨어 수리를 지원하는 도구입니다.**

---

## 🌟 주요 기능 및 보안 설계

1. **🔍 원인 정밀 진단 (`core/analyzer.py`)**
   - Windows 이벤트 로그(`Kernel-Power 41`, `Event 6008`, `WER 1001`, `WHEA-Logger`, `Thermal Shutdown 86/125`) 분석
   - 시간 윈도우(±60초) 기반 원인 드라이버 매칭 및 점수 기반 의심 부품 우선순위 산정
   - 저장장치 SMART 상태 및 빠른 시작(Fast Startup) 레지스트리 상태 점검
2. **🔒 최소 권한 기반 소프트웨어 수리 (`core/repair_engine.py`)**
   - 메인 GUI 앱은 **항상 일반 사용자 권한**을 유지합니다.
   - 수리 작업 실행 전 **실행될 정확한 명령어를 미리 안내**하고, 승인한 화이트리스트 작업만 단발성 승격 워커(`--run-task`)로 실행합니다.
   - `shell=True` / `os.system`을 제거하고 `winreg` 표준 API 및 인자 리스트 실행을 사용합니다.
   - Windows Update 캐시 정리 시 `try...finally`로 `wuauserv`/`bits` 서비스 재시작을 보장합니다.
3. **📦 외부 JSON 지식 데이터 & 캐시 관리 (`data/`, `core/data_loader.py`)**
   - 블루스크린 코드(`data/bugchecks.json`), 드라이버 사전(`data/drivers.json`), 하드웨어 가이드(`data/hardware_guides.json`)를 JSON으로 분리했습니다.
   - 패키지 기준 절대 경로로 로드하므로 실행 경로(CWD)가 바뀌어도 데이터 유실이 발생하지 않습니다.
   - 최근 진단 결과는 `%LOCALAPPDATA%\PCShutDownDoctor\last_analysis_cache.json`에 원자적으로 캐싱됩니다.
4. **🎨 Controller 계층 기반 UI/UX 통일 (`controller/`, `ui/`)**
   - `controller/theme.py`에서 색상·폰트·배지 스타일을 일원화하고, `controller/app_controller.py`에서 상태·스레드 락·캐시·권한 분리를 조율합니다.

---

## 📂 프로젝트 구조

```text
computer_self_diagnosis/
├── data/
│   ├── bugchecks.json       # 블루스크린(BugCheck) 코드 사전 (20종)
│   ├── drivers.json         # 알려진 충돌 드라이버 사전
│   └── hardware_guides.json # 부품별 자가 점검·교체 가이드
├── core/
│   ├── data_loader.py       # JSON 로더 및 로컬 캐시 관리
│   ├── constants.py         # JSON 기반 상수 파사드
│   ├── analyzer.py          # Windows 이벤트 로그 및 시스템 진단 엔진
│   ├── hardware_advisor.py  # 하드웨어 가이드 조회 및 키 정규화
│   ├── repair_engine.py     # 최소 권한 화이트리스트 수리 엔진
│   └── report_generator.py  # XSS 안전 HTML/TXT 보고서 생성기
├── controller/
│   ├── theme.py             # UI/UX 디자인 토큰 (색상, 폰트, 탭, 배지)
│   └── app_controller.py    # 상태·동시성 락·권한 분리·보고서 컨트롤러
├── ui/
│   └── app.py               # CustomTkinter 다크 테마 GUI View
├── tests/
│   └── test_core.py         # 핵심 로직·보안·JSON 단위 테스트
├── main.py                  # 통합 진입점 (GUI / CLI / --run-task 워커)
├── run.bat                  # 일반 권한 보안 모드 실행 (권장)
├── run_admin.bat            # 전체 관리자 권한 실행 (선택)
└── requirements.txt         # Python 의존성 명세
```

---

## 🚀 설치 및 실행 방법

```bash
pip install -r requirements.txt

# GUI 실행 (일반 권한 보안 모드 권장)
python main.py

# CLI 진단 및 보고서 저장
python main.py --cli --export-txt shutdown_report.txt --export-html shutdown_report.html

# 단위 테스트 실행
python -m unittest discover -s tests -v
```

---

## 📦 릴리스(.exe) 배포 및 무결성 검증

- 빌드된 `.exe` 바이너리는 Git 브랜치에 직접 커밋하지 않습니다(`.gitignore`에서 `*.exe` 차단).
- 버전 태그(예: `git tag v1.0.0 && git push origin v1.0.0`)를 푸시하면 [.github/workflows/release.yml](.github/workflows/release.yml)가 Windows 러너에서 테스트를 통과한 소스로 `PC_ShutDown_Doctor.exe`와 `SHA256SUMS.txt`를 자동 빌드해 **GitHub Releases**에 업로드합니다.
- 다운로드한 실행 파일의 무결성은 아래 명령어로 검증할 수 있습니다:
  ```powershell
  Get-FileHash .\PC_ShutDown_Doctor.exe -Algorithm SHA256
  ```

