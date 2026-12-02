# Windows 코드 서명 (Code Signing) 및 배포 신뢰성 가이드

Windows Defender SmartScreen은 신뢰할 수 있는 인증 기관(CA)의 **Authenticode 디지털 서명**이 없는 신규 `.exe` 실행 시 "Windows의 PC 보호" 경고를 표시합니다.

## 현재 적용된 배포 신뢰성 보호 장치 (인증서 도입 전)
1. **GitHub Actions 공개 빌드**: 로컬 PC가 아닌 투명한 GitHub Actions Windows 러너에서 단위 테스트 통과 후에만 `PC_ShutDown_Doctor.exe`를 빌드합니다.
2. **SHA-256 무결성 검증 (`SHA256SUMS.txt`)**: 모든 릴리스에 `SHA256SUMS.txt`를 동봉합니다.
3. **GitHub Artifact Build Provenance Attestation**: `actions/attest-build-provenance@v2`를 통해 해당 `.exe`가 어떤 커밋과 워크플로에서 빌드되었는지 암호학적으로 증명합니다.
   ```bash
   gh attestation verify PC_ShutDown_Doctor.exe --repo 20203074/computer_self_diagnosis
   ```

---

## 추후 코드 서명(Authenticode) 활성화 방법

[.github/workflows/release.yml](../.github/workflows/release.yml)에는 **자동 코드 서명 파이프라인이 이미 내장**되어 있으며, 인증서 시크릿을 등록하면 다음 태그 릴리스(`v*`)부터 자동으로 서명 및 RFC 3161 타임스탬핑이 수행됩니다.

### 1. 인증서 선택 옵션
| 옵션 | 특징 | SmartScreen 평판 |
|---|---|---|
| **Azure Trusted Signing (Microsoft)** | 월 구독형(약 \$9.99/월), HSM/하드웨어 토큰 불필요, GitHub Actions 연동 간편 | 높음 (즉시 신뢰 형성 빠름) |
| **SignPath Foundation (OSS 무료)** | 공개 오픈소스 프로젝트 대상 무료 코드 서명 지원 | 높음 |
| **OV / EV 코드 서명 인증서 (PFX/HSM)** | DigiCert, Sectigo 등 상용 CA 발급 | EV는 즉시 신뢰, OV는 다운로드 평판 누적 필요 |

### 2. PFX 인증서 기반 GitHub Secrets 설정
저장소 **Settings → Secrets and variables → Actions**에 아래 시크릿을 등록합니다:

| Secret 이름 | 설명 |
|---|---|
| `WINDOWS_SIGN_CERT_PFX` | `.pfx` 인증서 파일의 Base64 인코딩 문자열 (`[Convert]::ToBase64String([IO.File]::ReadAllBytes("cert.pfx"))`) |
| `WINDOWS_SIGN_CERT_PASSWORD` | `.pfx` 파일 암호 |
| `WINDOWS_SIGN_TIMESTAMP_URL` *(선택)* | RFC 3161 타임스탬프 서버 URL (기본값: `http://timestamp.digicert.com`) |

### 3. 서명 검증 (사용자 측)
서명이 활성화된 릴리스를 내려받은 뒤 PowerShell에서 아래 명령으로 서명과 해시를 모두 검증할 수 있습니다:
```powershell
Get-AuthenticodeSignature .\PC_ShutDown_Doctor.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
Get-FileHash .\PC_ShutDown_Doctor.exe -Algorithm SHA256
```
