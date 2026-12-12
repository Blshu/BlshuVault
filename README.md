# 🛡️ Blshu Vault & Blshu Secure Box

> **DIY Arduino Uno Hardware Security Key (HMAC-SHA256) + ChaCha20-Poly1305 Encrypted Vault & Global Git Push Gate**

**Blshu Vault**는 아두이노 우노(ATmega328P)의 내부 EEPROM에 256비트 비밀키를 격리하고, **물리적 핀 접촉(`D2` → `GND`) 또는 버튼 승인**을 거쳐야만 **FIPS 180-4 표준 HMAC-SHA256** 서명을 생성해 반환하는 오픈소스 하드웨어 보안 모듈입니다.

---

## ✨ 주요 기능 (Features)

* **하드웨어 격리 서명 (`Blshu Vault v2.2`):** 256비트 비밀키를 아두이노 EEPROM에 보관하며, 외부 시리얼 요청 시 물리 터치 승인이 없으면 서명을 거부합니다.
* **위조 기기 탐지 (`hmac.compare_digest`):** 서버/클라이언트 측 독립 교차 검증을 통해 복제된 펌웨어나 다른 키가 주입된 위조 기기를 상수 시간 비교로 즉시 차단합니다.
* **하드웨어 결합 암호화 금고 (`Blshu Secure Box`):** 검증된 하드웨어 서명에서 `HKDF-SHA256`으로 대칭키를 파생해 텍스트 메모와 일반 파일(`.blshu`)을 **ChaCha20-Poly1305 (AEAD)**로 봉인·해제합니다.
* **전역 `git push` 물리 승인 게이트:** `core.hooksPath` 기반 전역 `pre-push` 훅과 연동하여, 원격 저장소 푸시 전 아두이노 LCD에서 대상 레포와 브랜치를 확인하고 물리 터치로 승인합니다.
* **크로스플랫폼 지원:** Windows (`COMx`), Linux (`/dev/ttyACM*`, `/dev/ttyUSB*`), macOS (`/dev/cu.usbserial*`) 자동 포트 탐색.

---

## 🔌 하드웨어 구성 (Hardware Setup)

* **MCU:** Arduino Uno (ATmega328P)
* **Display:** 16x2 Character LCD (I2C 백팩 모듈, 주소 `0x27` 또는 `0x3F`)
* **Physical Approval Trigger:** `D2` 핀 ↔ `GND` 점퍼선/택트 스위치 접촉

| Arduino Pin | 연결 대상 | 비고 |
| :--- | :--- | :--- |
| `A4` / `A5` | I2C LCD `SDA` / `SCL` | 16x2 상태 및 챌린지 표시 |
| `D2` | 승인 스위치 / 점퍼선 | `INPUT_PULLUP` 활성 (LOW 감지 시 승인) |
| `GND` (D13 옆) | 승인 공통 접지 | `5V` 핀과의 물리적 쇼트 방지를 위해 디지털 헤더 측 GND 권장 |

---

## 🚀 빠른 시작 (Quick Start)

### 1. 의존성 설치
```bash
pip install pyserial cryptography fastapi uvicorn
```

### 2. 최초 1회 키 페어링 (`enroll`)
아두이노 펌웨어 업로드 후 PC와 256비트 비밀키를 동기화합니다.
```bash
python vault.py enroll
```
*(생성된 `vault_secret.key`는 절대 외부에 공유하거나 Git에 커밋하지 마세요.)*

### 3. 물리 터치 인증 및 커스텀 챌린지 테스트
```bash
python vault.py "AUTH_TEST_01"
```

### 4. Blshu Secure Box (암호화 금고 & 파일 잠금)
```bash
# 비밀 항목 저장 및 조회
python secure_box.py set api_token "my_secret_token_2026"
python secure_box.py get api_token

# 일반 파일 통째로 암호화 봉인 (--shred 옵션 시 원본 파기)
python secure_box.py lock secret.txt --shred
python secure_box.py unlock secret.txt.blshu
```

### 5. 전역 `git push` 물리 승인 훅 적용
```bash
git config --global core.hooksPath ~/.git-hooks
```

---

## 🐛 Known Issue: Box of Death (BoD)

* **증상:** `READY` 대기 상태에서 `D2` 핀을 `GND`에 접촉하는 순간 LCD 화면의 글자가 사라지고 검은 네모 블록(`■ ■ ■ ■`)만 표시되며 멈추는 현상.
* **원인:** 점퍼선 접촉 순간의 미세 전압 흔들림(글리치) 또는 인접 전원 핀 스침으로 인해 I2C LCD 컨트롤러(`HD44780`/`PCF8574`)의 내부 상태 레지스터가 초기화됨.
* **해결 방법:** 아두이노 보드 좌측 상단의 **RESET 버튼**을 1회 누르면 `setup()`이 재실행되며 LCD가 정상 초기화됩니다. 예방을 위해 `POWER` 헤더 대신 `D13` 옆의 `GND` 핀 사용을 권장합니다.

---

## 📄 License
MIT License — Created by **Blshu**