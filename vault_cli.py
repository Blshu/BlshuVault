import os
import sys
import time
import hmac
import hashlib
import secrets
from pathlib import Path
import serial
import serial.tools.list_ports
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import uvicorn

BAUD_RATE = 9600
KEY_FILE = Path(__file__).parent / "vault_secret.key"

def find_arduino_port() -> str:
    ports = list(serial.tools.list_ports.comports())
    for p in ports:
        desc = (p.description or "").lower()
        dev = p.device.lower()
        if "tty." in dev:
            continue
        if any(k in desc or k in dev for k in ["usbserial", "usb serial", "usbmodem", "arduino", "ftdi", "ch340", "ttyacm", "ttyusb", "직렬"]):
            return p.device
    found = [f"{p.device} ({p.description})" for p in ports]
    raise RuntimeError(f"아두이노 보안키 포트를 찾을 수 없어! 감지된 포트: {found}")

class HardwareVault:
    def __init__(self, port: str | None = None):
        self.port = port or find_arduino_port()
        self.ser = serial.Serial(self.port, BAUD_RATE, timeout=1.0)
        time.sleep(2.0)
        self.ser.reset_input_buffer()

    def ping(self) -> bool:
        self.ser.write(b"PING\n")
        resp = self.ser.readline().decode("utf-8", errors="ignore").strip()
        return resp == "PONG:BLSHU_SHA256"

    def enroll(self) -> bytes:
        """256비트 비밀키를 생성해 아두이노 EEPROM과 로컬 키 파일에 동기화"""
        secret_key = secrets.token_bytes(32)
        hex_key = secret_key.hex()
        self.ser.reset_input_buffer()
        self.ser.write(f"SETKEY:{hex_key}\n".encode("utf-8"))

        resp = self.ser.readline().decode("utf-8", errors="ignore").strip()
        if resp != "OK:KEY_PROVISIONED":
            raise RuntimeError(f"키 등록 실패: {resp}")

        KEY_FILE.write_bytes(secret_key)
        try:
            os.chmod(KEY_FILE, 0o600)  # 소유자만 읽기/쓰기 가능하도록 권한 제한
        except Exception:
            pass
        return secret_key

    def sign_and_verify(self, challenge: str, secret_key: bytes, wait_timeout: float = 16.0) -> str:
        """아두이노에 챌린지를 보내 서명을 받고, 서버 비밀키로 HMAC-SHA256 교차 검증"""
        self.ser.reset_input_buffer()
        self.ser.write(f"SIGN:{challenge}\n".encode("utf-8"))

        deadline = time.time() + wait_timeout
        received_sig = None
        while time.time() < deadline:
            if self.ser.in_waiting:
                line = self.ser.readline().decode("utf-8", errors="ignore").strip()
                if line.startswith("SIG:"):
                    received_sig = line[4:].lower()
                    break
                if line.startswith("ERR:"):
                    raise PermissionError(f"보안키 거절됨: {line}")
            time.sleep(0.05)

        if not received_sig:
            raise TimeoutError("15초 안에 물리 터치(D2 -> GND) 승인이 이루어지지 않았어.")

        # 서버 측 독립 HMAC-SHA256 계산 및 상수 시간(Constant-Time) 비교 검증
        expected_sig = hmac.new(secret_key, challenge.encode("utf-8"), hashlib.sha256).hexdigest().lower()
        if not hmac.compare_digest(received_sig, expected_sig):
            raise ValueError(
                f"🚨 위조된 서명 감지! HMAC 교차 검증 실패!\n"
                f"수신됨: {received_sig}\n기대값: {expected_sig}"
            )
        return received_sig

    def close(self):
        if self.ser and self.ser.is_open:
            self.ser.close()

def load_secret_key() -> bytes:
    if not KEY_FILE.exists():
        raise FileNotFoundError(
            "등록된 비밀키(vault_secret.key)가 없어! 먼저 'python vault.py enroll'을 1회 실행해 줘."
        )
    key = KEY_FILE.read_bytes()
    if len(key) != 32:
        raise ValueError("vault_secret.key 크기가 32바이트가 아니야! 다시 enroll 해 줘.")
    return key

# --- 원격 HTTP 브릿지 서버 ---
app = FastAPI(title="Blshu Hardware Vault Verified Bridge")
vault_instance: HardwareVault | None = None

class SignReq(BaseModel):
    payload: str | None = None

@app.post("/auth")
def remote_auth(req: SignReq):
    global vault_instance
    secret_key = load_secret_key()
    if vault_instance is None:
        vault_instance = HardwareVault()
    challenge = req.payload or f"AUTH_{secrets.token_hex(4).upper()}"
    try:
        sig = vault_instance.sign_and_verify(challenge, secret_key)
        return {"status": "VERIFIED", "challenge": challenge, "signature": sig}
    except (PermissionError, TimeoutError, ValueError) as e:
        raise HTTPException(status_code=403, detail=str(e))

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "auth"

    if mode == "serve":
        load_secret_key()  # 서버 켜기 전 키 파일 존재 확인
        print("🚀 Blshu Vault 검증 서버 시작 (http://0.0.0.0:8409)")
        uvicorn.run(app, host="0.0.0.0", port=8409)
    else:
        vault = None
        try:
            vault = HardwareVault()
            print(f"🔌 포트 연결됨: {vault.port}")
            if not vault.ping():
                print("❌ PING 응답 실패!")
                sys.exit(1)

            if mode == "enroll":
                vault.enroll()
                print(f"🔑 256비트 비밀키 페어링 완료! ({KEY_FILE.name} 저장됨)")
                print("💡 이제부터는 'python vault.py'로 진짜 서명 검증이 작동해!")
            elif mode == "wipe":
                print("⚠️ 아두이노 EEPROM 키 초기화를 요청했어!")
                print("👉 진짜 초기화하려면 15초 안에 아두이노 D2 핀을 GND에 톡 터치해 줘...")
                old_timeout = vault.ser.timeout
                vault.ser.timeout = 16.0
                vault.ser.write(b"WIPE\n")
                resp = vault.ser.readline().decode("utf-8", errors="ignore").strip()
                vault.ser.timeout = old_timeout

                if resp == "OK:WIPED":
                    print(f"🧹 아두이노 내부 키 초기화 완료: {resp}")
                else:
                    print(f"🚫 초기화 취소됨 (터치 미입력 또는 타임아웃): {resp}")
            else:
                secret_key = load_secret_key()
                challenge = f"AUTH_{secrets.token_hex(4).upper()}"
                print(f"🔐 챌린지 전송: {challenge}")
                print("👉 아두이노 D2 핀을 GND에 톡 터치해 줘 (15초 제한)...")

                sig = vault.sign_and_verify(challenge, secret_key)
                print(f"✅ [수학적 HMAC-SHA256 교차 검증 통과!]")
                print(f"서명: {sig}")
        except Exception as e:
            print(f"🚫 실패: {e}")
            sys.exit(1)
        finally:
            if vault:
                vault.close()