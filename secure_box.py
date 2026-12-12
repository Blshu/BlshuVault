import os
import sys
import json
import struct
import base64
import secrets
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from vault import HardwareVault, load_secret_key

BOX_FILE = Path(__file__).parent / "blshu_box.enc"
FILE_MAGIC = b"BLSHUBOX\x01"  # 9바이트 바이너리 포맷 시그니처

def derive_box_key(vault: HardwareVault, secret_key: bytes, salt_hex: str, context: bytes) -> bytes:
    """아두이노 하드웨어 서명(HMAC-SHA256)으로부터 ChaCha20-Poly1305 256비트 키 파생"""
    challenge = f"BOX_{salt_hex[:16].upper()}"
    print(f"🔐 금고 챌린지 전송: {challenge}")
    print("👉 아두이노 D2 핀을 GND에 톡 터치해 줘 (15초 제한)...")

    hw_signature_hex = vault.sign_and_verify(challenge, secret_key)
    print("✅ 하드웨어 보안키 교차 검증 통과!")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(salt_hex),
        info=context,
    )
    return hkdf.derive(bytes.fromhex(hw_signature_hex))

# --- 1. 텍스트 비밀 메모 금고 ---
def load_vault_data(vault: HardwareVault, secret_key: bytes) -> dict:
    if not BOX_FILE.exists():
        return {"secrets": {}}

    envelope = json.loads(BOX_FILE.read_text(encoding="utf-8"))
    salt_hex = envelope["salt"]
    nonce = base64.b64decode(envelope["nonce"])
    ciphertext = base64.b64decode(envelope["ciphertext"])

    aes_key = derive_box_key(vault, secret_key, salt_hex, b"Blshu-Secure-Box-v1")
    chacha = ChaCha20Poly1305(aes_key)
    plaintext = chacha.decrypt(nonce, ciphertext, associated_data=b"BLSHU_BOX_HEADER")
    return json.loads(plaintext.decode("utf-8"))

def save_vault_data(vault: HardwareVault, secret_key: bytes, data: dict):
    salt_hex = secrets.token_hex(16)
    nonce = secrets.token_bytes(12)

    aes_key = derive_box_key(vault, secret_key, salt_hex, b"Blshu-Secure-Box-v1")
    chacha = ChaCha20Poly1305(aes_key)
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    ciphertext = chacha.encrypt(nonce, plaintext, associated_data=b"BLSHU_BOX_HEADER")

    envelope = {
        "version": "1.0",
        "cipher": "ChaCha20-Poly1305 + BlshuVault-HMAC-SHA256",
        "salt": salt_hex,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    BOX_FILE.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    print(f"🔒 Blshu Secure Box 암호화 저장 완료! ({BOX_FILE.name})")

# --- 2. 바이너리 파일 통째로 잠그기 / 복호화 ---
def lock_file(vault: HardwareVault, secret_key: bytes, target_path: Path, delete_original: bool = False):
    if not target_path.is_file():
        raise FileNotFoundError(f"대상 파일을 찾을 수 없어: {target_path}")

    raw_bytes = target_path.read_bytes()
    orig_name_bytes = target_path.name.encode("utf-8")

    # 원본 파일명까지 암호화 페이로드 안에 같이 봉인!
    payload = struct.pack(">H", len(orig_name_bytes)) + orig_name_bytes + raw_bytes

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = FILE_MAGIC + salt + nonce  # 9 + 16 + 12 = 37바이트 평문 헤더

    aes_key = derive_box_key(vault, secret_key, salt.hex(), b"Blshu-Secure-File-v1")
    chacha = ChaCha20Poly1305(aes_key)
    # 헤더(Magic + Salt + Nonce)를 AAD로 묶어서 변조 방지!
    ciphertext = chacha.encrypt(nonce, payload, associated_data=header)

    out_path = target_path.with_name(target_path.name + ".blshu")
    out_path.write_bytes(header + ciphertext)
    print(f"🔒 파일 암호화 봉인 완료: {out_path.name} ({len(ciphertext):,} bytes)")

    if delete_original:
        target_path.unlink()
        print(f"🧹 원본 평문 파일 삭제 완료: {target_path.name}")

def unlock_file(vault: HardwareVault, secret_key: bytes, locked_path: Path, out_dir: Path | None = None):
    if not locked_path.is_file():
        raise FileNotFoundError(f"암호화된 파일을 찾을 수 없어: {locked_path}")

    blob = locked_path.read_bytes()
    if len(blob) < 37 or blob[:9] != FILE_MAGIC:
        raise ValueError("올바른 Blshu Secure Box(.blshu) 암호화 파일이 아니야!")

    header = blob[:37]
    salt = blob[9:25]
    nonce = blob[25:37]
    ciphertext = blob[37:]

    aes_key = derive_box_key(vault, secret_key, salt.hex(), b"Blshu-Secure-File-v1")
    chacha = ChaCha20Poly1305(aes_key)
    payload = chacha.decrypt(nonce, ciphertext, associated_data=header)

    name_len = struct.unpack(">H", payload[:2])[0]
    orig_name = payload[2:2 + name_len].decode("utf-8")
    raw_bytes = payload[2 + name_len:]

    dest_dir = out_dir or locked_path.parent
    restored_path = dest_dir / orig_name
    restored_path.write_bytes(raw_bytes)
    print(f"🔓 파일 복호화 완료: {restored_path} ({len(raw_bytes):,} bytes)")

def print_usage():
    print("사용법:")
    print("  [텍스트 금고]")
    print("    python secure_box.py set <이름> <비밀값>")
    print("    python secure_box.py get <이름>")
    print("    python secure_box.py list")
    print("  [파일 통째로 잠그기/풀기]")
    print("    python secure_box.py lock <파일경로> [--shred]   # --shred 붙이면 암호화 후 원본 삭제")
    print("    python secure_box.py unlock <파일경로.blshu>")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(1)

    cmd = sys.argv[1].lower()
    vault = None
    try:
        secret_key = load_secret_key()
        vault = HardwareVault()
        if not vault.ping():
            raise RuntimeError("아두이노 보안키 응답 없음!")

        if cmd == "set" and len(sys.argv) >= 4:
            name, value = sys.argv[2], " ".join(sys.argv[3:])
            data = load_vault_data(vault, secret_key)
            data["secrets"][name] = value
            save_vault_data(vault, secret_key, data)
            print(f"✨ '{name}' 항목이 하드웨어 금고에 안전하게 봉인됐어!")

        elif cmd == "get" and len(sys.argv) == 3:
            name = sys.argv[2]
            data = load_vault_data(vault, secret_key)
            if name in data["secrets"]:
                print(f"\n🗝️ [{name}]: {data['secrets'][name]}\n")
            else:
                print(f"❓ '{name}' 항목을 찾을 수 없어.")

        elif cmd == "list":
            data = load_vault_data(vault, secret_key)
            keys = list(data["secrets"].keys())
            print(f"\n📦 금고 보관 목록 ({len(keys)}개): {keys}\n")

        elif cmd == "lock" and len(sys.argv) >= 3:
            target = Path(sys.argv[2])
            shred = "--shred" in sys.argv[3:]
            lock_file(vault, secret_key, target, delete_original=shred)

        elif cmd == "unlock" and len(sys.argv) == 3:
            locked = Path(sys.argv[2])
            unlock_file(vault, secret_key, locked)

        else:
            print_usage()
    except Exception as e:
        print(f"🚫 금고 접근 거부: {e}")
        sys.exit(1)
    finally:
        if vault:
            vault.close()