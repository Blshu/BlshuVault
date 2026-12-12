import os
import sys
import time
import shutil
import zipfile
import hashlib
import secrets
import tempfile
import subprocess
from pathlib import Path

import serial
import serial.tools.list_ports
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

MAGIC_HEADER = b"BLSHUVOL1"  # 9 bytes


def find_arduino_port() -> str:
    """윈도우(COMx)와 macOS/Linux(/dev/cu.*, /dev/ttyACM*) 포트 자동 탐색"""
    ports = list(serial.tools.list_ports.comports())
    for p in ports:
        desc = (p.description or "").lower()
        hwid = (p.hwid or "").lower()
        if any(k in desc for k in ["arduino", "ch340", "usb serial", "usbmodem", "usbserial"]) or "2341" in hwid or "1a86" in hwid:
            return p.device
    if len(ports) == 1:
        return ports[0].device
    raise RuntimeError("연결된 아두이노 포트를 찾지 못했습니다. USB 연결을 확인하세요.")


def request_hardware_signature(challenge_label: str) -> bytes:
    """아두이노 Blshu Vault v2.3에 SIGN 요청을 보내고 물리 스위치 승인 후 32바이트 서명 반환"""
    port = find_arduino_port()
    with serial.Serial(port, 9600, timeout=1) as ser:
        # 아두이노 DTR 리셋 안정화 대기
        time.sleep(2.0)
        ser.reset_input_buffer()

        ser.write(b"PING\n")
        pong = ser.readline().decode("utf-8", errors="ignore").strip()
        if pong != "PONG:BLSHU_SHA256":
            raise RuntimeError(f"Blshu Vault 응답 오류: {pong!r}")

        # LCD 16칸에 맞게 챌린지 문자열 전송
        clean_label = "".join(c if c.isalnum() or c in "_-" else "_" for c in challenge_label)[:24]
        print(f"🔐 [{port}] 아두이노 LCD 확인 후 택트 스위치를 눌러 승인하세요...")
        ser.write(f"SIGN:{clean_label}\n".encode("utf-8"))

        deadline = time.time() + 18.0
        while time.time() < deadline:
            line = ser.readline().decode("utf-8", errors="ignore").strip()
            if not line:
                continue
            if line.startswith("SIG:"):
                hex_sig = line[4:].strip()
                print("✅ 하드웨어 물리 서명 승인 완료!")
                return bytes.fromhex(hex_sig)
            if line.startswith("ERR:"):
                raise RuntimeError(f"보안키 거절됨: {line}")

        raise TimeoutError("15초 안에 스위치가 눌리지 않아 타임아웃되었습니다.")


def derive_volume_key(hw_sig: bytes, salt: bytes) -> bytes:
    """하드웨어 HMAC 서명 + 랜덤 솔트에서 HKDF-SHA256으로 256비트 볼륨 키 파생"""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"blshu-vault-volume-v1",
    )
    return hkdf.derive(hw_sig)


def secure_delete_tree(target: Path):
    """파일 내용을 0으로 덮어쓴 뒤 디렉터리 트리 삭제"""
    if not target.exists():
        return
    for root, dirs, files in os.walk(target, topdown=False):
        for name in files:
            fp = Path(root) / name
            try:
                size = fp.stat().st_size
                with open(fp, "wb") as f:
                    f.write(b"\x00" * size)
                fp.unlink()
            except Exception:
                fp.unlink(missing_ok=True)
        for name in dirs:
            (Path(root) / name).rmdir()
    target.rmdir()


def open_folder_in_os(folder: Path):
    """윈도우 탐색기 / macOS Finder / Linux 파일 관리자 자동 오픈"""
    if sys.platform == "win32":
        os.startfile(str(folder))
    elif sys.platform == "darwin":
        subprocess.run(["open", str(folder)], check=False)
    else:
        subprocess.run(["xdg-open", str(folder)], check=False)


def encrypt_folder_to_volume(src_dir: Path, out_vol: Path, hw_sig: bytes):
    """폴더를 임시 ZIP으로 묶은 뒤 ChaCha20-Poly1305로 암호화하여 .blshuvol 저장"""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = derive_volume_key(hw_sig, salt)

    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp_zip:
        tmp_zip_path = Path(tmp_zip.name)

    try:
        with zipfile.ZipFile(tmp_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in src_dir.rglob("*"):
                if item.is_file():
                    zf.write(item, arcname=item.relative_to(src_dir))

        plaintext = tmp_zip_path.read_bytes()
        aead = ChaCha20Poly1305(key)
        ciphertext = aead.encrypt(nonce, plaintext, MAGIC_HEADER)

        with open(out_vol, "wb") as f:
            f.write(MAGIC_HEADER)
            f.write(salt)
            f.write(nonce)
            f.write(ciphertext)
    finally:
        if tmp_zip_path.exists():
            tmp_zip_path.unlink()


def cmd_lock(folder_str: str, remove_src: bool):
    src_dir = Path(folder_str).resolve()
    if not src_dir.is_dir():
        print(f"❌ 폴더를 찾을 수 없습니다: {src_dir}")
        sys.exit(1)

    out_vol = src_dir.parent / f"{src_dir.name}.blshuvol"
    hw_sig = request_hardware_signature(f"VOL_LOCK_{src_dir.name}")
    encrypt_folder_to_volume(src_dir, out_vol, hw_sig)
    print(f"📦 암호화 볼륨 생성 완료: {out_vol}")

    if remove_src:
        secure_delete_tree(src_dir)
        print(f"🧹 원본 폴더 완전 소거 완료: {src_dir.name}")


def cmd_unlock(vol_str: str):
    vol_path = Path(vol_str).resolve()
    if not vol_path.is_file():
        print(f"❌ 볼륨 파일을 찾을 수 없습니다: {vol_path}")
        sys.exit(1)

    raw = vol_path.read_bytes()
    if not raw.startswith(MAGIC_HEADER) or len(raw) < 37:
        print("❌ 유효한 Blshu 암호화 볼륨(.blshuvol)이 아닙니다.")
        sys.exit(1)

    salt = raw[9:25]
    nonce = raw[25:37]
    ciphertext = raw[37:]

    vol_stem = vol_path.stem
    hw_sig = request_hardware_signature(f"VOL_LOCK_{vol_stem}")
    key = derive_volume_key(hw_sig, salt)

    aead = ChaCha20Poly1305(key)
    try:
        plaintext = aead.decrypt(nonce, ciphertext, MAGIC_HEADER)
    except Exception:
        print("❌ 복호화 실패! 아두이노의 비밀키가 다르거나 볼륨 파일이 손상되었습니다.")
        sys.exit(1)

    work_dir = vol_path.parent / f"_unlocked_{vol_stem}"
    if work_dir.exists():
        secure_delete_tree(work_dir)
    work_dir.mkdir(parents=True)

    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp_zip:
        tmp_zip_path = Path(tmp_zip.name)
        tmp_zip.write(plaintext)

    try:
        with zipfile.ZipFile(tmp_zip_path, "r") as zf:
            zf.extractall(work_dir)
    finally:
        tmp_zip_path.unlink(missing_ok=True)

    print(f"🔓 볼륨 언락 완료 -> {work_dir}")
    open_folder_in_os(work_dir)

    try:
        input("\n⏸️  작업이 끝나면 [Enter]를 누르세요 (수정 사항을 자동 재암호화하고 임시 폴더를 삭제합니다)...")
    except KeyboardInterrupt:
        print("\n⚠️ 중단 감지! 안전을 위해 현재 상태로 재암호화 후 정리합니다.")

    # 작업 종료 시 동일한 하드웨어 서명 파생 키로 변경 사항 재봉인 후 임시 폴더 삭제
    encrypt_folder_to_volume(work_dir, vol_path, hw_sig)
    secure_delete_tree(work_dir)
    print(f"🔒 볼륨 재봉인 및 임시 폴더 소거 완료: {vol_path.name}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("사용법:")
        print("  폴더 잠그기: python vault_volume.py lock <폴더경로> [--keep]")
        print("  볼륨 열기  : python vault_volume.py unlock <파일명.blshuvol>")
        sys.exit(1)

    action = sys.argv[1].lower()
    target = sys.argv[2]

    if action == "lock":
        keep = "--keep" in sys.argv[3:]
        cmd_lock(target, remove_src=not keep)
    elif action == "unlock":
        cmd_unlock(target)
    else:
        print("❌ 알 수 없는 명령입니다. lock 또는 unlock을 사용하세요.")