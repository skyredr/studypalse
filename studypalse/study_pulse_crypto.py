import os
import json
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = Path("study_pulse.key")
DATA_FILE = Path("encrypted_study_note.json")

def load_or_create_key():
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()
    
    new_key = AESGCM.generate_key(bit_length=256)
    KEY_FILE.write_bytes(new_key)
    return new_key

def encrypt_note(my_note, secret_key):
    if not my_note.strip():
        raise ValueError("Note cannot be empty!")
    
    aes_gcm = AESGCM(secret_key)
    nonce = os.urandom(12)
    
    ciphertext = aes_gcm.encrypt(nonce, my_note.encode("utf-8"), None)
    
    saved_data = {
        "algorithm": "AES-256-GCM",
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex()
    }
    
    DATA_FILE.write_text(json.dumps(saved_data, indent=2), encoding="utf-8")
    return saved_data

def decrypt_note(json_data, secret_key):
    return _decrypt_bytes(json_data, secret_key).decode("utf-8")


def encrypt_note_payload(payload, secret_key):
    serialized_payload = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return _encrypt_bytes(serialized_payload, secret_key)


def decrypt_note_payload(json_data, secret_key):
    if isinstance(json_data, str):
        json_data = json.loads(json_data)
    payload = json.loads(_decrypt_bytes(json_data, secret_key).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Encrypted note payload must be a JSON object.")
    return payload


def _encrypt_bytes(plaintext, secret_key):
    nonce = os.urandom(12)
    ciphertext = AESGCM(secret_key).encrypt(nonce, plaintext, None)
    return {
        "algorithm": "AES-256-GCM",
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }


def _decrypt_bytes(json_data, secret_key):
    nonce = bytes.fromhex(json_data["nonce"])
    ciphertext = bytes.fromhex(json_data["ciphertext"])
    return AESGCM(secret_key).decrypt(nonce, ciphertext, None)