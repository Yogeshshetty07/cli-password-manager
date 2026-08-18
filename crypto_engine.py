import os
import base64
import json
from typing import Tuple, Dict, Any
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag

# Security parameters
KEY_LENGTH = 32         # 256 bits for AES-256
SALT_LENGTH = 16        # 128 bits salt
NONCE_LENGTH = 12       # 96 bits recommended for AES-GCM
PBKDF2_ITERATIONS = 600_000  # OWASP recommendation for PBKDF2-HMAC-SHA256
MAGIC_HEADER = "PASSFORT_VAULT_V1"

class CryptoError(Exception):
    """Base exception for crypto operations."""
    pass

class AuthenticationError(CryptoError):
    """Raised when master password decryption fails."""
    pass

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 256-bit encryption key from master password and salt using PBKDF2-HMAC-SHA256."""
    if not master_password:
        raise ValueError("Master password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(master_password.encode('utf-8'))

def encrypt_data(data: Dict[str, Any], master_password: str) -> Dict[str, str]:
    """
    Encrypts a dictionary payload with AES-256-GCM.
    Returns dictionary with base64 encoded salt, nonce, ciphertext, and format version.
    """
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    
    key = derive_key(master_password, salt)
    aesgcm = AESGCM(key)
    
    # Pack data with header verification token
    payload = {
        "header": MAGIC_HEADER,
        "content": data
    }
    plaintext = json.dumps(payload).encode('utf-8')
    
    # Encrypt (AESGCM appends 16-byte authentication tag to ciphertext)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    
    return {
        "version": "1.0",
        "salt": base64.b64encode(salt).decode('utf-8'),
        "nonce": base64.b64encode(nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(ciphertext).decode('utf-8'),
        "kdf_iterations": PBKDF2_ITERATIONS
    }

def decrypt_data(encrypted_vault: Dict[str, str], master_password: str) -> Dict[str, Any]:
    """
    Decrypts an encrypted vault dictionary using AES-256-GCM.
    Raises AuthenticationError if master password is wrong or ciphertext has been tampered with.
    """
    try:
        salt = base64.b64decode(encrypted_vault["salt"])
        nonce = base64.b64decode(encrypted_vault["nonce"])
        ciphertext = base64.b64decode(encrypted_vault["ciphertext"])
        
        key = derive_key(master_password, salt)
        aesgcm = AESGCM(key)
        
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        payload = json.loads(plaintext.decode('utf-8'))
        
        if payload.get("header") != MAGIC_HEADER:
            raise AuthenticationError("Invalid vault header token.")
            
        return payload["content"]
        
    except (InvalidSignature, InvalidTag, KeyError, ValueError, json.JSONDecodeError) as e:
        raise AuthenticationError("Invalid master password or corrupted vault integrity.") from e

def generate_recovery_key() -> str:
    """Generates a secure 24-character hexadecimal recovery token."""
    return base64.b32encode(os.urandom(15)).decode('utf-8').replace('=', '')
