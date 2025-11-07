import bcrypt
import hashlib
import os
import base64
from typing import Tuple

def make_bcrypt_hash(password: str, rounds: int = 12) -> bytes:
    pw = password.encode('utf-8')
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(pw, salt)

def verify_bcrypt(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed)

def make_pbkdf2_hash(password: str, salt: bytes = None, iterations: int = 100_000):
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    return dk, salt, iterations

def verify_pbkdf2(password: str, dk: bytes, salt: bytes, iterations: int) -> bool:
    check = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    return check == dk
