import itertools
from typing import Generator
from simulator.hash_utils import verify_bcrypt, verify_pbkdf2
import base64

def dict_attack(wordlist_path: str) -> Generator[str, None, None]:
    with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            w = line.strip()
            if w:
                yield w

def incremental_charset(charsets: list, min_len: int, max_len: int) -> Generator[str, None, None]:
    combined = ''.join(charsets)
    for L in range(min_len, max_len + 1):
        for tup in itertools.product(combined, repeat=L):
            yield ''.join(tup)

def attempt_verify(password: str, target: dict) -> bool:
    ttype = target.get('type')
    if ttype == 'bcrypt':
        h = target['hash']
        if isinstance(h, str):
            h = h.encode()
        return verify_bcrypt(password, h)
    elif ttype == 'pbkdf2':
        dk = base64.b64decode(target['dk'])
        salt = base64.b64decode(target['salt'])
        return verify_pbkdf2(password, dk, salt, target['iterations'])
    else:
        raise ValueError("Unsupported hash type")
