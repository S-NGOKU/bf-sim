import argparse
import json
import time
from simulator import engine
from simulator.rate_limit import RateLimiter
import os

DEFAULT_WORDLIST = "example_targets/rockyou-mini.txt"

def load_target(target_file: str, user: str):
    if "http://" in target_file or "https://" in target_file:
        raise SystemExit("Remote targets not allowed. Use a local JSON file.")
    with open(target_file, 'r') as f:
        data = json.load(f)
    if user not in data:
        raise SystemExit(f"User '{user}' not found in target file.")
    return data[user]

def attack_dictionary(args):
    target = load_target(args.target, args.user)
    rl = RateLimiter(max_requests=500, window_seconds=60, lockout_threshold=10, lockout_seconds=60)
    attempts = 0
    start = time.time()
    for pwd in engine.dict_attack(args.wordlist):
        if rl.is_locked(args.user):
            print("[!] Account locked due to simulated lockout. Exiting.")
            break
        if not rl.allowed(args.user):
            time.sleep(0.1)
        attempts += 1
        rl.record_attempt(args.user)
        if engine.attempt_verify(pwd, target):
            elapsed = time.time() - start
            print(f"[+] Cracked! password='{pwd}' attempts={attempts} time={elapsed:.2f}s")
            return
    print("[-] Not found in wordlist.")

def attack_incremental(args):
    target = load_target(args.target, args.user)
    rl = RateLimiter(max_requests=500, window_seconds=60, lockout_threshold=10, lockout_seconds=60)
    charmap = []
    if 'lower' in args.charset:
        charmap.append('abcdefghijklmnopqrstuvwxyz')
    if 'upper' in args.charset:
        charmap.append('ABCDEFGHIJKLMNOPQRSTUVWXYZ')
    if 'digits' in args.charset:
        charmap.append('0123456789')
    if 'symbols' in args.charset:
        charmap.append('!@#$%^&*()-_+=')
    attempts = 0
    start = time.time()
    gen = engine.incremental_charset(charmap, args.min_len, args.max_len)
    for pwd in gen:
        if rl.is_locked(args.user):
            print("[!] Account locked due to simulated lockout. Exiting.")
            break
        if not rl.allowed(args.user):
            time.sleep(0.05)
        attempts += 1
        rl.record_attempt(args.user)
        if engine.attempt_verify(pwd, target):
            elapsed = time.time() - start
            print(f"[+] Cracked! password='{pwd}' attempts={attempts} time={elapsed:.2f}s")
            return
    print("[-] Exhausted search space.")

def build_parser():
    p = argparse.ArgumentParser(description="bf-sim — local brute force simulator")
    sub = p.add_subparsers(dest='cmd')
    att = sub.add_parser('attack', help='run an attack')
    att.add_argument('--type', choices=['dictionary','incremental'], required=True)
    att.add_argument('--target', required=True, help='local JSON file with target users (local only)')
    att.add_argument('--user', required=True, help='username entry in target file')
    att.add_argument('--wordlist', default=DEFAULT_WORDLIST)
    att.add_argument('--charset', nargs='*', default=['lower','digits'], help='choices: lower upper digits symbols')
    att.add_argument('--min-len', type=int, default=1)
    att.add_argument('--max-len', type=int, default=4)
    return p

def main():
    p = build_parser()
    args = p.parse_args()
    if args.cmd == 'attack':
        if args.type == 'dictionary':
            attack_dictionary(args)
        else:
            attack_incremental(args)
    else:
        p.print_help()

if __name__ == "__main__":
    main()
