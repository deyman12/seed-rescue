"""Seed Rescue command line.

Recover your own BIP39 wallet when part of the phrase is
missing or mistyped. Everything runs locally and offline.
"""
import argparse
import sys

from seed_rescue import __version__
from seed_rescue.bip import mnemonic_valid
from seed_rescue.estimator import estimate
from seed_rescue.fastsegwit import bip84_address_fast, bip86_address_fast
from seed_rescue.fastderive import first_bip44_address_fast
from seed_rescue.passphrase import recover_passphrase
from seed_rescue.recover import parse_phrase, recover
from seed_rescue.unknown_position import recover_unknown_position
from seed_rescue.words24 import mnemonic_valid_24

NOTICE = ("Seed Rescue works offline on your own wallet only. "
          "Never type a seed phrase into a website or share it.")


def _phrase_words(text):
    words, blanks = parse_phrase(text)
    return words, blanks


def cmd_check(args):
    words, blanks = _phrase_words(args.phrase)
    if blanks:
        print("check expects a complete phrase (no blanks).")
        return 1
    valid = mnemonic_valid_24(words) if len(words) == 24 \
        else mnemonic_valid(words)
    print(f"words: {len(words)}")
    print(f"checksum valid: {valid}")
    if not valid:
        print("The phrase does not pass the BIP39 checksum. "
              "One word may be mistyped - try `seed-rescue typo`.")
        return 1
    print(f"BIP44 (legacy)  m/44'/0'/0'/0/0: "
          f"{first_bip44_address_fast(words)}")
    print(f"BIP84 (SegWit)  m/84'/0'/0'/0/0: "
          f"{bip84_address_fast(words, 0, 0, 0)}")
    print(f"BIP86 (Taproot) m/86'/0'/0'/0/0: "
          f"{bip86_address_fast(words, 0, 0, 0)}")
    return 0


def cmd_recover(args):
    words, blanks = _phrase_words(args.phrase)
    if not blanks:
        print("recover expects 1 or 2 blank words (mark them _).")
        return 1
    print(f"searching: {len(words)} words, blanks at positions "
          f"{[b + 1 for b in blanks]}, target {args.address}")
    found, desc, stats = recover(words, blanks, args.address,
                                 jobs=args.jobs)
    if found:
        solved = list(words)
        for pos, w in zip(blanks, found):
            solved[pos] = w
        print(f"FOUND: {' '.join(found)}")
        print(f"path: {desc}")
        print(f"complete phrase: {' '.join(solved)}")
        print(f"stats: {stats}")
        return 0
    print(f"not found. stats: {stats}")
    print("Check the target address and the known words, then retry.")
    return 1


def cmd_passphrase(args):
    words, blanks = _phrase_words(args.phrase)
    if blanks:
        print("passphrase expects a complete phrase (no blanks).")
        return 1
    candidates = [ln.strip() for ln in
                  open(args.candidates, encoding="utf-8")
                  if ln.strip()]
    print(f"trying {len(candidates)} passphrase candidates "
          f"against {args.address}")
    found, tried = recover_passphrase(words, args.address, candidates)
    if found:
        print(f"FOUND passphrase after {tried} tries: {found}")
        return 0
    print(f"not found in {tried} candidates.")
    return 1


def cmd_typo(args):
    words, blanks = _phrase_words(args.phrase)
    if blanks:
        print("typo expects a complete phrase with one wrong word.")
        return 1
    found = recover_unknown_position(words, args.address)
    if found:
        word, pos, n = found
        print(f"FOUND: word #{pos + 1} should be '{word}' "
              f"({n} derivations)")
        fixed = list(words)
        fixed[pos] = word
        print(f"complete phrase: {' '.join(fixed)}")
        return 0
    print("not found: no single-word substitution at any position "
          "reaches that address.")
    return 1


def cmd_estimate(args):
    est = estimate(args.missing)
    for k, v in est.items():
        print(f"{k}: {v}")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="seed-rescue",
        description="Recover your own BIP39 wallet: missing words, "
                    "forgotten passphrase, or a mistyped word. "
                    "Offline, standard library only.")
    p.add_argument("--version", action="version",
                   version=f"seed-rescue {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="validate a phrase and show "
                                     "its first addresses")
    c.add_argument("phrase")
    c.set_defaults(fn=cmd_check)

    r = sub.add_parser("recover", help="find 1-2 missing words "
                                       "(mark blanks as _)")
    r.add_argument("phrase")
    r.add_argument("--address", required=True,
                   help="an address of this wallet, e.g. its first "
                        "receiving address")
    r.add_argument("--jobs", type=int, default=2)
    r.set_defaults(fn=cmd_recover)

    pp = sub.add_parser("passphrase", help="try passphrase "
                                           "candidates from a file")
    pp.add_argument("phrase")
    pp.add_argument("--address", required=True)
    pp.add_argument("--candidates", required=True,
                    help="text file, one candidate per line")
    pp.set_defaults(fn=cmd_passphrase)

    t = sub.add_parser("typo", help="one word is wrong, position "
                                    "unknown")
    t.add_argument("phrase")
    t.add_argument("--address", required=True)
    t.set_defaults(fn=cmd_typo)

    e = sub.add_parser("estimate", help="how feasible is a search "
                                        "with N missing words?")
    e.add_argument("--missing", type=int, required=True)
    e.set_defaults(fn=cmd_estimate)

    args = p.parse_args(argv)
    print(NOTICE)
    try:
        return args.fn(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
