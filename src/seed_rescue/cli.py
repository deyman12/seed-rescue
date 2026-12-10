"""Seed Rescue command line.

Recover your own BIP39 wallet when part of the phrase is
missing or mistyped. Everything runs locally and offline.
"""
import argparse
import getpass
import sys

from seed_rescue import __version__
from seed_rescue.bip import mnemonic_valid_any, seed_from_mnemonic
from seed_rescue.formats import first_addresses_from_seed
from seed_rescue.estimator import estimate
from seed_rescue.passphrase import recover_passphrase
from seed_rescue.recover import (parse_phrase, recover,
                                  recover_word_and_passphrase)
from seed_rescue.unknown_position import recover_unknown_position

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
    valid = mnemonic_valid_any(words)
    print(f"words: {len(words)}")
    print(f"checksum valid: {valid}")
    if not valid:
        print("The phrase does not pass the BIP39 checksum. "
              "One word may be mistyped - try `seed-rescue typo`.")
        return 1
    passphrase = ""
    if args.passphrase is not None:
        passphrase = getpass.getpass("passphrase: ") \
            if args.passphrase == "-" else args.passphrase
        print("showing addresses WITH the passphrase "
              "(a different wallet than without)")
    addrs = first_addresses_from_seed(
        seed_from_mnemonic(words, passphrase))
    print(f"BIP44 (legacy)  m/44'/0'/0'/0/0: {addrs['BIP44']}")
    print(f"BIP84 (SegWit)  m/84'/0'/0'/0/0: {addrs['BIP84']}")
    print(f"BIP86 (Taproot) m/86'/0'/0'/0/0: {addrs['BIP86']}")
    return 0


def cmd_recover(args):
    words, blanks = _phrase_words(args.phrase)
    if not blanks:
        print("recover expects 1 or 2 blank words (mark them _).")
        return 1
    print(f"searching: {len(words)} words, blanks at positions "
          f"{[b + 1 for b in blanks]}, target {args.address}")
    if args.passphrase_candidates:
        candidates = [ln.strip() for ln in
                      open(args.passphrase_candidates,
                           encoding="utf-8") if ln.strip()]
        found, fmt, stats = recover_word_and_passphrase(
            words, blanks, args.address, candidates)
        if found:
            word, pw = found
            solved = list(words)
            solved[blanks[0]] = word
            print(f"FOUND: word '{word}', passphrase '{pw}' "
                  f"({fmt})")
            print(f"complete phrase: {' '.join(solved)}")
            print(f"stats: {stats}")
            return 0
        print(f"not found. stats: {stats}")
        return 1
    found, desc, stats = recover(words, blanks, args.address,
                                 jobs=args.jobs,
                                 state_path=args.state)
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
    found, fmt, tried = recover_passphrase(
        words, args.address, candidates)
    if found:
        print(f"FOUND passphrase after {tried} tries: {found} "
              f"(matched {fmt} first address)")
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
    est = estimate(args.missing, words=args.words)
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
    c.add_argument("--passphrase", nargs="?", const="-",
                   default=None,
                   help="show addresses with a passphrase; "
                        "omit the value to be prompted")
    c.set_defaults(fn=cmd_check)

    r = sub.add_parser("recover", help="find 1-2 missing words "
                                       "(mark blanks as _)")
    r.add_argument("phrase")
    r.add_argument("--address", required=True,
                   help="an address of this wallet, e.g. its first "
                        "receiving address")
    r.add_argument("--jobs", type=int, default=2)
    r.add_argument("--state", default=None,
                   help="checkpoint file for the two-word "
                        "search; rerunning with the same file "
                        "resumes where it stopped")
    r.add_argument("--passphrase-candidates", default=None,
                   help="also try these passphrases (one "
                        "missing word only): survivors x "
                        "candidates derivations")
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
    e.add_argument("--words", type=int, default=12,
                   choices=(12, 18, 24),
                   help="phrase length (default 12)")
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
