<div align="center">

# Seed Rescue

**Recover your own BIP39 wallet when words are missing, a passphrase is forgotten, or a word was mistyped.**

Offline · Standard library only · No network, no telemetry, nothing leaves your machine

</div>

---

## What it does

Seed Rescue handles the recovery situations a wallet owner actually faces:

- **One missing word** — 12- or 24-word phrase, searched across BIP44 (legacy), BIP84 (SegWit) and BIP86 (Taproot) paths.
- **Two missing words** — checksum filtering reduces 4,194,304 pairs to ~262,144 candidates (12-word) or ~16,232 (24-word), then a parallel derivation search finds the pair that owns your address.
- **Forgotten BIP39 passphrase** — tries your candidate list against your address.
- **One mistyped word, position unknown** — every position and every wordlist word is tried; checksum plus your address decide.
- **Feasibility estimate** — how long a search with N missing words realistically takes, before you start it.

Every search is a match against an address you already know (typically your wallet's first receiving address). Without that address there is nothing to match against, and Seed Rescue will tell you so.

## Safety first

- **Your wallet only.** This tool recovers wallets you own. A seed phrase is the master key to the funds; recovering someone else's is theft, whatever the tooling.
- **Run it offline.** Disconnect from the network while you work. Seed Rescue never makes a network call, but your seed phrase should never be typed on an online machine you do not fully trust.
- **Never** paste a seed phrase into a website, a chat, or a "recovery service". Anyone asking for it is trying to rob you.
- Verify any recovered phrase in your wallet software on a small test first.

## Install

Requires Python 3.10 or newer. No third-party dependencies.

```bash
pip install seed-rescue          # or
pip install git+https://github.com/deyman12/seed-rescue
```

From a clone:

```bash
git clone https://github.com/deyman12/seed-rescue
cd seed-rescue
pip install .
```

## Usage

Check a complete phrase and see its first addresses:

```bash
seed-rescue check "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```

Recover one missing word (mark the blank as `_`):

```bash
seed-rescue recover "suit disorder _ quote ride salad solar wasp embrace curve script trigger" \
  --address 1KeGopGcwDSbafsxbKduhBmJUtn7uC2e7b
```

Recover two missing words (parallel, `--jobs` = worker processes):

```bash
seed-rescue recover "suit disorder _ quote ride salad solar _ embrace curve script trigger" \
  --address 1KeGopGcwDSbafsxbKduhBmJUtn7uC2e7b --jobs 4
```

Try passphrase candidates (one per line in a text file):

```bash
seed-rescue passphrase "your twelve words ..." --address 1YourAddress... --candidates guesses.txt
```

Fix one mistyped word at an unknown position:

```bash
seed-rescue typo "your twelve words with one wrong word" --address 1YourAddress...
```

Estimate before you search:

```bash
seed-rescue estimate --missing 2
```

## How long does it take?

Measured on ordinary hardware, all formats and paths checked:

- One missing word: seconds to about a minute.
- Two missing words, 12-word phrase: the pair's position in the candidate order decides — minutes to roughly half an hour on multiple cores.
- Two missing words, 24-word phrase: about 16 thousand candidates, typically faster than the 12-word case.
- Three or more missing words: the candidate count grows by 2048 per word and quickly leaves the practical range; `estimate` shows the arithmetic honestly instead of promising miracles.

## How it works

- BIP39 checksum filtering discards ~15 of every 16 wrong candidates before any expensive key derivation happens.
- Derivation uses Jacobian-coordinate elliptic-curve arithmetic and batched leaf derivation across 24 address paths (accounts 0/1, change 0/1, indices 0–2, three formats).
- Two-word searches split the survivor list across worker processes.
- Address derivation is verified byte-exact against the published BIP44, BIP84 and BIP86 test vectors, and the recovery engines are covered by tests with known answers.

## Development

```bash
pip install -e .
python tests/test_seed_rescue.py     # or: python -m pytest tests/
```

## License

MIT. The BIP39 English wordlist is included under `src/seed_rescue/data/` for offline use.
