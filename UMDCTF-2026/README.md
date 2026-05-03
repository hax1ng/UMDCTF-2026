# UMDCTF 2026 — Writeups

Writeups and solve scripts for the challenges I solved at **UMDCTF 2026**.

Each writeup walks through the reasoning, not just the solution — what I noticed first, what didn't work, and the moment things clicked. Solve scripts and (where licensing permits) the original challenge artifacts are included in each challenge folder so the exploits are reproducible.

---

## Challenges

| Category | Challenge | Difficulty | Writeup |
|---|---|---|---|
| Misc | [French Baguette](misc/french-baguette) | Extreme | Deep Leakage from Gradients on a LeNet-5 — recover a QR code from a single training-step gradient by exploiting the QR format's rigid structure to pin known pixels |
| Misc | [insider-info](misc/insider-info) | Medium | Pack 819 DNS queries into one packet to leak a random secret in a single round-trip, then hand-craft raw wire-format DNS to bypass dnslib's 255-byte name-length limit |
| Pwn | [Bookmaker](pwn/bookmaker) | Hard | QuickJS UAF in a custom `Ledger.recycle()` binding — overlap a freed `Ledger` chunk with a `Wire` allocation to leak PIE base, then redirect a global function pointer to a built-in `system("/bin/sh")` |
| Pwn | [vkexchange](pwn/vkexchange) | Hard | OOB descriptor write via attacker-controlled `dstArrayElement` in `vkUpdateDescriptorSets`, landing on the clearing SSBO in mesa 22.3's static `host_arena` to reroute settlement into our own account |
| Rev | [gnalekcip](rev/gnalekcip) | Hard | 89 KB of pickle bytecode implementing a custom VM flag-checker — solved as a wordplay riddle once the `pickelang` ↔ `gnalekcip` reversal trick clicked |
| Rev | [rainbet](rev/rainbet) | Medium | The server's RNG is a WASM blob deterministic in `(session_id, round_idx)` — predict every game before playing it and chain 25 perfect wins |
| Rev | [Roulette](rev/roulette) | Medium-Hard | Custom CRT + bytecode VM with no inverse needed — simulate the check forward and each of 27 iterations pins down the next 4 bytes of the flag |
| Rev | [the_akari](rev/the-akari) | Hard | A 10205×18389 Akari ("Light Up") puzzle whose solution encodes 256 AES-256 key bits — constraint propagation collapses ~65% instantly, the rest is a SAT instance solved with kissat |

---

## Repo Layout

```
.
├── misc/
│   ├── french-baguette/    # writeup, solver, model.dat, grad.dat, recovered.png
│   └── insider-info/       # writeup, solver, dns_server.py
├── pwn/
│   ├── bookmaker/          # writeup, solver, bookmaker binary
│   └── vkexchange/         # writeup, solver, vkexchange.c, settlement.comp, Dockerfile
└── rev/
    ├── gnalekcip/          # writeup, pickle.pkl, pickelang.py
    ├── rainbet/            # writeup, solver, rainbet_gen.wasm, rainbet.py
    ├── roulette/           # writeup, solver, roulette binary
    └── the-akari/          # writeup, solver, challenge.py, board.txt.gz, flag_enc.bin
```

Each challenge folder has a `README.md` (the writeup) at its root.

---

## Running the Solves

Most solves are Python and assume a recent Python 3 with the usual CTF stack:

```bash
pip install pwntools pycryptodome z3-solver sympy gmpy2 requests
```

Per-challenge requirements:

- **french-baguette** — PyTorch (`torch`, optionally `torchvision`); GPU helpful but not required
- **insider-info** — `dnslib`
- **bookmaker / vkexchange / roulette** — needs the live remote service for the full chain; the local binaries reproduce the vulnerability
- **the-akari** — a SAT solver in `$PATH` (`kissat` recommended)
- **rainbet** — `wasmtime` or `wasmer` Python bindings to drive the WASM RNG

Where a remote is required, the solve script's connection details are at the top of the file — point them at your own deployment if needed.

---

## Notes

- These were team solves at parts; where teammates contributed key pieces (e.g. `aplet123` on the_akari's SAT phase), the writeups call it out.
- "Difficulty" labels reflect my own experience, not the official scoreboard tier.
- A few challenges I worked on but didn't finish in time aren't included here — only completed solves.

---

## License

Writeups and solve scripts in this repo are released under the [MIT License](LICENSE).
Original challenge binaries, source code, and other artifacts copied into this repo remain the property of the UMDCTF organizers and are included for reproducibility under fair-use educational purposes — see the [official UMDCTF 2026 challenge repo](https://github.com/UMD-CSEC) for canonical sources.
