# Encrypted, Integrity-Verified Snapshot Restore for Serverless MicroVMs

Encrypted, integrity-verified snapshot restore for Firecracker microVMs.
Everything runs inside WSL (`Ubuntu`); official numbers come from an Azure VM (D4s_v4, eastasia).

## Layout

| Path | Contents |
|---|---|
| `rust/` | One crate. `src/lib.rs` + `merkle.rs`: per-page AES-256-GCM format, Merkle root over the tags. `bin/snaptool.rs`: encrypt / verify / decrypt / keygen / sign. `bin/uffd_handler.rs`: userfaultfd handler for the six handler modes (plain-eager, plain-lazy, plain-prefetch, enc-eager, enc-lazy, enc-prefetch). `bin/faultinject.rs`: tamper campaign against the format. |
| `keys/` | `envelope.py`: DEK wrap/unwrap (Azure Key Vault or a local RSA key), manifest signing, sealing of the VM state file, version store. `kv_latency.py`: Key Vault unwrap latency. |
| `harness/` | `fc.py` (Firecracker API + vsock helpers), `make_snapshot.py`, `restore.py` (record / run / once / tamper; one restore = `restore_once`), `gate.py` (host side of the reseed gate), `gate_tests.py` (5 checks), `security_tests.py` (8 attack cases), `summarize.py`. |
| `agent/` | `guest_agent.py`: runs inside the guest, hosts the function, reseed gate + secret injection on vsock 5001. `functions.py`: the realistic functions (json, image, ml). |
| `experiments/` | `clone_dups.py` (clone uniqueness), `secret_scan.py` (secrets in the snapshot file; exact, regex, entropy), `sweep.py` + `sweep_summary.py` (working-set and memory sweeps up to 2 GiB, predictions P1–P7), `workloads.py` (real functions, working-set drift), `coldstart.py` (end-to-end breakdown), `concurrency.py` (bursts of 1–50 clones), `baselines.py` (fresh boot, Docker; image in `docker/`). |
| `plots/` | `make_plots.py` → `plots/out/*.png` (graphs; end-to-end timings, IQR whiskers). |
| `results/` | Raw CSVs and logs. `archive_1nov/` holds the superseded first Azure runs. |
| `scripts/` | Host setup, build, regression, Azure VM lifecycle and the unattended Azure sessions. |

## Quick start (inside WSL, from `scripts/`)

```bash
bash build.sh                                   # Rust tools -> ~/ss-target/release, unit tests
bash regress.sh                                 # format checks, fresh base snapshot, gate 5/5, attacks 8/8, all modes once
bash py.sh make_snapshot.py --kek local         # boot, snapshot, encrypt, seal -> ~/fc/ss/base
bash py.sh restore.py record --gate full        # working set for the prefetch modes -> ~/fc/ss/base/ws.txt
bash py.sh restore.py run --reps 10             # all 7 modes -> ../results/restore_laptop.csv
bash py.sh restore.py run --reps 5 --cold       # same, snapshot evicted from the page cache first
bash py.sh security_tests.py --kek local        # 8 attack cases
bash py.sh gate_tests.py                        # 5 reseed-gate checks
bash phase3.sh 1000                             # clone-uniqueness and secret-scanner experiments
bash fault_campaign.sh 10000                    # tamper campaign (offline)
bash smoke4c.sh                                 # every performance experiment with 2 repetitions
bash py.sh demo.py                              # the 4-step demo for the video
bash py.sh ../plots/make_plots.py --tag laptop
```

`py.sh` runs a harness script with the project venv (`~/ss-venv`).

Azure: `bash phase4c.sh` is the whole session unattended (create VM → setup → `phase4c_vm.sh` → pull
results → delete VM; the delete runs on any exit). By hand: `azure_vm.sh create | setup | ssh | pull | delete | status`.
**Always** finish with `azure_vm.sh status`: the resource group must hold only the Key Vault.

## Reading the timings

`e2e_ms` (restore requested → first request answered) is the number to quote. `total_ms` starts at the
snapshot-load call, so it leaves out the DEK unwrap and everything the handler does at startup
(signature and Merkle checks, buffers); it is kept for the breakdown only.

## Conventions

- The source lives here, on the Windows side, so it can be edited from VS Code. Builds and runs happen in WSL.
- Cargo builds into `~/ss-target` in WSL (`CARGO_TARGET_DIR`), because building on `/mnt/c` is slow.
- Run artifacts (snapshots, memory files, sockets) go in `~/fc/ss/`, never in `/tmp` (WSL wipes `/tmp`).
- The project path contains a space: quote it, and do not build a command as `PY="bash $HERE/py.sh"` locally.
