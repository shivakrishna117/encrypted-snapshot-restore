"""Cold-start baselines without snapshots, for the image function (small input), end to end:
  fresh-boot   boot a new microVM (same kernel, rootfs, 512 MiB, 1 vCPU), start the agent, initialise the
               function (imports, codec plugins), answer the first `run small`.  This is what snapshots avoid.
  docker-cold  `docker run` of a container with the same function code and libraries (python:3.12-slim +
               Pillow), from the run call to the first answer. Image already pulled and built.
  docker-warm  the same request in an already-running container (no cold start at all).
Each row: the stage times and the total. Usage (from harness/):
  python3 ../experiments/baselines.py [--reps 10] [--tag azure] [--skip-docker]
"""
import argparse
import csv
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import fc  # noqa: E402
import make_snapshot  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
DOCKER_DIR = ROOT / "docker"
IMAGE = "ss-imagefn"


def fresh_boot(work):
    """Boots a VM from scratch (copy of the function rootfs) and times it to the first response."""
    d = fc.SS / "freshboot"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    rootfs = d / "rootfs.ext4"
    shutil.copy(fc.SS / "cold" / "image" / "rootfs.ext4", rootfs)  # already has the agent installed
    api_sock, log, vsock = d / "fc.sock", d / "boot.log", d / "v.sock"
    t0 = time.perf_counter()
    proc = fc.start_firecracker(api_sock, log, stdin=subprocess.PIPE)
    try:
        fc.api(api_sock, "PUT", "/boot-source", {"kernel_image_path": str(fc.KERNEL),
                                                 "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"})
        fc.api(api_sock, "PUT", "/drives/rootfs", {"drive_id": "rootfs", "path_on_host": str(rootfs),
                                                   "is_root_device": True, "is_read_only": False})
        fc.api(api_sock, "PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": 512})
        fc.api(api_sock, "PUT", "/vsock", {"guest_cid": 3, "uds_path": str(vsock)})
        fc.api(api_sock, "PUT", "/actions", {"action_type": "InstanceStart"})
        make_snapshot.wait_log(log, "login:", 60)
        t_login = time.perf_counter()
        proc.stdin.write(b"python3 /root/agent.py 0 image &\n")
        proc.stdin.flush()
        make_snapshot.wait_log(log, "FN_READY", 120)
        t_ready = time.perf_counter()
        s, f = fc.vsock_connect(vsock)
        digest, _ = fc.request(s, f, work).split()
        t_resp = time.perf_counter()
        s.close()
    finally:
        proc.kill()
        proc.wait()
    shutil.rmtree(d, ignore_errors=True)
    return {"config": "fresh-boot", "boot_ms": (t_login - t0) * 1e3, "init_ms": (t_ready - t_login) * 1e3,
            "request_ms": (t_resp - t_ready) * 1e3, "e2e_ms": (t_resp - t0) * 1e3, "checksum": digest}


def docker_build():
    shutil.copy(ROOT / "agent" / "functions.py", DOCKER_DIR / "functions.py")
    subprocess.run(["docker", "build", "-q", "-t", IMAGE, str(DOCKER_DIR)], check=True, capture_output=True)


def docker_cold():
    t0 = time.perf_counter()
    p = subprocess.run(["docker", "run", "--rm", "--network", "none", IMAGE, "image", "small"],
                       check=True, capture_output=True, text=True)
    t1 = time.perf_counter()
    # container prints: <digest> <python start -> init done ms> <request ms>
    digest, init_ms, req_ms = p.stdout.split()[-3:]
    return {"config": "docker-cold", "init_ms": float(init_ms), "request_ms": float(req_ms),
            "e2e_ms": (t1 - t0) * 1e3, "checksum": digest}


def docker_warm(reps):
    """One long-running container answering `reps` requests over stdin/stdout."""
    p = subprocess.Popen(["docker", "run", "--rm", "-i", "--network", "none", IMAGE, "image", "serve"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    p.stdout.readline()  # READY
    rows = []
    for _ in range(reps):
        t0 = time.perf_counter()
        p.stdin.write("small\n")
        p.stdin.flush()
        digest = p.stdout.readline().split()[0]
        rows.append({"config": "docker-warm", "e2e_ms": (time.perf_counter() - t0) * 1e3, "checksum": digest})
    p.stdin.close()
    p.wait(timeout=30)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--tag", default="laptop")
    ap.add_argument("--skip-docker", action="store_true")
    args = ap.parse_args()
    if not (fc.SS / "cold" / "image" / "rootfs.ext4").exists():
        sys.exit("needs the image-function snapshot: run concurrency.py --build or coldstart.py first")

    rows = []
    for _ in range(args.reps):
        rows.append(fresh_boot("run small"))
    if not args.skip_docker:
        docker_build()
        docker_cold()  # first run warms the layer cache, not counted
        for _ in range(args.reps):
            rows.append(docker_cold())
        rows += docker_warm(args.reps)

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"baselines_{args.tag}.csv"
    keys = sorted({k for r in rows for k in r}, key=lambda k: (k != "config", k))
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    for cfg in dict.fromkeys(r["config"] for r in rows):
        rs = [r for r in rows if r["config"] == cfg]
        med = lambda k: statistics.median(r[k] for r in rs) if all(k in r for r in rs) else float("nan")
        print(f"{cfg:12s} e2e {med('e2e_ms'):8.0f} ms  (boot {med('boot_ms'):7.0f}  init {med('init_ms'):7.0f}  "
              f"request {med('request_ms'):6.0f})")
    same = all(len({r["checksum"] for r in rows if r["config"] == c}) == 1 for c in {r["config"] for r in rows})
    print(f"outputs identical within each config: {same} (Pillow differs between guest and container); wrote {out}")


if __name__ == "__main__":
    main()
