"""Boots a microVM with the guest agent (which hosts the benchmark function), snapshots it, and writes
the encrypted copy.

Output in --out (default ~/fc/ss/base): rootfs.ext4, vm.snap, vm.mem (plain), enc/ (snaptool format), boot.log.
The encrypted copy gets the next version number for --name, its DEK wrapped by the KEK (--kek), and a
signed manifest. --kek none keeps the plain dek.bin (offline debugging only).

Before the snapshot the agent is sealed (gate closed, secrets zeroed), so every clone must pass the
reseed gate before it serves `invoke`. For the secret-scanner experiment, --plant N gives the function
N secrets as if it had loaded them at init (ground truth in <out>/secrets.json, which is not part of the
snapshot); --no-seal snapshots them live, otherwise `seal` zeroes them first.
Usage: python3 make_snapshot.py [--mem-mib 256] [--ws-mb 64] [--vcpus 1] [--name fn] [--kek local|azure|none]
                                [--out DIR] [--plant N] [--no-seal] [--fn json|image|ml]
--fn hosts a realistic function (agent/functions.py) on the package-enabled rootfs
(scripts/build_fn_rootfs.sh); use --ws-mb 0 with it.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import fc
import gate

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "keys"))
import envelope  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mem-mib", type=int, default=256)
    ap.add_argument("--ws-mb", type=int, default=64)
    ap.add_argument("--vcpus", type=int, default=1)
    ap.add_argument("--name", default="fn")
    ap.add_argument("--kek", choices=["local", "azure", "none"], default="local")
    ap.add_argument("--out", default=str(fc.SNAP))
    ap.add_argument("--plant", type=int, default=0, help="secrets held by the function at snapshot time")
    ap.add_argument("--no-seal", dest="seal", action="store_false")
    ap.add_argument("--fn", choices=["json", "image", "ml"])
    args = ap.parse_args()

    d = Path(args.out)
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    rootfs = d / "rootfs.ext4"
    shutil.copy(fc.FN_ROOTFS if args.fn else fc.BASE_ROOTFS, rootfs)
    # debugfs splits its command on spaces, so stage the files at paths without any.
    agent_dir = Path(__file__).resolve().parent.parent / "agent"
    agent, functions = d / "agent.py", d / "functions.py"
    shutil.copy(agent_dir / "guest_agent.py", agent)
    shutil.copy(agent_dir / "functions.py", functions)
    cmds = d / "debugfs.cmd"
    cmds.write_text(f"cd /root\nrm agent.py\nwrite {agent} agent.py\nrm functions.py\nwrite {functions} functions.py\n")
    subprocess.run(["debugfs", "-w", "-f", str(cmds), str(rootfs)], check=True, capture_output=True)
    check = subprocess.run(["debugfs", "-R", "cat /root/agent.py", str(rootfs)], capture_output=True, text=True)
    if "FN_READY" not in check.stdout:
        raise RuntimeError("agent.py was not written into the rootfs: " + check.stderr)

    api_sock, log_path, vsock = d / "fc.sock", d / "boot.log", d / "v.sock"
    vsock.unlink(missing_ok=True)
    proc = fc.start_firecracker(api_sock, log_path, stdin=subprocess.PIPE)
    try:
        fc.api(api_sock, "PUT", "/boot-source", {
            "kernel_image_path": str(fc.KERNEL),
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"})
        fc.api(api_sock, "PUT", "/drives/rootfs", {
            "drive_id": "rootfs", "path_on_host": str(rootfs),
            "is_root_device": True, "is_read_only": False})
        fc.api(api_sock, "PUT", "/machine-config", {"vcpu_count": args.vcpus, "mem_size_mib": args.mem_mib})
        fc.api(api_sock, "PUT", "/vsock", {"guest_cid": 3, "uds_path": str(vsock)})
        fc.api(api_sock, "PUT", "/actions", {"action_type": "InstanceStart"})

        wait_log(log_path, "login:", 30)
        time.sleep(0.5)  # let the auto-login shell settle
        proc.stdin.write(f"python3 /root/agent.py {args.ws_mb} {args.fn or ''} &\n".encode())
        proc.stdin.flush()
        wait_log(log_path, "FN_READY", 180)  # ml trains its model at init

        s, f = fc.vsock_connect(vsock)
        assert fc.request(s, f, "ping") == "pong"
        fc.request(s, f, "touch")
        fc.request(s, f, "rng")  # exercise every RNG once, as a function that already ran would have
        s.close()
        if args.plant:
            secrets = ["SSK-" + os.urandom(24).hex() for _ in range(args.plant)]
            (d / "secrets.json").write_text(json.dumps(secrets))
            for i in range(0, len(secrets), 20):
                gate.control(vsock, "plant " + " ".join(secrets[i:i + 20]))
        if args.seal:
            assert gate.control(vsock, "seal") == "SEALED"
        time.sleep(1.0)  # let the guest go idle

        fc.api(api_sock, "PATCH", "/vm", {"state": "Paused"})
        t = time.perf_counter()
        fc.api(api_sock, "PUT", "/snapshot/create", {
            "snapshot_type": "Full", "snapshot_path": str(d / "vm.snap"), "mem_file_path": str(d / "vm.mem")})
        print(f"snapshot created in {(time.perf_counter() - t) * 1e3:.0f} ms")
    finally:
        proc.kill()
        proc.wait()

    encrypt_and_seal(d / "vm.mem", d / "enc", args.name, args.kek)
    print(f"snapshot ready in {d}")


def encrypt_and_seal(mem, out_dir, name, kek_backend, version=None):
    """Encrypts `mem` as the next version of `name`, wraps the DEK, signs the manifest and records
    the version. Pass `version` to build an older one on purpose (rollback tests)."""
    v = version or envelope.current_version(name) + 1
    subprocess.run([str(fc.SNAPTOOL), "encrypt", str(mem), str(out_dir), "--name", name, "--version", str(v)],
                   check=True)
    if kek_backend != "none":
        state = Path(mem).parent / "vm.snap"  # sealed with the memory, so vCPU/device state is protected too
        envelope.seal(out_dir, envelope.get_kek(kek_backend), state=state if state.exists() else None)
        if version is None:
            envelope.commit_version(name, v)
    print(f"{name} v{v} sealed with KEK backend {kek_backend}")


def wait_log(path, marker, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if marker in Path(path).read_text(errors="replace"):
            return
        time.sleep(0.02)
    raise TimeoutError(f"{marker!r} never appeared in {path}:\n" + Path(path).read_text(errors="replace")[-2000:])


if __name__ == "__main__":
    main()
