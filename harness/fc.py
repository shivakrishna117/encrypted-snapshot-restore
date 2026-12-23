"""Small helpers for driving Firecracker from Python: API over a Unix socket, vsock requests, paths."""
import http.client
import json
import os
import socket
import subprocess
import time
from pathlib import Path

HOME = Path.home()
FC_BIN = HOME / "fc" / "firecracker"
KERNEL = HOME / "fc" / "vmlinux"
BASE_ROOTFS = HOME / "fc" / "rootfs.ext4"
FN_ROOTFS = HOME / "fc" / "rootfs-fn.ext4"    # + numpy, Pillow, scikit-learn (scripts/build_fn_rootfs.sh)
SS = HOME / "fc" / "ss"                      # all run artifacts (not /tmp: WSL wipes it)
SNAP = SS / "base"                           # the benchmark snapshot
TOOLS = HOME / "ss-target" / "release"
SNAPTOOL = TOOLS / "snaptool"
HANDLER = TOOLS / "uffd_handler"
VSOCK_PORT = 5000
# taskset pinning FIRECRACKER/HANDLER (laptop default; the 4-vCPU Azure VM uses SS_CPUS=1/2)
CPUS = tuple(os.environ.get("SS_CPUS", "2/4").split("/"))


class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, sock_path):
        super().__init__("localhost", timeout=30)
        self.sock_path = str(sock_path)

    def connect(self):
        # The socket file appears at bind(), slightly before Firecracker listens: under load (dozens of
        # Firecrackers starting at once) a connect in between is refused, so retry briefly.
        end = time.monotonic() + 5.0
        while True:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                self.sock.connect(self.sock_path)
                return
            except ConnectionRefusedError:
                self.sock.close()
                if time.monotonic() > end:
                    raise
                time.sleep(0.002)


def api(sock_path, method, path, body=None):
    conn = _UnixHTTP(sock_path)
    conn.request(method, path, body=json.dumps(body) if body is not None else None,
                 headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    if resp.status // 100 != 2:
        raise RuntimeError(f"Firecracker API {method} {path} -> {resp.status}: {data.decode()}")
    return data


def wait_for(path, timeout=5.0, proc=None):
    """Waits for `path` to appear; fails early if `proc` (the process that should create it) exits."""
    end = time.monotonic() + timeout
    while not os.path.exists(path):
        if proc is not None and proc.poll() is not None:
            raise ConnectionError(f"process exited with rc {proc.returncode} before creating {path}")
        if time.monotonic() > end:
            raise TimeoutError(f"{path} never appeared")
        time.sleep(0.001)


def start_firecracker(api_sock, log_path, stdin=subprocess.DEVNULL, cpus=None):
    Path(api_sock).unlink(missing_ok=True)
    log = open(log_path, "wb")
    cmd = [str(FC_BIN), "--api-sock", str(api_sock)]
    if cpus:
        cmd = ["taskset", "-c", cpus] + cmd
    proc = subprocess.Popen(cmd,
                            stdin=stdin, stdout=log, stderr=subprocess.STDOUT)
    wait_for(api_sock)
    return proc


def vsock_connect(uds_path, port=VSOCK_PORT, timeout=10.0, proc=None):
    """Connects to a guest vsock port through Firecracker's host-side Unix socket.
    Retries until the restored guest is listening again (or `proc`, the Firecracker process, dies)."""
    end = time.monotonic() + timeout
    while True:
        if proc is not None and proc.poll() is not None:
            raise ConnectionError(f"Firecracker exited (rc {proc.returncode}) before the guest answered")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(str(uds_path))
            s.sendall(f"CONNECT {port}\n".encode())
            f = s.makefile("rb")
            ack = f.readline()
            if ack.startswith(b"OK"):
                return s, f
        except OSError:
            pass
        s.close()
        if time.monotonic() > end:
            raise TimeoutError("guest vsock never answered")
        time.sleep(0.0005)


def connect_and_ping(uds_path, timeout=10.0, proc=None):
    """First request after a restore. Firecracker resets the guest's vsock transport on restore,
    which can drop a connection made just before the guest processes the reset, so retry until a
    real `pong` comes back. Returns the connection and the number of dropped attempts."""
    end = time.monotonic() + timeout
    dropped = 0
    while True:
        s, f = vsock_connect(uds_path, timeout=max(end - time.monotonic(), 0.1), proc=proc)
        try:
            if request(s, f, "ping") == "pong":
                return s, f, dropped
        except (ConnectionError, OSError):
            pass
        s.close()
        dropped += 1
        if time.monotonic() > end:
            raise TimeoutError("guest never answered ping")
        time.sleep(0.0005)


def request(s, f, cmd):
    s.sendall(cmd.encode() + b"\n")
    line = f.readline()
    if not line:
        raise ConnectionError(f"guest closed the connection on {cmd!r}")
    return line.decode().strip()
