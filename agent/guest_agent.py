"""Guest agent + function runtime. Runs inside the microVM as root, started over the serial console
before the snapshot is taken (replaces harness/guest_fn.py; the benchmark commands are unchanged).

It hosts the function in its own process, because only that process can reseed its own user-space
RNGs (Python `random`, OpenSSL's DRBG); a separate agent process could not.

Function port 5000 (tenant traffic + harness probes):
  ping    -> pong
  touch   -> <checksum> <guest_ms>          reads one byte of every working-set page
  rng     -> <gate> <instance_id> <urandom> <py_random> <openssl> <uuid4>   16 bytes each, hex (clone experiment)
  invoke  -> <token>  or  NOTREADY          the "real" request: needs the gate open (reseeded + secret)
  run <small|large> -> <digest> <guest_ms>  the hosted realistic function (argv[2]: json|image|ml, see functions.py)

Control port 5001 (host only; the reseed gate):
  seal                      -> SEALED       before the snapshot: close the gate, zero secrets, drop the instance id
  reseed <level> <id> <hex> -> ACK <id> <ms>   level kernel: RNDADDENTROPY + RNDRESEEDCRNG only
                                               level full:   kernel + Python random + OpenSSL, new instance id
  secret <hex>              -> OK           only after a full reseed; opens the gate
  plant <hex> <hex> ...     -> PLANTED <n>  test only: secrets held in memory as if loaded at init (scanner)
  state                     -> <gate>

Gate states: sealed -> reseeded -> open. `invoke` answers only when open, so even a request routed
too early cannot use a duplicated RNG state or run without its secret.
`invoke` is the gated tenant path. `touch`, `rng` and `run` are measurement probes and are deliberately
NOT gated: the unencrypted, gate-less Firecracker baseline has to run the same request on the same
snapshot, and the clone experiment has to read RNG output from a clone that skipped the gate. A real
runtime would put every tenant-visible entry point behind the gate check that `invoke` uses.
"""
import fcntl
import hashlib
import hmac
import os
import random
import socket
import ssl
import struct
import sys
import threading
import time
import uuid

WS_MB = int(sys.argv[1]) if len(sys.argv) > 1 else 64
FN = sys.argv[2] if len(sys.argv) > 2 else None
FN_PORT, CTL_PORT = 5000, 5001
RNDADDENTROPY = 0x40085203   # _IOW('R', 0x03, int[2])
RNDRESEEDCRNG = 0x5207       # _IO('R', 0x07): reseed the kernel CRNG now (Linux >= 4.17)

ws = bytearray(WS_MB << 20)
for _off in range(0, len(ws), 1 << 20):  # filled in 1 MiB chunks: no second full-size copy (OOM at 128 MB WS)
    ws[_off:_off + (1 << 20)] = os.urandom(1 << 20)
ssl.RAND_bytes(16)           # instantiate OpenSSL's DRBG now, so its state is part of the snapshot
if FN:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from functions import FUNCTIONS
    fn = FUNCTIONS[FN]()     # function init (imports, model training) happens before the snapshot

lock = threading.Lock()
gate = "open"                # a freshly booted VM is unique; `seal` closes the gate before snapshotting
instance_id = "boot"
secret = None                # bytearray, so it can be zeroed in place
planted = []


def zero(buf):
    buf[:] = bytes(len(buf))


def reseed_kernel(entropy):
    """Mixes host entropy into the kernel pool and forces a CRNG reseed. Adding entropy alone does not
    change /dev/urandom output right away on Linux >= 5.18: the CRNG only reseeds on a timer."""
    with open("/dev/random", "wb") as fh:
        fcntl.ioctl(fh, RNDADDENTROPY, struct.pack("ii", len(entropy) * 8, len(entropy)) + entropy)
        fcntl.ioctl(fh, RNDRESEEDCRNG)


def reseed_user(entropy):
    random.seed(entropy + os.urandom(32))   # Python's Mersenne Twister: fully replaced
    ssl.RAND_add(entropy, len(entropy))     # OpenSSL primary DRBG; child DRBGs reseed from it on next use


def control(cmd, args):
    global gate, instance_id, secret
    with lock:
        if cmd == "seal":
            if secret is not None:
                zero(secret)
                secret = None
            for p in planted:
                zero(p)
            planted.clear()
            gate, instance_id = "sealed", "sealed"
            return "SEALED"
        if cmd == "reseed" and len(args) == 3:
            level, new_id, entropy = args[0], args[1], bytes.fromhex(args[2])
            t = time.perf_counter()
            reseed_kernel(entropy)
            if level == "full":
                reseed_user(entropy)
                instance_id = new_id
                gate = "reseeded"
            return f"ACK {instance_id} {(time.perf_counter() - t) * 1e3:.3f}"
        if cmd == "secret" and len(args) == 1:
            if gate != "reseeded":
                return f"REFUSED gate {gate}"
            secret = bytearray.fromhex(args[0])
            gate = "open"
            return "OK"
        if cmd == "plant":
            planted.extend(bytearray(a.encode()) for a in args)
            return f"PLANTED {len(planted)}"
        if cmd == "state":
            return gate
    return "?"


def function(cmd, args=()):
    if cmd == "ping":
        return "pong"
    if cmd == "touch":
        t = time.perf_counter()
        total = 0
        for off in range(0, len(ws), 4096):
            total += ws[off]
        return f"{total} {(time.perf_counter() - t) * 1e3:.3f}"
    if cmd == "rng":
        return " ".join([gate, instance_id, os.urandom(16).hex(),
                         random.getrandbits(128).to_bytes(16, "big").hex(), ssl.RAND_bytes(16).hex(),
                         uuid.uuid4().hex])
    if cmd == "run" and FN and args:
        t = time.perf_counter()
        digest = fn.run(args[0])
        return f"{digest} {(time.perf_counter() - t) * 1e3:.3f}"
    if cmd == "invoke":
        with lock:
            if gate != "open":
                return "NOTREADY"
            nonce = random.getrandbits(128).to_bytes(16, "big") + ssl.RAND_bytes(16)
            return hmac.new(secret, nonce + instance_id.encode(), hashlib.sha256).hexdigest()
    return "?"


def serve(conn, handler):
    with conn:
        for line in conn.makefile("rb"):
            parts = line.decode(errors="replace").split()
            if parts:
                conn.sendall((handler(parts[0], parts[1:]) + "\n").encode())


def listen(port, handler):
    srv = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    srv.bind((socket.VMADDR_CID_ANY, port))
    srv.listen(16)

    def loop():
        while True:
            conn, _ = srv.accept()
            try:
                serve(conn, handler)
            except OSError:
                pass  # Firecracker resets the vsock transport on restore, dropping open connections

    threading.Thread(target=loop, daemon=True).start()


listen(FN_PORT, function)
listen(CTL_PORT, control)
print("FN_READY", flush=True)
threading.Event().wait()
