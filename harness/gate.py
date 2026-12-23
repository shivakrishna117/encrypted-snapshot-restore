"""Host side of the reseed gate (control plane), run right after a restore resumes the VM.

  1. (before this) manifest verified + DEK unwrapped, VM restored; Firecracker bumps the VMGenID
  2. host sends 64 bytes of fresh entropy and a new instance id over vsock port 5001
  3. guest agent: RNDADDENTROPY + RNDRESEEDCRNG, reseeds Python random and OpenSSL -> ACK
  4. only after the ACK: secret injected (gate opens); only then may requests be routed

Levels: none (skip; the VM keeps the snapshot's user-space RNG state), kernel (kernel CRNG only),
full (the whole gate).
"""
import os
import time
import uuid

import fc

CTL_PORT = 5001
LEVELS = ["none", "kernel", "full"]


def run(vsock, level="full", secret=None, proc=None):
    """Returns timings in ms: gate_ms (connect -> ACK [-> secret OK]), guest_reseed_ms (the guest's own time)."""
    if level == "none":
        return {"gate": level}
    t0 = time.perf_counter()
    s, f = fc.vsock_connect(vsock, port=CTL_PORT, proc=proc)
    try:
        new_id = uuid.uuid4().hex[:16]
        ack = fc.request(s, f, f"reseed {level} {new_id} {os.urandom(64).hex()}").split()
        if ack[0] != "ACK":
            raise RuntimeError(f"reseed refused: {' '.join(ack)}")
        if level == "full" and ack[1] != new_id:
            raise RuntimeError(f"guest acknowledged instance {ack[1]}, expected {new_id}")
        t1 = time.perf_counter()
        row = {"gate": level, "instance_id": new_id if level == "full" else "",
               "guest_reseed_ms": float(ack[2]), "ack_ms": (t1 - t0) * 1e3}
        if level == "full":
            reply = fc.request(s, f, f"secret {(secret or os.urandom(32)).hex()}")
            if reply != "OK":
                raise RuntimeError(f"secret injection refused: {reply}")
        row["gate_ms"] = (time.perf_counter() - t0) * 1e3
        return row
    finally:
        s.close()


def control(vsock, cmd, proc=None):
    """One control-port command (seal, plant, state), e.g. while preparing a snapshot."""
    s, f = fc.vsock_connect(vsock, port=CTL_PORT, proc=proc)
    try:
        return fc.request(s, f, cmd)
    finally:
        s.close()
