"""Container entry point: initialise one function from agent/functions.py, then either answer one request
(`<fn> small|large`: prints <digest> <init ms> <request ms>) or serve requests from stdin (`<fn> serve`)."""
import sys
import time

t0 = time.perf_counter()
from functions import FUNCTIONS  # noqa: E402

fn = FUNCTIONS[sys.argv[1]]()
t1 = time.perf_counter()
if sys.argv[2] == "serve":
    print("READY", flush=True)
    for line in sys.stdin:
        print(fn.run(line.strip()), flush=True)
else:
    digest = fn.run(sys.argv[2])
    print(digest, f"{(t1 - t0) * 1e3:.1f}", f"{(time.perf_counter() - t1) * 1e3:.1f}", flush=True)
