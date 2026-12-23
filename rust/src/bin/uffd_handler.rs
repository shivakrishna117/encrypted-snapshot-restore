//! userfaultfd page-fault handler for Firecracker snapshot restore.
//!
//! Firecracker connects to `--sock`, sends its guest-memory mappings as JSON plus the uffd over
//! SCM_RIGHTS (same protocol as Firecracker's examples/uffd). From then on every first touch of a
//! guest page traps here and we fill it with UFFDIO_COPY.
//!
//! Modes:
//!   plain-eager   copy the whole plain memory file when the uffd arrives
//!   plain-lazy    copy one plain page per fault
//!   plain-prefetch install the recorded working set from the plain file up front, then plain-lazy
//!                 (the unencrypted control for enc-prefetch: same mechanism, no crypto)
//!   enc-eager     decrypt + verify every page when the uffd arrives, then copy everything
//!   enc-lazy      decrypt + verify one page per fault (the core contribution)
//!   enc-prefetch  decrypt + install the recorded working set up front, then enc-lazy for the rest
//!
//! A page that fails its GCM tag is never mapped: the handler kills Firecracker and exits with 3.
//! A snapshot that fails a startup check (signature, name, rollback, Merkle root) exits with 4
//! before the socket exists.

use std::ffi::c_void;
use std::fs;
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use rayon::prelude::*;
use securesnap::*;
use serde::{Deserialize, Serialize};
use userfaultfd::{Event, Uffd};
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

#[derive(Copy, Clone, Debug, PartialEq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    PlainEager,
    PlainLazy,
    PlainPrefetch,
    EncEager,
    EncLazy,
    EncPrefetch,
}

#[derive(Parser)]
struct Args {
    /// Unix socket Firecracker connects to (mem_backend.backend_path)
    #[arg(long)]
    sock: PathBuf,
    #[arg(long, value_enum)]
    mode: Mode,
    /// Plain memory file (plain-* modes)
    #[arg(long)]
    mem: Option<PathBuf>,
    /// Encrypted snapshot directory (enc-* modes)
    #[arg(long)]
    snap: Option<PathBuf>,
    /// Data key file, or "-" to read it from stdin (control plane unwrapped it); defaults to <snap>/dek.bin
    #[arg(long)]
    key: Option<PathBuf>,
    /// Ed25519 public key (32 bytes): require a valid manifest.sig before serving anything
    #[arg(long)]
    r#pub: Option<PathBuf>,
    /// Refuse a snapshot whose manifest names a different function
    #[arg(long)]
    expect_name: Option<String>,
    /// Refuse a snapshot older than this version (rollback protection; from the version store)
    #[arg(long, default_value_t = 0)]
    min_version: u64,
    /// Working-set file (one page index per line) for plain-prefetch / enc-prefetch
    #[arg(long)]
    ws: Option<PathBuf>,
    /// Write the faulted page indexes, in first-touch order, to this file on exit
    #[arg(long)]
    record: Option<PathBuf>,
    /// Write run statistics as JSON to this file on exit
    #[arg(long)]
    stats: Option<PathBuf>,
    /// Threads for eager decryption and prefetch
    #[arg(long, default_value_t = 1)]
    threads: usize,
    /// Busy-poll the uffd instead of sleeping in poll(2): trades one CPU for lower fault latency
    #[arg(long)]
    spin: bool,
    /// Pre-read (MAP_POPULATE) the whole memory file at startup in every mode. Default: only the eager
    /// modes, which read all of it anyway; lazy and prefetch read just the pages they serve.
    #[arg(long)]
    populate_all: bool,
}

/// Same as Firecracker's GuestRegionUffdMapping.
#[derive(Deserialize, Debug)]
struct Region {
    base_host_virt_addr: u64,
    size: usize,
    offset: u64,
    page_size: usize,
}

enum Source {
    Plain(Mmap),
    Enc(EncSnapshot),
}

#[derive(Serialize, Default)]
struct Stats {
    mode: Option<Mode>,
    threads: usize,
    /// Work done when the uffd arrives (eager copy/decrypt, prefetch), ms
    setup_ms: f64,
    /// Startup before the socket is open (on a cold start's critical path), ms:
    /// signature + manifest checks, Merkle root over the tag table, mapping the memory file,
    /// and the working-set list + staging buffers; start_total_ms = process start -> socket ready
    start_manifest_ms: f64,
    start_merkle_ms: f64,
    start_map_ms: f64,
    start_buffers_ms: f64,
    start_total_ms: f64,
    faults: u64,
    /// Faults for pages that were already present (raced with a copy)
    eexist: u64,
    fault_ns_total: u64,
    decrypt_ns_total: u64,
    pages_prefetched: u64,
    integrity_failure_page: Option<u64>,
}

/// Page-aligned anonymous buffer (UFFDIO_COPY sources are kept page-aligned).
struct AnonBuf {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: AnonBuf exclusively owns its mapping, like a Vec<u8>.
unsafe impl Send for AnonBuf {}

impl AnonBuf {
    /// `populate` pre-faults the buffer, so first-touch faults (~20 µs each under nested
    /// virtualization) are paid at startup instead of on the restore path.
    fn new(len: usize, populate: bool) -> Self {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | if populate { libc::MAP_POPULATE } else { 0 };
        // SAFETY: plain anonymous private mapping.
        let ptr = unsafe {
            libc::mmap(std::ptr::null_mut(), len.max(PAGE), libc::PROT_READ | libc::PROT_WRITE, flags, -1, 0)
        };
        assert!(ptr != libc::MAP_FAILED, "mmap of {len} bytes failed");
        Self { ptr: ptr.cast(), len }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: the mapping covers `len` writable bytes and we hold &mut self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

struct Handler {
    uffd: Uffd,
    regions: Vec<Region>,
    src: Source,
    /// One page for lazy decryption
    scratch: AnonBuf,
    /// Pre-faulted staging buffer of EAGER_CHUNK pages (enc-eager, enc-prefetch), reused chunk by chunk
    bulk: Option<AnonBuf>,
    pool: rayon::ThreadPool,
    stats: Stats,
    record: Option<Vec<u64>>,
    peer_pid: i32,
    stats_path: Option<PathBuf>,
    record_path: Option<PathBuf>,
}

enum Copy {
    Done,
    /// EAGAIN: a `remove` event is pending; retry after draining events
    Retry,
}

impl Handler {
    /// Page index in the memory file and host address for a faulting address.
    fn locate(&self, addr: u64) -> (u64, u64) {
        let page_addr = addr & !(PAGE as u64 - 1);
        let r = self
            .regions
            .iter()
            .find(|r| page_addr >= r.base_host_virt_addr && page_addr < r.base_host_virt_addr + r.size as u64)
            .unwrap_or_else(|| panic!("fault at {addr:#x} outside every guest region"));
        ((r.offset + page_addr - r.base_host_virt_addr) / PAGE as u64, page_addr)
    }

    /// Host address that holds memory-file page `idx`.
    fn addr_of(&self, idx: u64) -> Option<u64> {
        let off = idx * PAGE as u64;
        self.regions
            .iter()
            .find(|r| off >= r.offset && off < r.offset + r.size as u64)
            .map(|r| r.base_host_virt_addr + off - r.offset)
    }

    fn copy(&mut self, src: *const u8, dst: u64, len: usize) -> Copy {
        // SAFETY: src points at `len` readable bytes; dst is a registered, page-aligned guest range.
        match unsafe { self.uffd.copy(src as *const c_void, dst as *mut c_void, len, true) } {
            Ok(_) => Copy::Done,
            Err(userfaultfd::Error::PartiallyCopied(n)) if n == 0 || n == (-libc::EAGAIN) as usize => Copy::Retry,
            Err(userfaultfd::Error::CopyFailed(e)) if std::io::Error::from(e).raw_os_error() == Some(libc::EEXIST) => {
                // Already populated (e.g. by eager copy or prefetch); make sure the faulting thread runs.
                self.stats.eexist += 1;
                let _ = self.uffd.wake(dst as *mut c_void, len);
                Copy::Done
            }
            Err(e) => panic!("UFFDIO_COPY at {dst:#x} failed: {e:?}"),
        }
    }

    fn integrity_failure(&mut self, idx: u64) -> ! {
        eprintln!("page {idx} failed AES-GCM verification; refusing to map it, killing Firecracker");
        self.stats.integrity_failure_page = Some(idx);
        // SAFETY: plain kill(2) on the connected Firecracker's pid.
        unsafe { libc::kill(self.peer_pid, libc::SIGKILL) };
        self.finish();
        std::process::exit(3);
    }

    /// Eager modes: fill every region before serving any fault.
    /// enc-eager decrypts in EAGER_CHUNK-page chunks through the pre-faulted `bulk` buffer.
    fn eager(&mut self) {
        let plain_base = match &self.src {
            Source::Plain(m) => Some(m.ptr),
            Source::Enc(_) => None,
        };
        let mut buf = self.bulk.take();
        for ri in 0..self.regions.len() {
            let (dst, off, size) = (self.regions[ri].base_host_virt_addr, self.regions[ri].offset, self.regions[ri].size);
            if let Some(base) = plain_base {
                // SAFETY: the mmap covers the whole memory file, regions lie inside it.
                let src = unsafe { base.add(off as usize) };
                while let Copy::Retry = self.copy(src, dst, size) {}
                continue;
            }
            let buf = buf.as_mut().expect("enc-eager needs a staging buffer");
            let (first, n, chunk) = (off as usize / PAGE, size / PAGE, buf.len / PAGE);
            let mut done = 0;
            while done < n {
                let k = (n - done).min(chunk);
                let Source::Enc(snap) = &self.src else { unreachable!() };
                let t = Instant::now();
                let failed = self.pool.install(|| {
                    buf.as_mut_slice()[..k * PAGE]
                        .par_chunks_mut(PAGE)
                        .enumerate()
                        .find_map_any(|(j, page)| {
                            let i = (first + done + j) as u64;
                            snap.decrypt_page(i, page).err().map(|_| i)
                        })
                });
                self.stats.decrypt_ns_total += t.elapsed().as_nanos() as u64;
                if let Some(idx) = failed {
                    self.integrity_failure(idx);
                }
                while let Copy::Retry = self.copy(buf.ptr, dst + (done * PAGE) as u64, k * PAGE) {}
                done += k;
            }
        }
        self.bulk = buf;
    }

    /// Prefetch modes: install the recorded working set before serving faults, in contiguous runs.
    /// `idxs` is sorted and deduplicated. enc-prefetch decrypts + verifies EAGER_CHUNK pages at a time
    /// through the small pre-faulted `bulk` buffer (a buffer the size of the working set would cost
    /// ~2 µs per page in first-touch faults at startup); plain-prefetch copies straight from the file.
    fn prefetch(&mut self, idxs: &[u64]) {
        let mut buf = self.bulk.take();
        let plain_base = match &self.src {
            Source::Plain(m) => Some(m.ptr),
            Source::Enc(_) => None,
        };
        let cap = buf.as_ref().map_or(idxs.len().max(1), |b| b.len / PAGE);
        for chunk in idxs.chunks(cap) {
            let mut failed = None;
            if let (Source::Enc(snap), Some(buf)) = (&self.src, buf.as_mut()) {
                let t = Instant::now();
                failed = self.pool.install(|| {
                    buf.as_mut_slice()[..chunk.len() * PAGE]
                        .par_chunks_mut(PAGE)
                        .zip(chunk.par_iter())
                        .find_map_any(|(page, &i)| snap.decrypt_page(i, page).err().map(|_| i))
                });
                self.stats.decrypt_ns_total += t.elapsed().as_nanos() as u64;
            }
            if let Some(idx) = failed {
                self.integrity_failure(idx);
            }
            // Coalesce runs of consecutive pages that are also contiguous in host memory.
            let mut start = 0;
            while start < chunk.len() {
                let Some(dst) = self.addr_of(chunk[start]) else { start += 1; continue };
                let mut end = start + 1;
                while end < chunk.len()
                    && chunk[end] == chunk[end - 1] + 1
                    && self.addr_of(chunk[end]) == Some(dst + ((end - start) * PAGE) as u64)
                {
                    end += 1;
                }
                let src: *const u8 = match (plain_base, buf.as_ref()) {
                    // SAFETY: the run lies inside the memory file (indexes were bounds-checked in main).
                    (Some(base), _) => unsafe { base.add(chunk[start] as usize * PAGE) },
                    // SAFETY: pages start..end of `buf` hold the decrypted run.
                    (None, Some(b)) => unsafe { b.ptr.add(start * PAGE) },
                    (None, None) => unreachable!("enc-prefetch needs a staging buffer"),
                };
                while let Copy::Retry = self.copy(src, dst, (end - start) * PAGE) {}
                start = end;
            }
        }
        self.stats.pages_prefetched = idxs.len() as u64;
        self.bulk = buf;
    }

    /// Serves one page fault; returns false if it must be retried later.
    fn serve(&mut self, addr: u64) -> bool {
        let t = Instant::now();
        let (idx, dst) = self.locate(addr);
        let src = match &self.src {
            // SAFETY: idx is inside the memory file because it came from a guest region.
            Source::Plain(m) => unsafe { m.ptr.add(idx as usize * PAGE) },
            Source::Enc(snap) => {
                let td = Instant::now();
                // SAFETY: scratch is one page; reborrowed only for this call.
                let page = unsafe { std::slice::from_raw_parts_mut(self.scratch.ptr, PAGE) };
                if snap.decrypt_page(idx, page).is_err() {
                    self.integrity_failure(idx);
                }
                self.stats.decrypt_ns_total += td.elapsed().as_nanos() as u64;
                self.scratch.ptr
            }
        };
        if let Copy::Retry = self.copy(src, dst, PAGE) {
            return false;
        }
        self.stats.faults += 1;
        self.stats.fault_ns_total += t.elapsed().as_nanos() as u64;
        if let Some(r) = &mut self.record {
            r.push(idx);
        }
        true
    }

    fn finish(&mut self) {
        if let (Some(path), Some(rec)) = (&self.record_path, &self.record) {
            let mut seen = std::collections::HashSet::new();
            let lines: String = rec.iter().filter(|i| seen.insert(**i)).map(|i| format!("{i}\n")).collect();
            fs::write(path, lines).expect("cannot write working-set file");
        }
        if let Some(path) = &self.stats_path {
            fs::write(path, serde_json::to_vec_pretty(&self.stats).unwrap()).expect("cannot write stats");
        }
    }
}

/// The snapshot failed a check before restore (signature, name, version, Merkle root): exit 4
/// without opening the uffd socket, so Firecracker cannot even start loading it.
fn refuse(why: &str) -> ! {
    eprintln!("refusing snapshot: {why}");
    std::process::exit(4);
}

/// Pages per enc-eager / enc-prefetch chunk (2 MiB): small enough to stay in cache, large enough for few copies.
const EAGER_CHUNK: usize = 512;

fn peer_pid(stream: &UnixStream) -> i32 {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as u32;
    // SAFETY: getsockopt writes at most `len` bytes into `cred`.
    let rc = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len)
    };
    assert_eq!(rc, 0, "SO_PEERCRED failed");
    cred.pid
}

/// Receives the region JSON and the uffd from Firecracker (retries like Firecracker's example).
fn receive_uffd(stream: &UnixStream) -> (Vec<Region>, Uffd) {
    for _ in 0..5 {
        let mut buf = vec![0u8; 4096];
        match stream.recv_with_fd(&mut buf) {
            Ok((n, Some(file))) => {
                let regions: Vec<Region> = serde_json::from_slice(&buf[..n])
                    .unwrap_or_else(|e| panic!("bad mappings JSON ({e}): {}", String::from_utf8_lossy(&buf[..n])));
                // SAFETY: Firecracker sent us a userfaultfd.
                let uffd = unsafe { Uffd::from_raw_fd(file.into_raw_fd()) };
                return (regions, uffd);
            }
            Ok((n, None)) => eprintln!("no uffd received with {n} bytes; retrying"),
            Err(e) => eprintln!("recv from Firecracker failed: {e}; retrying"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("never received the uffd from Firecracker");
}

fn main() {
    let t_start = Instant::now();
    let args = Args::parse();
    let enc = matches!(args.mode, Mode::EncEager | Mode::EncLazy | Mode::EncPrefetch);
    let populate = args.populate_all || matches!(args.mode, Mode::PlainEager | Mode::EncEager);
    let mut stats = Stats { mode: Some(args.mode), threads: args.threads, ..Default::default() };

    // Open and check the backing data before accepting. This runs after the restore was requested,
    // so on a cold start it is on the critical path (start_* stats), unless the handler is pre-started.
    let src = if enc {
        let dir = args.snap.clone().expect("--snap is required for enc-* modes");
        let t = Instant::now();
        let manifest = match &args.r#pub {
            Some(p) => load_verified_manifest(&dir, &read_key(p).expect("cannot read public key"))
                .unwrap_or_else(|e| refuse(&format!("manifest rejected: {e}"))),
            None => Manifest::load(&dir).expect("cannot read manifest"),
        };
        if let Some(name) = &args.expect_name {
            if &manifest.name != name {
                refuse(&format!("snapshot is for {:?}, expected {name:?}", manifest.name));
            }
        }
        if manifest.version < args.min_version {
            refuse(&format!("rollback: snapshot version {} < required {}", manifest.version, args.min_version));
        }
        let key = read_key(&args.key.clone().unwrap_or_else(|| dir.join(DEK_FILE))).expect("cannot read key");
        stats.start_manifest_ms = t.elapsed().as_secs_f64() * 1e3;
        let snap = EncSnapshot::open_with(&dir, manifest, &key, populate).unwrap_or_else(|e| refuse(&e.to_string()));
        (stats.start_merkle_ms, stats.start_map_ms) = (snap.merkle_ms, snap.map_ms);
        Source::Enc(snap)
    } else {
        let t = Instant::now();
        let m = Mmap::open(&args.mem.clone().expect("--mem is required for plain-* modes"), populate)
            .expect("cannot map memory file");
        stats.start_map_ms = t.elapsed().as_secs_f64() * 1e3;
        Source::Plain(m)
    };
    let t_buffers = Instant::now();
    let mut ws: Vec<u64> = match (&args.mode, &args.ws) {
        (Mode::EncPrefetch | Mode::PlainPrefetch, Some(p)) => fs::read_to_string(p)
            .expect("cannot read working-set file")
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect(),
        (Mode::EncPrefetch | Mode::PlainPrefetch, None) => panic!("--ws is required for the prefetch modes"),
        _ => Vec::new(),
    };
    ws.sort_unstable();
    ws.dedup();
    let page_count = match &src {
        Source::Enc(snap) => snap.manifest.page_count,
        Source::Plain(m) => (m.len / PAGE) as u64,
    };
    ws.retain(|&i| i < page_count);
    let bulk = match args.mode {
        Mode::EncEager | Mode::EncPrefetch => Some(AnonBuf::new(EAGER_CHUNK * PAGE, true)),
        _ => None,
    };
    let pool = rayon::ThreadPoolBuilder::new().num_threads(args.threads).build().unwrap();
    stats.start_buffers_ms = t_buffers.elapsed().as_secs_f64() * 1e3;

    let _ = fs::remove_file(&args.sock);
    let listener = UnixListener::bind(&args.sock).expect("cannot bind uffd socket");
    stats.start_total_ms = t_start.elapsed().as_secs_f64() * 1e3;
    let (stream, _) = listener.accept().expect("accept failed");
    let (regions, uffd) = receive_uffd(&stream);
    assert!(regions.iter().all(|r| r.page_size == PAGE), "only 4 KB guest pages are supported");

    let mut h = Handler {
        uffd,
        regions,
        src,
        scratch: AnonBuf::new(PAGE, true),
        bulk,
        pool,
        stats,
        record: args.record.as_ref().map(|_| Vec::new()),
        peer_pid: peer_pid(&stream),
        stats_path: args.stats.clone(),
        record_path: args.record.clone(),
    };

    let t = Instant::now();
    match args.mode {
        Mode::PlainEager | Mode::EncEager => h.eager(),
        Mode::EncPrefetch | Mode::PlainPrefetch => h.prefetch(&ws),
        _ => {}
    }
    h.stats.setup_ms = t.elapsed().as_secs_f64() * 1e3;

    // Serve faults until Firecracker hangs up.
    let mut deferred: Vec<u64> = Vec::new();
    loop {
        let mut fds = [
            libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN | libc::POLLRDHUP, revents: 0 },
            libc::pollfd { fd: h.uffd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: fds is a valid array of two pollfds.
        let timeout = if args.spin { 0 } else if deferred.is_empty() { -1 } else { 1 };
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            panic!("poll failed");
        }
        if fds[0].revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR) != 0 {
            break;
        }
        let mut addrs = std::mem::take(&mut deferred);
        while let Some(ev) = h.uffd.read_event().expect("reading uffd event failed") {
            match ev {
                Event::Pagefault { addr, .. } => addrs.push(addr as u64),
                // Only sent with a balloon device, which we do not use; unregister like the example.
                Event::Remove { start, end } => {
                    let _ = h.uffd.unregister(start, end as usize - start as usize);
                }
                _ => panic!("unexpected uffd event"),
            }
        }
        for addr in addrs {
            if !h.serve(addr) {
                deferred.push(addr);
            }
        }
    }
    h.finish();
}
