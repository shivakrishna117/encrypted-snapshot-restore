//! A2 fault-injection campaign: applies random faults to an encrypted snapshot (in memory, the files
//! are not changed) and records which defence layer catches each one:
//!   sig     Ed25519 signature over the manifest bytes            (control plane + handler startup)
//!   merkle  Merkle root over the tag table, from the manifest     (handler startup)
//!   page    AES-256-GCM tag of the affected page(s)               (handler, at fault/prefetch time)
//! A trial counts as detected if any layer fails. `control` trials apply no fault: every layer must
//! pass (false positives). Afterwards every clean page of both snapshots is verified as well; the CSV's
//! last row (clean_pages) has detected = clean pages wrongly rejected.
//!
//! Usage: faultinject <snap_a> <snap_b> [--trials 10000] [--seed 1] [--out results/fault_injection.csv]
//! Both dirs are unsealed snaptool outputs (dek.bin present) of the same memory file; b plays the
//! "other snapshot / other version" an attacker could splice pages from.

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use clap::Parser;
use ed25519_dalek::{Signer, SigningKey, Verifier};
use rayon::prelude::*;
use securesnap::*;

#[derive(Parser)]
struct Cli {
    a: PathBuf,
    b: PathBuf,
    #[arg(long, default_value_t = 10000)]
    trials: u64,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long, default_value = "../results/fault_injection.csv")]
    out: PathBuf,
}

const CLASSES: [&str; 9] = [
    "control",          // no fault
    "ct_bitflip",       // one bit of one page's ciphertext
    "ct_overwrite",     // 1-64 random bytes of one page's ciphertext
    "tag_bitflip",      // one bit of one page's tag
    "page_swap",        // two pages swapped together with their tags
    "cross_snapshot",   // page + tag taken from another snapshot at the same index
    "version_replay",   // same key and id, sealed under an older version number
    "zero_page",        // ciphertext and tag zeroed (e.g. a sparse-file hole)
    "manifest_bitflip", // one bit anywhere in manifest.json
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64: reproducible per trial from (seed, trial index)
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Snap {
    s: EncSnapshot,
    key: [u8; 32],
    manifest_bytes: Vec<u8>,
}

fn load(dir: &PathBuf) -> std::io::Result<Snap> {
    let key = read_key(&dir.join(DEK_FILE))?;
    Ok(Snap { s: EncSnapshot::open(dir, &key, true)?, key, manifest_bytes: fs::read(dir.join(MANIFEST_FILE))? })
}

#[derive(Default, Clone, Copy)]
struct Outcome {
    sig: bool,
    merkle: bool,
    page: bool,
}

fn ct(s: &EncSnapshot, i: u64) -> Vec<u8> {
    let off = i as usize * PAGE;
    s.mem.as_slice()[off..off + PAGE].to_vec()
}

fn trial(class: &str, rng: &mut Rng, a: &Snap, b: &Snap, signer: &SigningKey, sig: &ed25519_dalek::Signature) -> Outcome {
    let n = a.s.manifest.page_count;
    let mut manifest = a.manifest_bytes.clone();
    let mut tags = a.s.tags.clone();
    // (index, ciphertext, tag) of every page the fault touches, as the handler would read them
    let mut pages: Vec<(u64, Vec<u8>, Vec<u8>)> = Vec::new();
    let i = rng.below(n);
    let read = |s: &EncSnapshot, i: u64| (ct(s, i), s.tag(i).to_vec());
    match class {
        "control" => {
            let (c, t) = read(&a.s, i);
            pages.push((i, c, t));
        }
        "ct_bitflip" => {
            let (mut c, t) = read(&a.s, i);
            let bit = rng.below(PAGE as u64 * 8) as usize;
            c[bit / 8] ^= 1 << (bit % 8);
            pages.push((i, c, t));
        }
        "ct_overwrite" => {
            let (mut c, t) = read(&a.s, i);
            let len = 1 + rng.below(64) as usize;
            let off = rng.below((PAGE - len) as u64) as usize;
            for x in &mut c[off..off + len] {
                *x = rng.next() as u8;
            }
            pages.push((i, c, t));
        }
        "tag_bitflip" => {
            let (c, mut t) = read(&a.s, i);
            let bit = rng.below(TAG_LEN as u64 * 8) as usize;
            t[bit / 8] ^= 1 << (bit % 8);
            tags[i as usize * TAG_LEN..(i as usize + 1) * TAG_LEN].copy_from_slice(&t);
            pages.push((i, c, t));
        }
        "page_swap" => {
            let j = (i + 1 + rng.below(n - 1)) % n;
            let (ci, ti) = read(&a.s, i);
            let (cj, tj) = read(&a.s, j);
            tags[i as usize * TAG_LEN..(i as usize + 1) * TAG_LEN].copy_from_slice(&tj);
            tags[j as usize * TAG_LEN..(j as usize + 1) * TAG_LEN].copy_from_slice(&ti);
            pages.push((i, cj, tj));
            pages.push((j, ci, ti));
        }
        "cross_snapshot" => {
            let (c, t) = read(&b.s, i);
            tags[i as usize * TAG_LEN..(i as usize + 1) * TAG_LEN].copy_from_slice(&t);
            pages.push((i, c, t));
        }
        "version_replay" => {
            // Worst case for the AAD: the attacker has a page sealed with the same key and snapshot id,
            // differing only in the version field (cannot happen in our design, which uses a fresh DEK
            // per version, but shows the AAD alone binds the version).
            let old = PageCipher::new(&a.key, a.s.manifest.id_bytes().unwrap(), a.s.manifest.version.wrapping_sub(1));
            let mut c = vec![0u8; PAGE];
            a.s.decrypt_page(i, &mut c).unwrap();
            let t = old.seal(i, &mut c).to_vec();
            tags[i as usize * TAG_LEN..(i as usize + 1) * TAG_LEN].copy_from_slice(&t);
            pages.push((i, c, t));
        }
        "zero_page" => {
            let t = vec![0u8; TAG_LEN];
            tags[i as usize * TAG_LEN..(i as usize + 1) * TAG_LEN].copy_from_slice(&t);
            pages.push((i, vec![0u8; PAGE], t));
        }
        "manifest_bitflip" => {
            let bit = rng.below(manifest.len() as u64 * 8) as usize;
            manifest[bit / 8] ^= 1 << (bit % 8);
            let (c, t) = read(&a.s, i);
            pages.push((i, c, t));
        }
        _ => unreachable!(),
    }
    let sig_ok = signer.verifying_key().verify(&manifest, sig).is_ok();
    let merkle_ok = hex::encode(merkle::root(&tags)) == a.s.manifest.merkle_root;
    let page_ok = pages.iter().all(|(idx, c, t)| {
        let mut buf = c.clone();
        a.s.cipher.open(*idx, &mut buf, t).is_ok()
    });
    Outcome { sig: !sig_ok, merkle: !merkle_ok, page: !page_ok }
}

fn main() -> std::io::Result<()> {
    let cli = Cli::parse();
    let a = load(&cli.a)?;
    let b = load(&cli.b)?;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(invalid)?;
    let signer = SigningKey::from_bytes(&seed);
    let sig = signer.sign(&a.manifest_bytes);

    let t = Instant::now();
    let results: Vec<(usize, Outcome)> = (0..cli.trials)
        .into_par_iter()
        .map(|k| {
            let mut rng = Rng(cli.seed.wrapping_mul(0x1000_0000_0000).wrapping_add(k));
            let c = (k % CLASSES.len() as u64) as usize;
            (c, trial(CLASSES[c], &mut rng, &a, &b, &signer, &sig))
        })
        .collect();
    let campaign_s = t.elapsed().as_secs_f64();

    // False positives on real data: every clean page of both snapshots must verify.
    let t = Instant::now();
    let clean_fail: u64 = [&a, &b]
        .iter()
        .map(|s| {
            (0..s.s.manifest.page_count)
                .into_par_iter()
                .filter(|&i| {
                    let mut p = [0u8; PAGE];
                    s.s.decrypt_page(i, &mut p).is_err()
                })
                .count() as u64
        })
        .sum();
    let clean_pages = a.s.manifest.page_count + b.s.manifest.page_count;

    let mut csv = String::from("class,trials,detected,missed,caught_sig,caught_merkle,caught_page\n");
    println!("{:17} {:>6} {:>8} {:>6} {:>6} {:>7} {:>6}", "class", "trials", "detected", "missed", "sig", "merkle", "page");
    for (c, name) in CLASSES.iter().enumerate() {
        let rs: Vec<&Outcome> = results.iter().filter(|(k, _)| *k == c).map(|(_, o)| o).collect();
        let det = rs.iter().filter(|o| o.sig || o.merkle || o.page).count();
        let (s, m, p) = (
            rs.iter().filter(|o| o.sig).count(),
            rs.iter().filter(|o| o.merkle).count(),
            rs.iter().filter(|o| o.page).count(),
        );
        println!("{:17} {:>6} {:>8} {:>6} {:>6} {:>7} {:>6}", name, rs.len(), det, rs.len() - det, s, m, p);
        csv += &format!("{name},{},{det},{},{s},{m},{p}\n", rs.len(), rs.len() - det);
    }
    csv += &format!("clean_pages,{clean_pages},{clean_fail},{},0,0,{clean_fail}\n", clean_pages - clean_fail);
    println!(
        "clean pages: {clean_fail} of {clean_pages} rejected ({:.1} s); campaign {:.1} s",
        t.elapsed().as_secs_f64(),
        campaign_s
    );
    fs::write(&cli.out, csv)?;
    println!("wrote {}", cli.out.display());
    Ok(())
}
