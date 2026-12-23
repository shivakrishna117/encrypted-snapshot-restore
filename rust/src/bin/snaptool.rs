//! Offline tool for encrypted snapshots: encrypt a Firecracker memory file, verify every page,
//! or decrypt back to a plain memory file.

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use clap::{Parser, Subcommand};
use rayon::prelude::*;
use securesnap::*;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Encrypt a plain memory file into an encrypted snapshot directory (fresh DEK and snapshot id).
    Encrypt {
        mem: PathBuf,
        out_dir: PathBuf,
        #[arg(long, default_value = "fn")]
        name: String,
        #[arg(long, default_value_t = 1)]
        version: u64,
    },
    /// Generate an Ed25519 manifest-signing key pair: <dir>/signing.key (secret seed), <dir>/signing.pub.
    Keygen { dir: PathBuf },
    /// Sign <dir>/manifest.json, writing <dir>/manifest.sig.
    Sign {
        dir: PathBuf,
        #[arg(long)]
        signing_key: PathBuf,
    },
    /// Check the signature (if --pub is given), the Merkle root, and decrypt every page.
    Verify {
        dir: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        r#pub: Option<PathBuf>,
    },
    /// Decrypt an encrypted snapshot back to a plain memory file.
    Decrypt {
        dir: PathBuf,
        out: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

fn main() -> std::io::Result<()> {
    match Cli::parse().cmd {
        Cmd::Encrypt { mem, out_dir, name, version } => {
            let mut buf = fs::read(&mem)?;
            if buf.len() % PAGE != 0 {
                return Err(invalid("memory file size is not a multiple of 4 KB"));
            }
            let mut key = [0u8; 32];
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut key).map_err(invalid)?;
            getrandom::getrandom(&mut id).map_err(invalid)?;
            let cipher = PageCipher::new(&key, id, version);

            let t = Instant::now();
            let tags: Vec<u8> = buf
                .par_chunks_mut(PAGE)
                .enumerate()
                .flat_map_iter(|(i, page)| cipher.seal(i as u64, page))
                .collect();
            let enc_ms = t.elapsed().as_secs_f64() * 1e3;

            let manifest = Manifest {
                format: FORMAT,
                name,
                cipher: "AES-256-GCM".into(),
                snapshot_id: hex::encode(id),
                version,
                page_size: PAGE,
                page_count: (buf.len() / PAGE) as u64,
                mem_size: buf.len() as u64,
                merkle_root: hex::encode(merkle::root(&tags)),
                wrapped_dek: None,
                kek_id: None,
                wrap_alg: None,
            };
            fs::create_dir_all(&out_dir)?;
            fs::write(out_dir.join(MEM_FILE), &buf)?;
            fs::write(out_dir.join(TAGS_FILE), &tags)?;
            fs::write(out_dir.join(DEK_FILE), key)?;
            fs::write(out_dir.join(MANIFEST_FILE), serde_json::to_vec_pretty(&manifest)?)?;
            println!(
                "encrypted {} pages in {enc_ms:.1} ms ({} threads), id {}",
                manifest.page_count,
                rayon::current_num_threads(),
                manifest.snapshot_id
            );
        }
        Cmd::Keygen { dir } => {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(invalid)?;
            let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("signing.key"), seed)?;
            fs::set_permissions(dir.join("signing.key"), std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            fs::write(dir.join("signing.pub"), public.to_bytes())?;
            println!("signing key pair written to {}", dir.display());
        }
        Cmd::Sign { dir, signing_key } => {
            sign_manifest(&dir, &read_key(&signing_key)?)?;
        }
        Cmd::Verify { dir, key, r#pub } => {
            if let Some(p) = r#pub {
                let m = load_verified_manifest(&dir, &read_key(&p)?)?;
                println!("signature ok: {} v{}", m.name, m.version);
            }
            let key = read_key(&key.unwrap_or_else(|| dir.join(DEK_FILE)))?;
            let snap = EncSnapshot::open(&dir, &key, true)?;
            let t = Instant::now();
            let bad: Vec<u64> = (0..snap.manifest.page_count)
                .into_par_iter()
                .filter(|&i| {
                    let mut page = [0u8; PAGE];
                    snap.decrypt_page(i, &mut page).is_err()
                })
                .collect();
            println!(
                "{} of {} pages failed verification ({:.1} ms){}",
                bad.len(),
                snap.manifest.page_count,
                t.elapsed().as_secs_f64() * 1e3,
                if bad.is_empty() { String::new() } else { format!(", first bad page {}", bad.iter().min().unwrap()) }
            );
            if !bad.is_empty() {
                std::process::exit(3);
            }
        }
        Cmd::Decrypt { dir, out, key } => {
            let key = read_key(&key.unwrap_or_else(|| dir.join(DEK_FILE)))?;
            let snap = EncSnapshot::open(&dir, &key, true)?;
            let mut buf = vec![0u8; snap.mem.len];
            let failed = buf
                .par_chunks_mut(PAGE)
                .enumerate()
                .map(|(i, page)| snap.decrypt_page(i as u64, page).is_err())
                .filter(|&failed| failed)
                .count();
            if failed > 0 {
                eprintln!("{failed} pages failed verification; not writing output");
                std::process::exit(3);
            }
            fs::write(&out, &buf)?;
        }
    }
    Ok(())
}
