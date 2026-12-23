//! Per-page authenticated snapshot format.
//!
//! A snapshot directory holds:
//! - `mem.enc`       ciphertext; page i sits at offset i * PAGE (same layout as the plain memory file)
//! - `tags.bin`      one 16-byte AES-GCM tag per page, in page order
//! - `manifest.json` snapshot id, version, sizes and the Merkle root over the tags (256 tags per leaf)
//! - `manifest.sig`  Ed25519 signature over the exact bytes of manifest.json
//! - `dek.bin`       the plain 32-byte data key; only kept for offline runs. Normally the manifest
//!                   carries `wrapped_dek` (wrapped by the tenant KEK in Azure Key Vault) and the
//!                   control plane passes the unwrapped key to the handler over a pipe.
//!
//! Each page is sealed with AES-256-GCM under the snapshot's DEK:
//! nonce = snapshot_id[0..4] || page_index (u64 BE), AAD = snapshot_id || page_index || version.
//! The AAD binds a page to its position, its snapshot and its version, so pages cannot be
//! moved, swapped between snapshots, or replayed from an older version without failing the tag.

use std::fs::{self, File};
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;

use ring::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey, AES_256_GCM};
use serde::{Deserialize, Serialize};

/// A page failed authentication (modified ciphertext, tag, position, snapshot or version).
#[derive(Debug)]
pub struct AuthError;

pub mod merkle;

pub const PAGE: usize = 4096;
pub const TAG_LEN: usize = 16;
/// 2: Merkle leaves over 256-tag blocks (merkle.rs); format-1 snapshots are refused, not misread.
pub const FORMAT: u32 = 2;

pub const MEM_FILE: &str = "mem.enc";
pub const TAGS_FILE: &str = "tags.bin";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const DEK_FILE: &str = "dek.bin";
pub const SIG_FILE: &str = "manifest.sig";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Manifest {
    pub format: u32,
    /// Function (snapshot lineage) name; versions count up per name, which is what rollback checks use
    #[serde(default)]
    pub name: String,
    pub cipher: String,
    /// 16 bytes, hex
    pub snapshot_id: String,
    pub version: u64,
    pub page_size: usize,
    pub page_count: u64,
    pub mem_size: u64,
    /// SHA-256 Merkle root over the per-page tags, hex
    pub merkle_root: String,
    /// DEK wrapped by the tenant KEK (base64), its Key Vault key id and algorithm; added by keys/envelope.py
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_dek: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_alg: Option<String>,
}

impl Manifest {
    pub fn id_bytes(&self) -> io::Result<[u8; 16]> {
        let v = hex::decode(&self.snapshot_id).map_err(invalid)?;
        v.try_into().map_err(|_| invalid("snapshot_id must be 16 bytes"))
    }

    pub fn load(dir: &Path) -> io::Result<Self> {
        serde_json::from_slice(&fs::read(dir.join(MANIFEST_FILE))?).map_err(invalid)
    }
}

pub fn invalid<E: ToString>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub fn nonce(id: &[u8; 16], idx: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&id[..4]);
    n[4..].copy_from_slice(&idx.to_be_bytes());
    n
}

pub fn aad(id: &[u8; 16], idx: u64, version: u64) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[..16].copy_from_slice(id);
    a[16..24].copy_from_slice(&idx.to_be_bytes());
    a[24..].copy_from_slice(&version.to_be_bytes());
    a
}

/// Seals and opens individual pages of one snapshot (AES-256-GCM via ring's assembly implementation).
pub struct PageCipher {
    key: LessSafeKey,
    id: [u8; 16],
    version: u64,
}

impl PageCipher {
    pub fn new(key: &[u8; 32], id: [u8; 16], version: u64) -> Self {
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("32-byte key"));
        Self { key, id, version }
    }

    /// Encrypts `page` in place and returns its tag.
    pub fn seal(&self, idx: u64, page: &mut [u8]) -> [u8; TAG_LEN] {
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce(&self.id, idx)),
                Aad::from(aad(&self.id, idx, self.version)),
                page,
            )
            .expect("AES-GCM encryption cannot fail for a 4 KB page");
        tag.as_ref().try_into().unwrap()
    }

    /// Decrypts `page` in place; fails if the page or its tag was modified.
    pub fn open(&self, idx: u64, page: &mut [u8], tag: &[u8]) -> Result<(), AuthError> {
        let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| AuthError)?;
        self.key
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce(&self.id, idx)),
                Aad::from(aad(&self.id, idx, self.version)),
                Tag::from(tag),
                page,
                0..,
            )
            .map(|_| ())
            .map_err(|_| AuthError)
    }
}

/// Reads a 32-byte key from a file, or from stdin when `path` is "-" (how the control plane hands
/// over a DEK it just unwrapped, so the plain key never touches disk).
pub fn read_key(path: &Path) -> io::Result<[u8; 32]> {
    let bytes = if path == Path::new("-") {
        let mut v = Vec::new();
        io::Read::read_to_end(&mut io::stdin(), &mut v)?;
        v
    } else {
        fs::read(path)?
    };
    bytes.try_into().map_err(|_| invalid("key must be exactly 32 bytes"))
}

/// Signs the exact bytes of `dir/manifest.json` and writes `dir/manifest.sig`.
pub fn sign_manifest(dir: &Path, signing_seed: &[u8; 32]) -> io::Result<()> {
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(signing_seed);
    let sig = key.sign(&fs::read(dir.join(MANIFEST_FILE))?);
    fs::write(dir.join(SIG_FILE), sig.to_bytes())
}

/// Checks `manifest.sig` against the manifest bytes, then parses them. Use this instead of
/// `Manifest::load` whenever the manifest's contents are going to be trusted.
pub fn load_verified_manifest(dir: &Path, public_key: &[u8; 32]) -> io::Result<Manifest> {
    let bytes = fs::read(dir.join(MANIFEST_FILE))?;
    let sig: [u8; 64] = fs::read(dir.join(SIG_FILE))?
        .try_into()
        .map_err(|_| invalid("manifest.sig must be 64 bytes"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(public_key).map_err(invalid)?;
    key.verify_strict(&bytes, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| invalid("manifest signature is invalid"))?;
    serde_json::from_slice(&bytes).map_err(invalid)
}

/// Read-only mmap of a whole file.
pub struct Mmap {
    pub ptr: *const u8,
    pub len: usize,
    _file: File,
}

impl Mmap {
    pub fn open(path: &Path, populate: bool) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len() as usize;
        let flags = libc::MAP_PRIVATE | if populate { libc::MAP_POPULATE } else { 0 };
        // SAFETY: valid fd and length; the mapping is read-only and lives as long as `self`.
        let ptr = unsafe {
            libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, flags, file.as_raw_fd(), 0)
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr: ptr.cast(), len, _file: file })
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the mapping covers `len` readable bytes.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

// SAFETY: the mapping is read-only, so sharing it between threads is fine.
unsafe impl Send for Mmap {}
unsafe impl Sync for Mmap {}

impl Drop for Mmap {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly what `open` mapped.
        unsafe { libc::munmap(self.ptr as *mut _, self.len) };
    }
}

/// An encrypted snapshot opened for restore. `open` checks the tags against the
/// manifest's Merkle root, so a later page check only has to trust the tag table.
pub struct EncSnapshot {
    pub manifest: Manifest,
    pub cipher: PageCipher,
    pub mem: Mmap,
    pub tags: Vec<u8>,
    /// Time spent checking the tag table against the Merkle root, and mapping the memory file (ms)
    pub merkle_ms: f64,
    pub map_ms: f64,
}

impl EncSnapshot {
    /// Opens with an unverified manifest (offline tools and tests).
    pub fn open(dir: &Path, key: &[u8; 32], populate: bool) -> io::Result<Self> {
        Self::open_with(dir, Manifest::load(dir)?, key, populate)
    }

    /// Opens with a manifest the caller already verified (see `load_verified_manifest`), so the
    /// file is not re-read between the signature check and its use.
    pub fn open_with(dir: &Path, manifest: Manifest, key: &[u8; 32], populate: bool) -> io::Result<Self> {
        if manifest.format != FORMAT || manifest.page_size != PAGE {
            return Err(invalid("unsupported snapshot format"));
        }
        let tags = fs::read(dir.join(TAGS_FILE))?;
        if tags.len() as u64 != manifest.page_count * TAG_LEN as u64 {
            return Err(invalid("tag table size does not match the manifest"));
        }
        let t = std::time::Instant::now();
        if hex::encode(merkle::root(&tags)) != manifest.merkle_root {
            return Err(invalid("tag table does not match the manifest's Merkle root"));
        }
        let merkle_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = std::time::Instant::now();
        let mem = Mmap::open(&dir.join(MEM_FILE), populate)?;
        let map_ms = t.elapsed().as_secs_f64() * 1e3;
        if mem.len as u64 != manifest.mem_size {
            return Err(invalid("memory file size does not match the manifest"));
        }
        let cipher = PageCipher::new(key, manifest.id_bytes()?, manifest.version);
        Ok(Self { manifest, cipher, mem, tags, merkle_ms, map_ms })
    }

    pub fn tag(&self, idx: u64) -> &[u8] {
        let i = idx as usize * TAG_LEN;
        &self.tags[i..i + TAG_LEN]
    }

    /// Copies page `idx` into `out` and decrypts it in place.
    pub fn decrypt_page(&self, idx: u64, out: &mut [u8]) -> Result<(), AuthError> {
        let off = idx as usize * PAGE;
        out.copy_from_slice(&self.mem.as_slice()[off..off + PAGE]);
        self.cipher.open(idx, out, self.tag(idx))
    }
}
