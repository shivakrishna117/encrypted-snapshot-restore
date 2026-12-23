//! SHA-256 Merkle tree over the per-page tags.
//! Each leaf covers a block of TAGS_PER_LEAF consecutive tags (4 KB of tags = 256 pages):
//! leaf = H(0x00 || block index || tags), node = H(0x01 || left || right); an odd node is promoted
//! unchanged. The domain-separation bytes stop a leaf from being passed off as an inner node.
//!
//! Format 1 used one leaf per tag. The handler checks the whole tag table at startup, so per-tag
//! leaves bought nothing but cost 131k hashes for a 512 MiB guest (~55-70 ms, on the cold-start
//! critical path); 256-tag leaves give the same tamper evidence with 256x fewer leaf hashes, and still
//! allow proofs at 256-page granularity if a lazy check is ever wanted.

use ring::digest::{digest, Context, SHA256};

use crate::TAG_LEN;

pub const TAGS_PER_LEAF: usize = 256;

fn sha(h: Context) -> [u8; 32] {
    h.finish().as_ref().try_into().unwrap()
}

/// SHA-256 via ring (assembly, AVX2 on CPUs without SHA-NI such as the Azure Cascade Lake Xeon);
/// the `sha2` crate's portable fallback was ~2x slower there, and this check is on the cold-start path.
pub fn root(tags: &[u8]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = tags
        .chunks(TAG_LEN * TAGS_PER_LEAF)
        .enumerate()
        .map(|(i, block)| {
            let mut h = Context::new(&SHA256);
            h.update(&[0u8]);
            h.update(&(i as u64).to_be_bytes());
            h.update(block);
            sha(h)
        })
        .collect();
    if level.is_empty() {
        return digest(&SHA256, &[]).as_ref().try_into().unwrap();
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => {
                    let mut h = Context::new(&SHA256);
                    h.update(&[1u8]);
                    h.update(l);
                    h.update(r);
                    sha(h)
                }
                [only] => *only,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_changes_when_any_tag_changes() {
        let mut tags = vec![7u8; TAG_LEN * (TAGS_PER_LEAF * 3 + 5)];
        let r = root(&tags);
        for i in [0, TAGS_PER_LEAF - 1, TAGS_PER_LEAF, TAGS_PER_LEAF * 3 + 4] {
            tags[TAG_LEN * i] ^= 1;
            assert_ne!(r, root(&tags), "flip in tag {i} not detected");
            tags[TAG_LEN * i] ^= 1;
        }
    }

    #[test]
    fn swapping_two_tags_changes_root() {
        // within one leaf block and across two blocks
        for (a, b) in [(0, 1), (3, TAGS_PER_LEAF + 7)] {
            let mut tags: Vec<u8> = (0..TAG_LEN * TAGS_PER_LEAF * 2).map(|i| (i * 31 % 251) as u8).collect();
            let r = root(&tags);
            for k in 0..TAG_LEN {
                tags.swap(a * TAG_LEN + k, b * TAG_LEN + k);
            }
            assert_ne!(r, root(&tags), "swap of tags {a} and {b} not detected");
        }
    }

    #[test]
    fn truncated_table_changes_root() {
        let tags = vec![9u8; TAG_LEN * (TAGS_PER_LEAF + 1)];
        assert_ne!(root(&tags), root(&tags[..TAG_LEN * TAGS_PER_LEAF]));
    }
}
