/// From the original TashTalk protocol on how big the node space is
const NODE_WORDS: usize = 8;
/// Node addresses that hold magic meanings (i.e 0 is none assigned, 255 is broadcast)
/// and should not be claimed.
const UNCLAIMABLE: [u8; 2] = [0, 255];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeBitmap {
    words: [u32; NODE_WORDS],
}

impl NodeBitmap {
    pub const fn empty() -> Self {
        Self { words: [0; NODE_WORDS] }
    }

    /// Just `node`, or nothing if it can't be claimed.
    pub fn only(node: u8) -> Self {
        let mut map = Self::empty();
        map.set(node);
        map
    }

    /// The bitmap a host sent, without any bits for nodes that can't be
    /// claimed.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut map = Self::empty();
        let (chunks, _) = bytes.as_chunks::<4>();
        for (word, chunk) in map.words.iter_mut().zip(chunks) {
            *word = u32::from_le_bytes(*chunk);
        }
        for node in UNCLAIMABLE {
            let (word, bit) = Self::position(node);
            map.words[word] &= !bit;
        }
        map
    }

    /// Add `node`, unless it is one that can't be claimed.
    pub fn set(&mut self, node: u8) {
        if !UNCLAIMABLE.contains(&node) {
            let (word, bit) = Self::position(node);
            self.words[word] |= bit;
        }
    }

    pub const fn contains(&self, node: u8) -> bool {
        let (word, bit) = Self::position(node);
        self.words[word] & bit != 0
    }

    /// The word `node` is in, and its bit there.
    const fn position(node: u8) -> (usize, u32) {
        ((node >> 5) as usize, 1 << (node & 31))
    }
}