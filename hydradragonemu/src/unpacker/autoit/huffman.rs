//! JB01 (AutoHotkey v1) adaptive Huffman decoder.

use super::utils::BitStream;

pub const JB01_MINMATCHLEN: u32 = 3;
pub const JB01_HUFF_LITERAL_ALPHABETSIZE: usize = 256 + 32;
pub const JB01_HUFF_LITERAL_LENSTART: u32 = 256;
pub const JB01_HUFF_OFFSET_ALPHABETSIZE: usize = 32;

const LITERAL_INITIALDELAY: i32 = (JB01_HUFF_LITERAL_ALPHABETSIZE / 4) as i32;
const LITERAL_DELAY: i32 = (JB01_HUFF_LITERAL_ALPHABETSIZE * 12) as i32;
const OFFSET_INITIALDELAY: i32 = (JB01_HUFF_OFFSET_ALPHABETSIZE / 4) as i32;
const OFFSET_DELAY: i32 = (JB01_HUFF_OFFSET_ALPHABETSIZE * 12) as i32;
const LITERAL_FREQMOD: i32 = 1;
const OFFSET_FREQMOD: i32 = 1;
const MAXCODEBITS: i32 = 16;

#[derive(Clone, Copy, Default)]
struct Node {
    frequency: u32,
    child_left: usize,
    child_right: usize,
    parent: usize,
    c_value: u8,
    search_me: bool,
}

fn zero_tree(alphabet_size: usize) -> Vec<Node> {
    (0..alphabet_size)
        .map(|i| Node {
            frequency: 1,
            child_left: i,
            child_right: i,
            ..Default::default()
        })
        .collect()
}

pub struct HuffmanBitStream<'a> {
    bits: BitStream<'a>,
    literal_tree: Vec<Node>,
    offset_tree: Vec<Node>,
    literal_fully_active: bool,
    literal_increment: i32,
    literals_left: i32,
    offset_fully_active: bool,
    offset_increment: i32,
    offsets_left: i32,
}

impl<'a> HuffmanBitStream<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        let mut h = HuffmanBitStream {
            bits: BitStream::new(data),
            literal_tree: zero_tree(JB01_HUFF_LITERAL_ALPHABETSIZE),
            offset_tree: zero_tree(JB01_HUFF_OFFSET_ALPHABETSIZE),
            literal_fully_active: false,
            literal_increment: LITERAL_INITIALDELAY,
            literals_left: LITERAL_INITIALDELAY,
            offset_fully_active: false,
            offset_increment: OFFSET_INITIALDELAY,
            offsets_left: OFFSET_INITIALDELAY,
        };
        h.generate(true, 0);
        h.generate(false, 0);
        h
    }

    fn generate(&mut self, literal: bool, freq_mod: i32) {
        let (tree, alphabet_size) = if literal {
            (&mut self.literal_tree, JB01_HUFF_LITERAL_ALPHABETSIZE)
        } else {
            (&mut self.offset_tree, JB01_HUFF_OFFSET_ALPHABETSIZE)
        };
        // Recursion on an over-deep tree decays the frequencies; the Python
        // original calls itself from inside the same function.
        let mut rebuild = false;
        build_huffman(tree, alphabet_size, freq_mod, &mut rebuild);
        while rebuild {
            rebuild = false;
            build_huffman(tree, alphabet_size, freq_mod, &mut rebuild);
        }
    }

    fn read_huffman(tree: &[Node], alphabet_size: usize, bits: &mut BitStream<'a>) -> usize {
        let mut code = (alphabet_size << 1) - 2;
        while tree[code].child_left != code {
            if bits.get_bits(1) == 0 {
                code = tree[code].child_left;
            } else {
                code = tree[code].child_right;
            }
            if code >= tree.len() {
                break;
            }
        }
        code
    }

    pub fn read_literal(&mut self) -> u32 {
        let literal =
            Self::read_huffman(&self.literal_tree, JB01_HUFF_LITERAL_ALPHABETSIZE, &mut self.bits);
        if let Some(n) = self.literal_tree.get_mut(literal) {
            n.frequency = n.frequency.saturating_add(1);
        }
        self.literals_left -= 1;
        if self.literals_left <= 0 {
            if self.literal_fully_active {
                self.literals_left = LITERAL_DELAY;
                self.generate(true, LITERAL_FREQMOD);
            } else {
                self.literal_increment += LITERAL_INITIALDELAY;
                if self.literal_increment >= LITERAL_DELAY {
                    self.literal_fully_active = true;
                }
                self.literals_left = LITERAL_INITIALDELAY;
                self.generate(true, 0);
            }
        }
        literal as u32
    }

    pub fn read_len(&mut self, code: u32) -> u32 {
        if code <= 263 {
            code - 256
        } else {
            let code = code - 264;
            let extra_bits = (code >> 2) + 1;
            let msb_value = 1u32 << (extra_bits + 2);
            let code = code & 0x0003;
            let value = self.bits.get_bits(extra_bits as usize) as u32;
            value + msb_value + (code << extra_bits)
        }
    }

    pub fn read_offset(&mut self) -> u32 {
        let code =
            Self::read_huffman(&self.offset_tree, JB01_HUFF_OFFSET_ALPHABETSIZE, &mut self.bits);
        if let Some(n) = self.offset_tree.get_mut(code) {
            n.frequency = n.frequency.saturating_add(1);
        }
        let value = if code <= 3 {
            code as u32
        } else {
            let code = (code as u32) - 4;
            let extra_bits = (code >> 1) + 1;
            let msb_value = 1u32 << (extra_bits + 1);
            let code = code & 0x0001;
            let value = self.bits.get_bits(extra_bits as usize) as u32;
            value + msb_value + (code << extra_bits)
        };

        self.offsets_left -= 1;
        if self.offsets_left <= 0 {
            if self.offset_fully_active {
                self.offsets_left = OFFSET_DELAY;
                self.generate(false, OFFSET_FREQMOD);
            } else {
                self.offset_increment += OFFSET_INITIALDELAY;
                if self.offset_increment >= OFFSET_DELAY {
                    self.offset_fully_active = true;
                }
                self.offsets_left = OFFSET_INITIALDELAY;
                self.generate(false, 0);
            }
        }
        value
    }
}

/// Port of the Python `_huffman_generate`; `rebuild` is set when the tree is
/// too deep and must be regenerated with decayed frequencies.
fn build_huffman(tree: &mut Vec<Node>, alphabet_size: usize, freq_mod: i32, rebuild: &mut bool) {
    let total = (alphabet_size << 1) - 1;
    while tree.len() < total {
        tree.push(Node::default());
    }
    for i in 0..alphabet_size {
        tree[i].search_me = true;
    }
    for i in alphabet_size..total {
        tree[i].search_me = false;
    }

    let root = (alphabet_size << 1) - 2;
    let mut next_blank = alphabet_size;
    let end_node = root + 1;

    while next_blank != end_node {
        let (mut b1, mut b2) = (0usize, 0usize);
        let (mut b1_freq, mut b2_freq) = (u32::MAX, u32::MAX);

        for i in 0..next_blank {
            if tree[i].search_me && tree[i].frequency < b2_freq {
                if tree[i].frequency < b1_freq {
                    b2 = b1;
                    b2_freq = b1_freq;
                    b1 = i;
                    b1_freq = tree[i].frequency;
                } else {
                    b2 = i;
                    b2_freq = tree[i].frequency;
                }
            }
        }

        tree[b1].search_me = false;
        tree[b2].search_me = false;
        tree[next_blank].frequency = tree[b1].frequency.wrapping_add(tree[b2].frequency);
        tree[next_blank].search_me = true;
        tree[next_blank].child_left = b1;
        tree[next_blank].child_right = b2;
        tree[b1].parent = next_blank;
        tree[b2].parent = next_blank;
        tree[b1].c_value = 0;
        tree[b2].c_value = 1;
        next_blank += 1;
    }

    // No code may be longer than MAXCODEBITS: decay and rebuild.
    for i in 0..alphabet_size {
        let mut parent = i;
        let mut depth = 0i32;
        while parent != root {
            depth += 1;
            parent = tree[parent].parent;
            if depth > MAXCODEBITS {
                break;
            }
        }
        if depth > MAXCODEBITS {
            for j in 0..alphabet_size {
                tree[j].frequency = (tree[j].frequency >> 2) + 1;
            }
            *rebuild = true;
            return;
        }
    }

    if freq_mod != 0 {
        for i in 0..alphabet_size {
            tree[i].frequency = (tree[i].frequency >> freq_mod) + 1;
        }
    }
}
