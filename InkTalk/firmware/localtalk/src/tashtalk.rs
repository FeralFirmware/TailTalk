//! TashTalk's host protocol, which lets a computer use a board as its
//! LocalTalk adapter.
//!
//! A host sends a stream of commands, each a byte and its arguments. `0x00`
//! does nothing, and 1024 of them are enough to finish any command that was
//! cut off, which is how a host gets back in step. `0x01` transmits the frame
//! that follows, whose length comes from its own header. `0x02` sets the
//! nodes to answer for, from the 32 bytes that follow. `0x03` sets the
//! feature byte. Anything else is ignored.
//!
//! The device sends back every frame it hears, with each `0x00` in it doubled
//! up as `0x00 0xFF`, and `0x00 0xFD` to end the frame.

use crate::MAX_FRAME_LEN;
use crate::nodemap::NodeBitmap;

/// Bytes [`FrameEncoder::encode`] can write for one frame, if every byte in it has
/// to be escaped.
pub const MAX_ENCODED_LEN: usize = MAX_FRAME_LEN * 2 + 2;

const ESCAPE: u8 = 0x00;
const LITERAL_ZERO: u8 = 0xFF;
const FRAME_DONE: u8 = 0xFD;

const CMD_TRANSMIT: u8 = 0x01;
const CMD_SET_NODE_IDS: u8 = 0x02;
const CMD_SET_FEATURES: u8 = 0x03;

/// Bytes in a frame with no data, which is the LLAP header and the FCS. It is
/// also how many it takes to know a frame's length, since a data frame has
/// its length just after the LLAP header.
const CONTROL_FRAME_LEN: usize = 5;

const NODE_IDS_LEN: usize = 32;

/// One command from the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command<'a> {
    /// A frame to send, from its LLAP header to its FCS.
    Transmit(&'a [u8]),
    SetNodeIds(NodeBitmap),
    SetFeatures(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Frame,
    NodeIds,
    Features,
}

/// Turns the host's byte stream back into commands.
#[derive(Debug)]
pub struct CommandParser {
    state: State,
    buf: [u8; MAX_FRAME_LEN],
    /// Bytes of the current command's arguments seen so far, which can run
    /// past `buf` for a frame too long to keep.
    got: usize,
    /// Bytes the current frame runs to, once its header has arrived.
    frame_len: usize,
}

impl Default for CommandParser {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandParser {
    pub const fn new() -> Self {
        Self {
            state: State::Idle,
            buf: [0; MAX_FRAME_LEN],
            got: 0,
            frame_len: usize::MAX,
        }
    }

    /// Forget any command that was cut off.
    pub fn reset(&mut self) {
        self.state = State::Idle;
    }

    /// Take the next byte from the host. Returns a command when `byte`
    /// finishes one.
    pub fn push(&mut self, byte: u8) -> Option<Command<'_>> {
        match self.state {
            State::Idle => {
                self.got = 0;
                self.frame_len = usize::MAX;
                self.state = match byte {
                    CMD_TRANSMIT => State::Frame,
                    CMD_SET_NODE_IDS => State::NodeIds,
                    CMD_SET_FEATURES => State::Features,
                    _ => State::Idle,
                };
                None
            }
            State::Frame => self.push_frame_byte(byte),
            State::NodeIds => {
                self.buf[self.got] = byte;
                self.got += 1;
                if self.got < NODE_IDS_LEN {
                    return None;
                }
                self.state = State::Idle;
                let mut bytes = [0; NODE_IDS_LEN];
                bytes.copy_from_slice(&self.buf[..NODE_IDS_LEN]);
                Some(Command::SetNodeIds(NodeBitmap::from_bytes(&bytes)))
            }
            State::Features => {
                self.state = State::Idle;
                Some(Command::SetFeatures(byte))
            }
        }
    }

    fn push_frame_byte(&mut self, byte: u8) -> Option<Command<'_>> {
        if let Some(slot) = self.buf.get_mut(self.got) {
            *slot = byte;
        }
        self.got += 1;
        if self.got == CONTROL_FRAME_LEN {
            self.frame_len = self.len_from_header();
        }
        if self.got < self.frame_len {
            return None;
        }
        self.state = State::Idle;
        // One too long to keep has still been read to its end, so the byte
        // after it is taken as a command.
        self.buf.get(..self.frame_len).map(Command::Transmit)
    }

    fn len_from_header(&self) -> usize {
        if self.buf[2] & 0x80 != 0 {
            return CONTROL_FRAME_LEN;
        }
        let length = (usize::from(self.buf[3] & 0x03) << 8) | usize::from(self.buf[4]);
        CONTROL_FRAME_LEN + length.max(2)
    }
}

pub struct FrameEncoder {
    out: [u8; MAX_ENCODED_LEN],
}

impl FrameEncoder {
    pub const fn new() -> Self {
        Self { out: [0; MAX_ENCODED_LEN] }
    }

    /// Encode `frame`, FCS included. Anything past [`MAX_FRAME_LEN`] is left
    /// off.
    pub fn encode(&mut self, frame: &[u8]) -> &[u8] {
        let mut n = 0;
        for &b in frame.iter().take(MAX_FRAME_LEN) {
            self.out[n] = b;
            n += 1;
            if b == ESCAPE {
                self.out[n] = LITERAL_ZERO;
                n += 1;
            }
        }
        self.out[n] = ESCAPE;
        self.out[n + 1] = FRAME_DONE;
        &self.out[..n + 2]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every command `bytes` makes, as owned frames where they carry one.
    fn parse(p: &mut CommandParser, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for &b in bytes {
            if let Some(Command::Transmit(f)) = p.push(b) {
                frames.push(f.to_vec());
            }
        }
        frames
    }

    #[test]
    fn a_control_frame_is_five_bytes() {
        let mut p = CommandParser::new();
        let frames = parse(&mut p, &[0x01, 0x12, 0x34, 0x82, 0xAA, 0xBB]);
        assert_eq!(frames, [vec![0x12, 0x34, 0x82, 0xAA, 0xBB]]);
    }

    /// A short DDP header says 7 bytes, so the frame is the LLAP header, 7
    /// bytes counting the length field, and the FCS.
    #[test]
    fn a_data_frame_runs_to_the_length_in_its_header() {
        let frame = [0x12, 0x34, 0x01, 0x00, 0x07, 0x02, 0x02, 0x02, 0xAA, 0xBB, 0xC1, 0xC2];
        let mut bytes = vec![0x01];
        bytes.extend(frame);
        let mut p = CommandParser::new();
        assert_eq!(parse(&mut p, &bytes), [frame.to_vec()]);
    }

    /// DDP keeps its hop count above the 10 length bits.
    #[test]
    fn only_ten_bits_of_the_length_count() {
        let mut p = CommandParser::new();
        let frames = parse(&mut p, &[0x01, 0x12, 0x34, 0x02, 0xFC, 0x02, 0xAA, 0xBB]);
        assert_eq!(frames, [vec![0x12, 0x34, 0x02, 0xFC, 0x02, 0xAA, 0xBB]]);
    }

    #[test]
    fn a_frame_too_long_to_keep_is_dropped_and_the_stream_stays_in_step() {
        // 1023 bytes by its header, far past MAX_FRAME_LEN.
        let mut bytes = vec![0x01, 0x12, 0x34, 0x01, 0x03, 0xFF];
        bytes.extend(core::iter::repeat_n(0xEE, 1023));
        bytes.extend([0x01, 0x12, 0x34, 0x82, 0xAA, 0xBB]);
        let mut p = CommandParser::new();
        assert_eq!(parse(&mut p, &bytes), [vec![0x12, 0x34, 0x82, 0xAA, 0xBB]]);
    }

    #[test]
    fn a_full_size_frame_is_kept() {
        let body = MAX_FRAME_LEN - CONTROL_FRAME_LEN;
        let mut frame = vec![0x12, 0x34, 0x01, (body >> 8) as u8, body as u8];
        frame.resize(MAX_FRAME_LEN, 0xEE);
        let mut bytes = vec![0x01];
        bytes.extend(&frame);
        let mut p = CommandParser::new();
        assert_eq!(parse(&mut p, &bytes), [frame]);
    }

    #[test]
    fn set_node_ids_gives_the_bitmap() {
        let mut bytes = vec![0x02];
        bytes.extend([0u8; 32]);
        bytes[1 + 5] = 0x02; // node 41
        let mut p = CommandParser::new();
        let mut got = None;
        for b in bytes {
            if let Some(Command::SetNodeIds(nodes)) = p.push(b) {
                got = Some(nodes);
            }
        }
        assert!(got.unwrap().contains(41));
    }

    #[test]
    fn set_features_takes_one_byte_and_noops_and_junk_are_ignored() {
        let mut p = CommandParser::new();
        for b in [0x00, 0x41, 0x54, 0x0D, 0xFF, 0x03] {
            assert_eq!(p.push(b), None);
        }
        assert_eq!(p.push(0xC0), Some(Command::SetFeatures(0xC0)));
    }

    /// A host that died mid-frame has left us counting down the rest, and
    /// the next one's 1024 no-ops have to bring us back however long that
    /// frame claimed to be.
    #[test]
    fn noops_recover_from_a_frame_cut_off_at_any_point() {
        for sent in 0..6 {
            let cut_off = &[0x01, 0x12, 0x34, 0x01, 0x03, 0xFF][..=sent];
            let mut p = CommandParser::new();
            assert!(parse(&mut p, cut_off).is_empty());
            assert!(parse(&mut p, &[0x00; 1024]).len() <= 1);
            let frames = parse(&mut p, &[0x01, 0x12, 0x34, 0x82, 0xAA, 0xBB]);
            assert_eq!(frames, [vec![0x12, 0x34, 0x82, 0xAA, 0xBB]], "cut off after {sent}");
        }
    }

    #[test]
    fn zeros_are_escaped_and_the_frame_is_marked_done() {
        assert_eq!(
            FrameEncoder::new().encode(&[0x12, 0x00, 0x34, 0x00]),
            [0x12, 0x00, 0xFF, 0x34, 0x00, 0xFF, 0x00, 0xFD]
        );
    }

    #[test]
    fn a_frame_of_nothing_but_zeros_fits() {
        let mut encoder = FrameEncoder::new();
        assert_eq!(encoder.encode(&[0u8; MAX_FRAME_LEN]).len(), MAX_ENCODED_LEN);
    }
}
