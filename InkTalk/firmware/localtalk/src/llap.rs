//! LLAP frame assembly and the autonomous control-frame autoresponder.
//!
//! This module sits one layer above the SDLC bit-stuff/unstuff layer.
//! It takes the byte stream produced by the FM-0 + bit-unstuff path and:
//!
//! - assembles flag-delimited byte sequences into candidate frames,
//! - validates the frame CRC (the LocalTalk FCS),
//! - decides whether we should autonomously reply (ENQ → ACK, RTS → CTS),
//! - composes the reply.
//!
//! The PIC reference firmware does this in `DealWithFrame` at
//! `one-chip.asm:704`. Same behaviour, split into pure functions so it can
//! be tested on a host, and filtered against the one node this board owns
//! rather than a 32-byte register file of them.
//!
//! All functions are `no_std` and side-effect-free.

use crate::MAX_FRAME_LEN;
use crate::crc::{lt_crc, CrcCalculator};
use crate::nodemap::NodeBitmap;
use heapless::Vec;

/// LLAP type codes for the control frames we care about.
pub mod llap_type {
    pub const ENQ: u8 = 0x81;
    pub const ACK: u8 = 0x82;
    pub const RTS: u8 = 0x84;
    pub const CTS: u8 = 0x85;
}

/// A reassembled LLAP frame. Includes the trailing two FCS bytes.
pub type Frame = Vec<u8, MAX_FRAME_LEN>;

/// The three bytes every LLAP frame starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub dest: u8,
    pub src: u8,
    pub kind: u8,
}

impl Header {
    pub const BROADCAST: u8 = 0xFF;

    /// `None` if `frame` is too short to have one.
    pub fn of(frame: &[u8]) -> Option<Self> {
        match *frame {
            [dest, src, kind, ..] => Some(Self { dest, src, kind }),
            _ => None,
        }
    }

    pub fn is_control(self) -> bool {
        self.kind & 0x80 != 0
    }

    /// Whether this is the CTS for an RTS `our_src` sent to `their_dest`.
    pub fn is_cts_for(self, our_src: u8, their_dest: u8) -> bool {
        self == Self { dest: our_src, src: their_dest, kind: llap_type::CTS }
    }
}

/// A five-byte control frame, FCS included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlFrame([u8; 5]);

impl ControlFrame {
    /// The answer to an ENQ for `node`. It carries `node` as both source and
    /// destination, as `SendAck` does in `one-chip.asm:893`.
    pub fn ack(node: u8) -> Self {
        Self::new(node, node, llap_type::ACK)
    }

    /// The answer to an RTS from `requester`. Matches `SendCts` in
    /// `one-chip.asm:933`.
    pub fn cts(requester: u8, our_node: u8) -> Self {
        Self::new(requester, our_node, llap_type::CTS)
    }

    /// Asks `dest` for permission to send it a data frame. Matches `SendRts`
    /// in `one-chip.asm:853`.
    pub fn rts(dest: u8, src: u8) -> Self {
        Self::new(dest, src, llap_type::RTS)
    }

    fn new(dest: u8, src: u8, kind: u8) -> Self {
        let [lo, hi] = lt_crc(&[dest, src, kind]);
        Self([dest, src, kind, lo, hi])
    }

    pub fn as_bytes(&self) -> &[u8; 5] {
        &self.0
    }
}

/// Decision the autoresponder reaches for a received frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoReply {
    /// No reply - frame is for someone else, or is a data frame, or has
    /// a type the firmware does not handle autonomously.
    None,
    /// Send an ACK with `dest=src=node`.
    Ack { node: u8 },
    /// Send a CTS with `dest=requester, src=our_node`.
    Cts { requester: u8, our_node: u8 },
}

impl AutoReply {
    /// Decide whether a received frame requires an autonomous reply.
    ///
    /// Mirrors `DealWithFrame` (`one-chip.asm:704`): an intact ENQ to one of
    /// `nodes` gets an ACK, and an RTS gets a CTS. Nothing else gets a reply.
    /// A CTS answers an RTS of ours, which the caller has to match up itself.
    pub fn for_frame(frame: &[u8], nodes: &NodeBitmap) -> Self {
        let Some(h) = Header::of(frame) else {
            return Self::None;
        };
        if !nodes.contains(h.dest) || !CrcCalculator::frame_ok(frame) {
            return Self::None;
        }
        match h.kind {
            llap_type::ENQ => Self::Ack { node: h.dest },
            llap_type::RTS => Self::Cts { requester: h.src, our_node: h.dest },
            _ => Self::None,
        }
    }

    /// The control frame to send, if any.
    pub fn into_frame(self) -> Option<ControlFrame> {
        match self {
            Self::None => None,
            Self::Ack { node } => Some(ControlFrame::ack(node)),
            Self::Cts { requester, our_node } => Some(ControlFrame::cts(requester, our_node)),
        }
    }
}

// ── Frame assembler ─────────────────────────────────────────────────

/// Streaming SDLC frame assembler. Consumes the byte/flag/abort
/// stream produced by the FM-0 + bit-unstuff layer and emits
/// flag-delimited candidate frames.
///
/// Frames are NOT CRC-validated here - that's done separately, after
/// the caller has decided what to do with each candidate.
#[derive(Debug)]
pub struct FrameAssembler {
    state: AsmState,
    current: Frame,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsmState {
    /// Waiting for the opening flag.
    Idle,
    /// Between two flags - accumulating frame bytes.
    InFrame,
}

/// Event produced by the assembler when feeding decoded events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsmEvent {
    /// A flag-delimited frame ended. The byte slice is the candidate
    /// frame (LLAP header + body + 2 FCS bytes if structurally valid).
    /// Caller must CRC-validate.
    FrameEnd,
    /// Abort marker received mid-frame. Current bytes have been
    /// discarded.
    Aborted,
}

impl FrameAssembler {
    pub fn new() -> Self {
        Self {
            state: AsmState::Idle,
            current: Frame::new(),
        }
    }

    pub fn reset(&mut self) {
        self.state = AsmState::Idle;
        self.current.clear();
    }

    /// Borrow the bytes accumulated so far.
    pub fn current(&self) -> &[u8] {
        &self.current
    }

    /// Feed one event from the FM-0 layer. Returns `Some(AsmEvent)` if
    /// the event triggers a state transition the caller cares about
    /// (FrameEnd or Aborted).
    pub fn feed_byte(&mut self, byte: u8) -> Option<AsmEvent> {
        if self.state == AsmState::InFrame {
            let _ = self.current.push(byte);
        }
        None
    }

    pub fn feed_flag(&mut self) -> Option<AsmEvent> {
        match self.state {
            AsmState::Idle => {
                // Opening flag - start collecting.
                self.state = AsmState::InFrame;
                self.current.clear();
                None
            }
            AsmState::InFrame => {
                // Closing flag - frame ends here. The same flag also
                // opens the NEXT frame (per SDLC), so we stay in
                // InFrame after clearing.
                if self.current.is_empty() {
                    // Back-to-back flags (preamble run). No frame ended.
                    None
                } else {
                    Some(AsmEvent::FrameEnd)
                }
            }
        }
    }

    /// Tell the assembler the caller has consumed `current()` and we
    /// should start fresh for the next frame. Must be called after
    /// `feed_flag` returned `FrameEnd`.
    pub fn ack_frame_end(&mut self) {
        self.current.clear();
        // Stay in InFrame - the closing flag also opened the next frame.
    }

    pub fn feed_abort(&mut self) -> Option<AsmEvent> {
        let was_collecting = !self.current.is_empty();
        self.current.clear();
        self.state = AsmState::Idle;
        if was_collecting {
            Some(AsmEvent::Aborted)
        } else {
            None
        }
    }
}

impl Default for FrameAssembler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crc::lt_crc;

    fn make_enq(dest: u8, src: u8) -> [u8; 5] {
        let mut f = [0u8; 5];
        f[0] = dest;
        f[1] = src;
        f[2] = llap_type::ENQ;
        let c = lt_crc(&f[..3]);
        f[3] = c[0];
        f[4] = c[1];
        f
    }

    fn make_rts(dest: u8, src: u8) -> [u8; 5] {
        let mut f = [0u8; 5];
        f[0] = dest;
        f[1] = src;
        f[2] = llap_type::RTS;
        let c = lt_crc(&f[..3]);
        f[3] = c[0];
        f[4] = c[1];
        f
    }

    #[test]
    fn ack_round_trip_validates() {
        let ack = *ControlFrame::ack(0x42).as_bytes();
        assert_eq!(ack[0], 0x42);
        assert_eq!(ack[1], 0x42);
        assert_eq!(ack[2], 0x82);
        assert!(CrcCalculator::frame_ok(&ack));
    }

    #[test]
    fn rts_round_trip_validates() {
        let rts = *ControlFrame::rts(0x10, 0x42).as_bytes();
        assert_eq!(rts[0], 0x10);
        assert_eq!(rts[1], 0x42);
        assert_eq!(rts[2], llap_type::RTS);
        assert!(CrcCalculator::frame_ok(&rts));
    }

    #[test]
    fn cts_matching() {
        // We sent RTS to node 0x10; we expect CTS back with
        // dest=us(0x42), src=them(0x10).
        let cts = Header::of(ControlFrame::cts(0x42, 0x10).as_bytes()).unwrap();
        assert!(cts.is_cts_for(0x42, 0x10));
        // Wrong pairings don't match.
        assert!(!cts.is_cts_for(0x10, 0x42));
        assert!(!cts.is_cts_for(0x42, 0x11));
    }

    #[test]
    fn cts_round_trip_validates() {
        let cts = *ControlFrame::cts(0x10, 0x42).as_bytes();
        assert_eq!(cts[0], 0x10);
        assert_eq!(cts[1], 0x42);
        assert_eq!(cts[2], 0x85);
        assert!(CrcCalculator::frame_ok(&cts));
    }

    #[test]
    fn auto_reply_enq_to_known_node_yields_ack() {
        let nodes = NodeBitmap::only(0x42);
        let enq = make_enq(0x42, 0xFF);
        assert_eq!(AutoReply::for_frame(&enq, &nodes), AutoReply::Ack { node: 0x42 });
    }

    #[test]
    fn auto_reply_enq_to_unknown_node_is_none() {
        let nodes = NodeBitmap::empty();
        let enq = make_enq(0x42, 0xFF);
        assert_eq!(AutoReply::for_frame(&enq, &nodes), AutoReply::None);
    }

    #[test]
    fn auto_reply_rts_to_known_node_yields_cts() {
        let nodes = NodeBitmap::only(0x42);
        let rts = make_rts(0x42, 0x10);
        assert_eq!(
            AutoReply::for_frame(&rts, &nodes),
            AutoReply::Cts {
                requester: 0x10,
                our_node: 0x42,
            }
        );
    }

    #[test]
    fn auto_reply_data_frame_yields_ack() {
        let nodes = NodeBitmap::only(0x42);
        // data frame: type byte's high bit is 0
        let mut data_frame = [0u8; 10];
        data_frame[0] = 0x42;
        data_frame[1] = 0xFF;
        data_frame[2] = 0x01;
        data_frame[3] = 0x00;
        data_frame[4] = 0x05;
        data_frame[5] = 0xAA;
        data_frame[6] = 0xBB;
        data_frame[7] = 0xCC;
        let c = lt_crc(&data_frame[..8]);
        data_frame[8] = c[0];
        data_frame[9] = c[1];
        assert_eq!(AutoReply::for_frame(&data_frame, &nodes), AutoReply::None);
    }

    #[test]
    fn auto_reply_bad_crc_is_none() {
        let nodes = NodeBitmap::only(0x42);
        let mut enq = make_enq(0x42, 0xFF);
        enq[3] ^= 0xFF; // corrupt CRC
        assert_eq!(AutoReply::for_frame(&enq, &nodes), AutoReply::None);
    }

    #[test]
    fn assembler_extracts_frame_between_flags() {
        let mut asm = FrameAssembler::new();
        // opening flag
        assert_eq!(asm.feed_flag(), None);
        // frame body
        for b in [0x42, 0x42, 0x82, 0xAA, 0xBB] {
            assert_eq!(asm.feed_byte(b), None);
        }
        // closing flag
        assert_eq!(asm.feed_flag(), Some(AsmEvent::FrameEnd));
        assert_eq!(asm.current(), &[0x42, 0x42, 0x82, 0xAA, 0xBB]);
        asm.ack_frame_end();
        assert_eq!(asm.current(), &[]);
    }

    #[test]
    fn assembler_skips_back_to_back_preamble_flags() {
        let mut asm = FrameAssembler::new();
        for _ in 0..3 {
            assert_eq!(asm.feed_flag(), None);
        }
        // now the actual frame
        for b in [0x42, 0x42, 0x82, 0xAA, 0xBB] {
            asm.feed_byte(b);
        }
        assert_eq!(asm.feed_flag(), Some(AsmEvent::FrameEnd));
    }

    #[test]
    fn assembler_handles_abort() {
        let mut asm = FrameAssembler::new();
        asm.feed_flag();
        asm.feed_byte(0x42);
        asm.feed_byte(0x42);
        assert_eq!(asm.feed_abort(), Some(AsmEvent::Aborted));
        assert!(asm.current().is_empty());
    }
}
