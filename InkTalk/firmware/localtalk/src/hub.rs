//! Handling for our passthrough and local packet modes. In the case of being plugged
//! in to a host, it will have an address in addition to our local one. This module is
//! to help us route these packets to the right place
use crate::llap::{ControlFrame, Header, llap_type};
use crate::nodemap::NodeBitmap;

/// The places one frame should go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Route {
    pub wire: bool,
    pub stack: bool,
    pub host: bool,
}

/// Decides each frame's [`Route`].
///
/// Bridged mode is where we are passing packets through to a host connected over USB.
/// For these we will pass packets through as if InkTalk was a TashTalk.
#[derive(Debug, Clone, Copy)]
pub struct Router {
    /// 0 until our node's probe settles.
    our_node: u8,
    host_nodes: NodeBitmap,
    bridged: bool,
}

impl Router {
    pub const fn new(bridged: bool) -> Self {
        Self { our_node: 0, host_nodes: NodeBitmap::empty(), bridged }
    }

    pub fn set_our_node(&mut self, node: u8) {
        self.our_node = node;
    }

    pub fn set_host_nodes(&mut self, nodes: NodeBitmap) {
        self.host_nodes = nodes;
    }

    /// A frame heard on the wire.
    pub fn from_wire(&self, h: Header) -> Route {
        Route {
            wire: false,
            stack: self.for_stack(h),
            host: self.bridged || h.kind == llap_type::ACK,
        }
    }

    /// A frame our node built.
    pub fn from_stack(&self, h: Header) -> Route {
        Route {
            wire: !self.host_nodes.contains(h.dest),
            stack: false,
            host: true,
        }
    }

    /// A frame the host sent.
    pub fn from_host(&self, h: Header) -> Route {
        Route {
            wire: h.dest != self.our_node && (self.bridged || h.kind == llap_type::ENQ),
            stack: self.for_stack(h),
            host: false,
        }
    }

    /// The ACK a host's probe for our own node needs, if this is one. Core 1
    /// only hears the wire, so it can't answer a probe that never goes there.
    pub fn answer_probe(&self, h: Header) -> Option<ControlFrame> {
        (h.kind == llap_type::ENQ && h.dest == self.our_node && self.our_node != 0)
            .then(|| ControlFrame::ack(self.our_node))
    }

    /// Whether our node needs a frame. Control frames all count, since
    /// probing means listening for ACKs before we have a node to compare.
    fn for_stack(&self, h: Header) -> bool {
        h.dest == self.our_node || h.dest == Header::BROADCAST || h.is_control()
    }
}