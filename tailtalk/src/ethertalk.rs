use futures::StreamExt;
use tailtalk_packets::aarp;
use tailtalk_packets::ddp::DdpPacket;
use tailtalk_packets::ethertalk::{EtherTalkPhase2Frame, EtherTalkPhase2Type};
use tailtalk_packets::llap::{LlapPacket, LlapType};

#[cfg(not(target_os = "windows"))]
use mac_address::mac_address_by_name;

#[cfg(target_os = "windows")]
use get_adapters_addresses::{AdaptersAddresses, Family, Flags};

use crate::{addressing, ddp, CancellationToken};

struct EtherTalkCodec;

impl pcap::PacketCodec for EtherTalkCodec {
    type Item = Box<[u8]>;
    fn decode(&mut self, packet: pcap::Packet) -> Self::Item {
        packet.data.into()
    }
}

fn write_eth1_header(buf: &mut [u8], dst: [u8; 6], src: [u8; 6], ethertype: u16) -> usize {
    buf[0..6].copy_from_slice(&dst);
    buf[6..12].copy_from_slice(&src);
    buf[12..14].copy_from_slice(&ethertype.to_be_bytes());
    14
}

fn write_snap_header(
    buf: &mut [u8],
    dst: [u8; 6],
    src: [u8; 6],
    oui: [u8; 3],
    ethertype: u16,
    payload_len: usize,
) -> usize {
    buf[0..6].copy_from_slice(&dst);
    buf[6..12].copy_from_slice(&src);
    let frame_len = 8 + payload_len; // 3 LLC + 5 SNAP bytes
    buf[12..14].copy_from_slice(&(frame_len as u16).to_be_bytes());
    buf[14..17].copy_from_slice(&[0xAA, 0xAA, 0x03]); // LLC DSAP, SSAP, Control
    buf[17..20].copy_from_slice(&oui);
    buf[20..22].copy_from_slice(&ethertype.to_be_bytes());
    22
}

pub struct EtherTalkTransport {
    pcap_rx: Option<pcap::Capture<pcap::Active>>,
    /// Packets sent to the interface in `short_tx`, if that is another one.
    short_rx: Option<pcap::Capture<pcap::Active>>,
    pcap_tx: Option<pcap::Capture<pcap::Active>>,
    short_tx: Option<ShortTx>,
    pub our_mac: [u8; 6],
}

/// A Wi-Fi interface for packets too short for Ethernet, and its MAC address.
struct ShortTx {
    tx: pcap::Capture<pcap::Active>,
    mac: [u8; 6],
}

pub struct EtherTalkTx {
    pcap_tx: Option<pcap::Capture<pcap::Active>>,
    short_tx: Option<ShortTx>,
    our_mac: [u8; 6],
}

impl EtherTalkTransport {
    pub fn open(intf: &str) -> anyhow::Result<Self> {
        let mac: String;
        let _device_description: Option<String>;
        let our_mac: [u8; 6];

        #[cfg(target_os = "windows")]
        {
            let intf_str = std::ffi::OsStr::new(intf);
            let adapter_addresses = AdaptersAddresses::try_new(Family::Unspec, *Flags::default().include_all_interfaces())?;
            let adt = adapter_addresses.iter().find( |a| a.friendly_name() == intf_str ).ok_or_else(|| anyhow::anyhow!("Failed to get interfaces '{}'", intf))?;

            //let intf_friendly_name = adt.friendly_name().to_str();
            _device_description = match  adt.description().into_string() {
                Ok(s) => Some(s),
                Err(e) => panic!("Cannot get description of adapater {e:?}")
            };
            // Convert representation so that PCAP filter works
            mac = adt.physical_address().unwrap().to_string().replace("-",":");
            // Grab MAC Address for future use
            let t = adt.physical_address().expect("MAC Address missing").as_u64().to_le_bytes();
            our_mac = t[0..6].try_into().unwrap();


        }
        #[cfg(not(target_os = "windows"))]
        {
            // Retrieve the interface MAC address linux/mac
            let t = mac_address_by_name(intf)?
                .ok_or_else(|| anyhow::anyhow!("no MAC address found for interface {}", intf))?;
            our_mac = t.bytes();
            mac = t.to_string();
        }


        let filter = format!(
            "(ether proto 0x809B or ether proto 0x80F3 or (ether[12:2] <= 1500)) and not ether src {mac}"
        );
        tracing::info!("filter string: {filter}");

        #[cfg(target_os = "windows")]
        {

                let devices = pcap::Device::list()?;
                let device = devices.into_iter().find(|dev| dev.desc == _device_description ) ;

                tracing::info!("device {:?}", device );

                let d1 = device.clone().unwrap();
                let d2 = device.unwrap();

                // RX capture – promiscuous mode, filter applied.
                let mut rx = pcap::Capture::from_device( d1 ) ?
                    .promisc(true)
                    .immediate_mode(true)
                    .open()?;
                rx.filter(&filter, true)?;

                // TX capture – separate handle used solely for packet injection.
                let tx = pcap::Capture::from_device( d2 )?
                    .promisc(true)
                    .open()?;
                tracing::info!("EtherTalk pcap captures opened on {}", intf);
                Ok(Self { pcap_rx: Some(rx), short_rx: None, pcap_tx: Some(tx), short_tx: None, our_mac })
            }
            #[cfg(not(target_os = "windows"))]
            {
                let mut rx = pcap::Capture::from_device(intf)?
                    .promisc(true)
                    .immediate_mode(true)
                    .open()?;
                rx.filter(&filter, true)?;

                let tx = pcap::Capture::from_device(intf)?
                    .promisc(true)
                    .open()?;

                tracing::info!("EtherTalk pcap captures opened on {}", intf);
                Ok(Self { pcap_rx: Some(rx), short_rx: None, pcap_tx: Some(tx), short_tx: None, our_mac })
            }

        

        
    }

    /// Send DDP packets to one node that are too short for Ethernet over
    /// `intf`, without padding. It must be a Wi-Fi interface on the same
    /// network, and may be the main one.
    #[cfg(not(target_os = "windows"))]
    pub fn short_packets_via(&mut self, intf: &str) -> anyhow::Result<()> {
        let mac = mac_address_by_name(intf)?
            .ok_or_else(|| anyhow::anyhow!("no MAC address found for interface {intf}"))?;
        if mac.bytes() != self.our_mac {
            let mut rx = pcap::Capture::from_device(intf)?.immediate_mode(true).open()?;
            rx.filter(&format!("ether dst {mac} and ether[12:2] <= 1500"), true)?;
            self.short_rx = Some(rx);
        }
        let tx = pcap::Capture::from_device(intf)?.open()?;
        self.short_tx = Some(ShortTx { tx, mac: mac.bytes() });
        tracing::info!("sending short packets over {intf}");
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub fn short_packets_via(&mut self, _intf: &str) -> anyhow::Result<()> {
        anyhow::bail!("sending short packets over Wi-Fi isn't supported on Windows")
    }

    /// Returns `None` if pcap stream setup fails; the caller should abort the run loop.
    pub fn spawn_rx_task(
        self,
        ddp: ddp::DdpHandle,
        addressing: addressing::AddressingHandle,
        token: CancellationToken,
    ) -> Option<EtherTalkTx> {
        let EtherTalkTransport { pcap_rx, short_rx, pcap_tx, short_tx, our_mac } = self;

        for rx_cap in [pcap_rx, short_rx].into_iter().flatten() {
            let (ddp, addressing, token) = (ddp.clone(), addressing.clone(), token.clone());
            let rx_cap = match rx_cap.setnonblock() {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("Failed to set pcap nonblocking: {e}");
                    return None;
                }
            };
            let stream = match rx_cap.stream(EtherTalkCodec) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("Failed to create pcap stream: {e}");
                    return None;
                }
            };

            tokio::spawn(async move {
                tracing::info!("EtherTalk RX task started");
                tokio::pin!(stream);
                loop {
                    let data: Box<[u8]> = tokio::select! {
                        _ = token.cancelled() => break,
                        result = stream.next() => match result {
                            Some(Ok(d)) => d,
                            Some(Err(e)) => { tracing::error!("pcap rx error: {e}"); break; }
                            None => break,
                        },
                    };

                    let ethertype_or_len = u16::from_be_bytes([data[12], data[13]]);

                    if ethertype_or_len <= 1500 {
                        // EtherTalk Phase 2 – IEEE 802.2 LLC/SNAP encapsulation.
                        match EtherTalkPhase2Frame::parse(&data) {
                            Err(e) => tracing::debug!("Phase 2 parse failed: {:?}", e),
                            Ok(header) => {
                                let payload = &data[EtherTalkPhase2Frame::len()..];
                                match header.protocol {
                                    EtherTalkPhase2Type::Ddp => {
                                        ddp.received_pkt(
                                            payload,
                                            aarp::AddressSource::EtherTalkPhase2,
                                            header.src_mac,
                                        );
                                    }
                                    EtherTalkPhase2Type::Aarp => {
                                        if let Err(e) = addressing.received_pkt(
                                            payload,
                                            aarp::AddressSource::EtherTalkPhase2,
                                        ) {
                                            tracing::error!("failed to relay Phase 2 AARP: {e}");
                                        }
                                    }
                                }
                            }
                        }
                    } else if ethertype_or_len == 0x80F3 {
                        // EtherTalk Phase 1 AARP.
                        if data.len() > 14
                            && let Err(e) = addressing.received_pkt(
                                &data[14..],
                                aarp::AddressSource::EtherTalkPhase1,
                            )
                        {
                            tracing::error!("failed to relay Phase 1 AARP: {e}");
                        }
                    } else if ethertype_or_len == 0x809B {
                        // EtherTalk Phase 1 – LLAP encapsulated in Ethernet.
                        if data.len() > 14 + LlapPacket::LEN
                            && let Ok(llap) = LlapPacket::parse(&data[14..])
                        {
                            match llap.type_ {
                                LlapType::DdpShort => {
                                    let payload = &data[(14 + LlapPacket::LEN)..];
                                    if payload.len() >= 5
                                        && let Ok(headers) = DdpPacket::parse_short(
                                            payload,
                                            llap.dst_node,
                                            llap.src_node,
                                        )
                                    {
                                        let ddp_payload = payload[5..headers.len.min(payload.len())].into();
                                        let source_mac: [u8; 6] = data[6..12].try_into().unwrap();
                                        ddp.received_parsed_pkt(
                                            headers,
                                            ddp_payload,
                                            aarp::AddressSource::EtherTalkPhase1,
                                            source_mac,
                                        );
                                    }
                                }
                                LlapType::DdpLong => {
                                    let payload = &data[(14 + LlapPacket::LEN)..];
                                    if payload.len() >= DdpPacket::LEN
                                        && let Ok(headers) = DdpPacket::parse(payload)
                                    {
                                        let ddp_payload =
                                            payload[DdpPacket::LEN..headers.len.min(payload.len())].into();
                                        let source_mac: [u8; 6] = data[6..12].try_into().unwrap();
                                        ddp.received_parsed_pkt(
                                            headers,
                                            ddp_payload,
                                            aarp::AddressSource::EtherTalkPhase1,
                                            source_mac,
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            });
        }

        Some(EtherTalkTx { pcap_tx, short_tx, our_mac })
    }
}

/// Ethernet minimum frame size, without the checksum.
const MIN_FRAME: usize = 60;

/// A Phase 2 DDP frame to one node that Ethernet would have to pad, as sent
/// from `mac`; `None` for any other frame.
fn short_ddp(frame: &[u8], mac: [u8; 6]) -> Option<Vec<u8>> {
    let ddp = frame.get(14..22) == Some(&[0xAA, 0xAA, 0x03, 0x08, 0x00, 0x07, 0x80, 0x9B]);
    if !ddp || frame.len() >= MIN_FRAME || frame[0] & 1 != 0 {
        return None;
    }
    let mut frame = frame.to_vec();
    frame[6..12].copy_from_slice(&mac);
    Some(frame)
}

impl EtherTalkTx {
    pub fn build_ddp_frame(
        &self,
        dest: addressing::Node,
        payload: &[u8],
        output_buf: &mut [u8],
    ) -> usize {
        let payload_len = payload.len();
        match dest {
            addressing::Node::EtherTalkPhase1(mac) => {
                let n = write_eth1_header(output_buf, mac, self.our_mac, 0x809B);
                // Phase 1 DDP: 3-byte LLAP header (dst, src, type=2) precedes the DDP packet.
                // Node numbers are extracted from the DDP header bytes 8 and 9.
                output_buf[n] = if payload_len > 8 { payload[8] } else { 0 };
                output_buf[n + 1] = if payload_len > 9 { payload[9] } else { 0 };
                output_buf[n + 2] = 2;
                output_buf[n + 3..n + 3 + payload_len].copy_from_slice(payload);
                n + 3 + payload_len
            }
            addressing::Node::EtherTalkPhase2(mac) => {
                let n = write_snap_header(output_buf, mac, self.our_mac, [0x08, 0x00, 0x07], 0x809B, payload_len);
                output_buf[n..n + payload_len].copy_from_slice(payload);
                n + payload_len
            }
            _ => 0,
        }
    }

    pub fn build_aarp_frame(
        &self,
        dest: addressing::Node,
        payload: &[u8],
        output_buf: &mut [u8],
    ) -> usize {
        let payload_len = payload.len();
        match dest {
            addressing::Node::EtherTalkPhase1(mac) => {
                let n = write_eth1_header(output_buf, mac, self.our_mac, 0x80F3);
                output_buf[n..n + payload_len].copy_from_slice(payload);
                n + payload_len
            }
            addressing::Node::EtherTalkPhase2(mac) => {
                let n = write_snap_header(output_buf, mac, self.our_mac, [0x00, 0x00, 0x00], 0x80F3, payload_len);
                output_buf[n..n + payload_len].copy_from_slice(payload);
                n + payload_len
            }
            _ => 0,
        }
    }

    pub fn sendpacket(&mut self, output_buf: &[u8], final_size: usize) {
        if let Some(short) = &mut self.short_tx
            && let Some(frame) = short_ddp(&output_buf[..final_size], short.mac)
        {
            if let Err(e) = short.tx.sendpacket(&*frame) {
                tracing::error!("failed to send short packet: {e}");
            }
            return;
        }
        if let Some(ref mut tx) = self.pcap_tx {
            let padded_size = final_size.max(MIN_FRAME);
            if let Err(e) = tx.sendpacket(&output_buf[..padded_size]) {
                tracing::error!("failed to send packet: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{short_ddp, write_snap_header};

    #[test]
    fn only_short_ddp_to_one_node_goes_over_wifi() {
        let frame = |to: u8, oui, kind, payload: usize| {
            let mut buf = vec![7; 100];
            let n = write_snap_header(&mut buf, [to; 6], [2; 6], oui, kind, payload);
            buf.truncate(n + payload);
            buf
        };
        let (apple, none) = ([8, 0, 7], [0; 3]);
        let sent = short_ddp(&frame(4, apple, 0x809B, 34), [6; 6]).unwrap();
        assert_eq!(sent.len(), 56);
        assert_eq!(sent[..12], [4, 4, 4, 4, 4, 4, 6, 6, 6, 6, 6, 6]);
        assert_eq!(sent[12..], frame(4, apple, 0x809B, 34)[12..]);
        assert_eq!(short_ddp(&frame(4, apple, 0x809B, 38), [6; 6]), None, "long enough");
        assert_eq!(short_ddp(&frame(9, apple, 0x809B, 34), [6; 6]), None, "multicast");
        assert_eq!(short_ddp(&frame(4, none, 0x80F3, 28), [6; 6]), None, "AARP");
    }
}
