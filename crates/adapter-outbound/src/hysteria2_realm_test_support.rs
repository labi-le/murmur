use anyhow::Result;

pub(crate) use super::PunchMetadata;

pub(crate) const HELLO: u8 = super::PUNCH_HELLO;
pub(crate) const ACK: u8 = super::PUNCH_ACK;

/// Decodes the wire metadata as the peer reads it off a `punch` event.
pub(crate) fn decode_metadata(nonce_hex: &str, obfs_hex: &str) -> Result<PunchMetadata> {
    PunchMetadata::decode_wire(nonce_hex, obfs_hex)
}

pub(crate) fn encode_packet(packet_type: u8, metadata: &PunchMetadata) -> Vec<u8> {
    super::encode_punch_packet(packet_type, metadata)
}

pub(crate) fn decode_packet(data: &[u8], metadata: &PunchMetadata) -> Result<u8> {
    super::decode_punch_packet(data, metadata)
}
