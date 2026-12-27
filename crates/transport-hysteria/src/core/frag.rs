use super::protocol::UdpMessage;

/// A UDP message that needs more fragments than the single-byte `frag_count` wire field can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "hysteria: a {payload_size} byte payload at capacity {max_payload_size} needs {fragment_count} fragments, above the 255 the wire field holds"
)]
pub(crate) struct FragmentCountOverflow {
    pub(crate) payload_size: usize,
    pub(crate) max_payload_size: usize,
    pub(crate) fragment_count: usize,
}

/// Splits `m` into fragments no larger than `max_size`, failing when the split would need more
/// than the 255 fragments the single-byte `frag_count` field can represent.
pub(crate) fn frag_udp_message(m: &UdpMessage, max_size: usize) -> Result<Vec<UdpMessage>, FragmentCountOverflow> {
    if m.size() <= max_size {
        return Ok(vec![m.clone()]);
    }
    let max_payload_size = max_size.saturating_sub(m.header_size()).max(1);
    let full_payload = &m.data;
    let fragment_count = full_payload.len().div_ceil(max_payload_size);
    let Ok(frag_count) = u8::try_from(fragment_count) else {
        return Err(FragmentCountOverflow { payload_size: full_payload.len(), max_payload_size, fragment_count });
    };
    // The checked count bounds the chunk count at 255, so the `u8` index runs 0..=254.
    Ok(full_payload
        .chunks(max_payload_size)
        .zip(0u8..)
        .map(|(chunk, frag_id)| UdpMessage {
            session_id: m.session_id,
            host: m.host.clone(),
            port: m.port,
            msg_id: m.msg_id,
            frag_id,
            frag_count,
            data: chunk.to_vec(),
        })
        .collect())
}

#[derive(Default)]
pub(crate) struct Defragger {
    msg_id: u16,
    frags: Vec<Option<UdpMessage>>,
    count: u8,
}

impl Defragger {
    pub(crate) fn feed(&mut self, m: UdpMessage) -> Option<UdpMessage> {
        if m.frag_count <= 1 {
            return Some(m);
        }
        if m.frag_id >= m.frag_count {
            // wtf is this?
            return None;
        }
        let idx = usize::from(m.frag_id);
        if m.msg_id != self.msg_id {
            self.msg_id = m.msg_id;
            self.frags = vec![None; usize::from(m.frag_count)];
            self.count = 1;
            *self.frags.get_mut(idx)? = Some(m);
            return None;
        }
        let slot = self.frags.get_mut(idx)?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(m.clone());
        self.count += 1;
        if usize::from(self.count) == self.frags.len() {
            let mut data = Vec::new();
            for frag in self.frags.iter().flatten() {
                data.extend_from_slice(&frag.data);
            }
            let mut result = m;
            result.data = data;
            result.frag_id = 0;
            result.frag_count = 1;
            return Some(result);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(
        session_id: u32,
        host: &str,
        port: u16,
        msg_id: u16,
        frag_id: u8,
        frag_count: u8,
        data: &[u8],
    ) -> UdpMessage {
        UdpMessage { session_id, host: host.to_owned(), port, msg_id, frag_id, frag_count, data: data.to_vec() }
    }

    #[test]
    fn test_frag_udp_message() {
        let cases: Vec<(&str, UdpMessage, usize, Vec<UdpMessage>)> = vec![
            (
                "no frag",
                msg(123, "test", 123, 123, 0, 1, b"hello"),
                100,
                vec![msg(123, "test", 123, 123, 0, 1, b"hello")],
            ),
            (
                "2 frags",
                msg(123, "test", 123, 123, 0, 1, b"hello"),
                22,
                vec![msg(123, "test", 123, 123, 0, 2, b"hell"), msg(123, "test", 123, 123, 1, 2, b"o")],
            ),
            (
                "4 frags",
                msg(123, "test", 123, 123, 0, 1, b"wow wow wow lol lmao"),
                23,
                vec![
                    msg(123, "test", 123, 123, 0, 4, b"wow w"),
                    msg(123, "test", 123, 123, 1, 4, b"ow wo"),
                    msg(123, "test", 123, 123, 2, 4, b"w lol"),
                    msg(123, "test", 123, 123, 3, 4, b" lmao"),
                ],
            ),
        ];
        for (name, m, max_size, want) in cases {
            let got = frag_udp_message(&m, max_size).expect("the case fits the fragment limit");
            assert_eq!(got.len(), want.len(), "{name}");
            for (g, w) in got.iter().zip(want.iter()) {
                assert_eq!(g.session_id, w.session_id, "{name}");
                assert_eq!(g.host, w.host, "{name}");
                assert_eq!(g.port, w.port, "{name}");
                assert_eq!(g.msg_id, w.msg_id, "{name}");
                assert_eq!(g.frag_id, w.frag_id, "{name}");
                assert_eq!(g.frag_count, w.frag_count, "{name}");
                assert_eq!(g.data, w.data, "{name}");
            }
        }
    }

    /// The cases run against one shared `Defragger` in table order, so later cases depend on state
    /// left behind by earlier ones.
    #[test]
    fn test_defragger_feed() {
        let mut d = Defragger::default();
        let cases: Vec<(&str, UdpMessage, Option<UdpMessage>)> = vec![
            ("no frag", msg(123, "test", 123, 123, 0, 1, b"hello"), Some(msg(123, "test", 123, 123, 0, 1, b"hello"))),
            ("frag 1 - 1/3", msg(123, "test", 123, 666, 0, 3, b"hello"), None),
            ("frag 1 - 2/3", msg(123, "test", 123, 666, 1, 3, b" shitty "), None),
            (
                "frag 1 - 3/3",
                msg(123, "test", 123, 666, 2, 3, b"world!!"),
                Some(msg(123, "test", 123, 666, 0, 1, b"hello shitty world!!")),
            ),
            ("frag 2 - 1/2", msg(123, "test", 123, 777, 0, 2, b"hello"), None),
            ("frag 3 - 2/2", msg(123, "test", 123, 778, 1, 2, b" moto"), None),
            ("frag 2 - 2/2", msg(123, "test", 123, 777, 1, 2, b" moto"), None),
            (
                "frag 2 - 1/2 re",
                msg(123, "test", 123, 777, 0, 2, b"hello"),
                Some(msg(123, "test", 123, 777, 0, 1, b"hello moto")),
            ),
        ];
        for (name, m, want) in cases {
            let got = d.feed(m);
            match (&got, &want) {
                (None, None) => {}
                (Some(g), Some(w)) => {
                    assert_eq!(g.session_id, w.session_id, "{name}");
                    assert_eq!(g.host, w.host, "{name}");
                    assert_eq!(g.port, w.port, "{name}");
                    assert_eq!(g.msg_id, w.msg_id, "{name}");
                    assert_eq!(g.frag_id, w.frag_id, "{name}");
                    assert_eq!(g.frag_count, w.frag_count, "{name}");
                    assert_eq!(g.data, w.data, "{name}");
                }
                _ => panic!("{name}: got {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn frag_udp_message_encodes_255_fragments_at_the_wire_limit() {
        let header_size = msg(123, "test", 123, 0, 0, 1, b"").header_size();
        let max_size = header_size + 1;
        let payload: Vec<u8> = (0..255u16).map(|i| i as u8).collect();
        let m = msg(123, "test", 123, 42, 0, 1, &payload);
        let fragments = frag_udp_message(&m, max_size).expect("255 fragments fit the wire field");
        assert_eq!(fragments.len(), 255);
        for (index, fragment) in fragments.iter().enumerate() {
            assert_eq!(usize::from(fragment.frag_id), index);
            assert_eq!(fragment.frag_count, 255);
            assert_eq!(fragment.data, vec![payload[index]]);
        }
        let mut defragger = Defragger::default();
        let reassembled: Vec<UdpMessage> = fragments.into_iter().filter_map(|f| defragger.feed(f)).collect();
        assert_eq!(reassembled.len(), 1);
        assert_eq!(reassembled[0].data, payload);
        assert_eq!(reassembled[0].frag_id, 0);
        assert_eq!(reassembled[0].frag_count, 1);
    }

    #[test]
    fn frag_udp_message_rejects_256_fragments_instead_of_wrapping_frag_count() {
        let header_size = msg(123, "test", 123, 0, 0, 1, b"").header_size();
        let max_size = header_size + 1;
        let payload = vec![0xabu8; 256];
        let m = msg(123, "test", 123, 42, 0, 1, &payload);
        let err = frag_udp_message(&m, max_size).expect_err("256 fragments exceed the single-byte wire field");
        assert_eq!(err, FragmentCountOverflow { payload_size: 256, max_payload_size: 1, fragment_count: 256 });
    }
}
