//! The MQTT 3.1.1 decoder: bytes from a broker.
#![no_main]

use libfuzzer_sys::fuzz_target;
use openadr::mqtt::codec::{Packet, decode, encode_publish};

fuzz_target!(|data: &[u8]| {
    let Ok(Some((packet, used))) = decode(data) else {
        return;
    };
    assert!((2..=data.len()).contains(&used), "consumed {used} bytes");
    if let Some(Packet::Publish(publish)) = packet {
        let bytes = encode_publish(&publish);
        assert_eq!(
            decode(&bytes),
            Ok(Some((Some(Packet::Publish(publish)), bytes.len())))
        );
    }
});
