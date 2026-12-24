//! What a webhook receiver parses before it trusts the sender: signature, timestamp, challenge.
#![no_main]

use libfuzzer_sys::fuzz_target;
use openadr::webhook::{Signature, echo_challenge, parse_timestamp};

fuzz_target!(|text: &str| {
    let _ = Signature::parse(text);
    let _ = parse_timestamp(text);
    let _ = echo_challenge(text);
});
