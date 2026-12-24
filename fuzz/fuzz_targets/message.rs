//! Every message of the OpenAPI document. The first byte picks the schema, the rest is the body.
#![no_main]

use libfuzzer_sys::{Corpus, fuzz_target};
use openadr_fuzz::MESSAGES;

fuzz_target!(|data: &[u8]| -> Corpus {
    let Some((pick, body)) = data.split_first() else {
        return Corpus::Reject;
    };
    let (_, check) = MESSAGES[usize::from(*pick) % MESSAGES.len()];
    check(body);
    Corpus::Keep
});
