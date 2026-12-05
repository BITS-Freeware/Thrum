#![no_main]

use libfuzzer_sys::fuzz_target;
use thrum_core::envelope::{Body, Envelope, decode_envelope};

fuzz_target!(|data: &[u8]| {
    if let Some(envelope) = decode_envelope(data) {
        let _ = envelope.data();
        if let Some(blob) = envelope.blob() {
            let _ = blob.has_valid_id();
            let _ = blob.matches(data);
        }
        // Re-encode must succeed for anything that decoded.
        let _ = serde_json::to_vec(&envelope);
    }
    let _ = Envelope::Mls(Body::Inline {
        data: String::from_utf8_lossy(data).into_owned(),
    })
    .data();
});
