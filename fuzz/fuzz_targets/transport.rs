#![no_main]

use libfuzzer_sys::fuzz_target;
use quic::Transport;

fuzz_target!(|data: &[u8]| {
    let _ = Transport::parse(data);
});
