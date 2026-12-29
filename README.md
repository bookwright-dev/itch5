# itch5

Zero-dependency, zero-copy Rust reader for **Nasdaq TotalView-ITCH 5.0** binary messages.

itch5 is the open-source (MIT) wire parser powering [Bookwright](https://bookwright.plainrails.cloud/), an offline L3 execution-forensics and ground-truth provenance engine.

## Features

- **Zero dependencies & zero-copy:** Borrows directly from memory-mapped or buffered byte slices with no heap allocations during parsing.
- **Complete message coverage:** All 23 Nasdaq TotalView-ITCH 5.0 message types (Body enum).
- **Framing & multi-threaded resynchronization:** Binary length-prefixed framing (FileIter, FrameOffsets) with sync_point() verifying consecutive message chains for parallel file sharding.
- **Fuzzed & hardened:** Rejects truncated or malformed frames cleanly (Error) without panicking on arbitrary bytes.

## Quick Example

`ust
use itch5::{Body, FileIter};

fn count_adds(data: &[u8]) -> usize {
    let mut adds = 0;
    for raw in FileIter::new(data).flatten() {
        if let Body::AddOrder(_add) = raw.body() {
            adds += 1;
        }
    }
    adds
}
`

*(Inspect src/lib.rs for the full public API and unit tests.)*

## Test

`ash
cargo test --release
cargo clippy --all-targets -- -D warnings
`

## Licence

MIT — see [LICENSE](LICENSE).

Not affiliated with Nasdaq, Inc.
