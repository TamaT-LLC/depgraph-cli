# Rust standard library source packaging inputs

`COPYRIGHT` and `LICENSE-MIT` are copied byte-for-byte from the Rust repository
at commit `4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25`, the source commit for Rust
`1.101.0`. The packaged data tree combines these notices, the repository's
standard Apache-2.0 license text, and the `library/` directory from the pinned
rustup `rust-src` component.

The package task verifies the exact toolchain release and commit before copying
the source tree, then requires the normalized component digest
`b784c134147f148c68e582dbbca276b06abac01c8c507ec0392064222d6d6134`
before writing the manifest or SBOM. It never downloads source during packaging
and never falls back to a project or system `rust-src`.
