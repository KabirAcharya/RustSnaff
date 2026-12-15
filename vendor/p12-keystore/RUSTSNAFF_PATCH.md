# RustSnaff decoding controls

Upstream: `p12-keystore` 0.4.3, https://github.com/ancwrd1/p12-keystore,
commit `3375654c788196b8f8ede78d857e4ede034fe8e0`. The published crate is
dual licensed MIT/Apache-2.0, as retained in Cargo.toml and README.md.

This patch adds `DecodeControl` and
`Pkcs12Archive::from_pkcs12_with_control` without changing existing public
API signatures. A caller can enforce a shared work budget and cancellation
across password attempts. The callback runs between containers and bags,
before every MAC/PBKDF2 derivation, and separately before both PBES1 key and
IV derivations. Encrypted inner/shrouded/secret key bags use the same control.
`Error::DecodeAborted` propagates without password fallback or being swallowed
by optional secret-bag parsing.

`check(0)` is a cancellation/deadline checkpoint. Positive work conservatively
accounts for iterations, output blocks, and salt/password input blocks;
`u64::MAX` denotes the unsupported scrypt cost model. The RustSnaff inspection
caller enforces a maximum of 32,768 units per KDF and 262,144 units per file,
including all password attempts and PEM blocks. Each primitive remains
synchronous; controls bound that primitive and stop subsequent work rather
than interrupting an in-progress hash iteration.
