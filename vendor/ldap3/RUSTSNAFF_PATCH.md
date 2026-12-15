# RustSnaff LDAP adapter

Based on ldap3 0.12.1 (MIT OR Apache-2.0); upstream licenses are preserved.

The local patch adds:

- `Ldap::sasl_bind_step` for an application-managed SASL token exchange.
- `Ldap::has_tls` and `Ldap::set_sasl_layer`, plus a `SaslLayer` trait, allowing native Rust SSPI contexts instead of system GSSAPI.
- A security-layer codec that retains partial four-byte frame headers, LDAP messages spanning frames, multiple LDAP messages in a frame, and subsequent frames. Wrapped frames and buffered plaintext have a 16 MiB limit.
- Application of explicit `set_no_tls_verify` to a caller-supplied TLS configuration as well as the upstream default configuration. Verification remains enabled by default.

RustSnaff supplies a per-connection RustCrypto `ClientConfig`; it never uses ldap3's global-provider fallback. It does not enable ldap3's `gssapi`, `ntlm`, native TLS, ring, or AWS-LC features.

Run the isolated codec regressions with:

```sh
cargo test --manifest-path vendor/ldap3/Cargo.toml --no-default-features --lib native_sasl_tests
```

The application integration suite in `tests/network_live.rs` additionally exercises native NTLM and Kerberos over sealed LDAP, StartTLS and LDAPS with TLS channel binding against a disposable Samba AD DC.
