# Third-party source and licenses

## Snaffler / SnaffRules

The behavioral reference and embedded rule corpus are from
[SnaffCon/Snaffler](https://github.com/SnaffCon/Snaffler/tree/50ed78372b2cdf6df5a61cfdf6fd49c0d575331f),
commit `50ed78372b2cdf6df5a61cfdf6fd49c0d575331f`. Original authors include
Mike Loss (`l0ss`), `Sh3r4`, and contributors. GPL version 3 text is retained in
[LICENSE](LICENSE) and [rules/LICENSE](rules/LICENSE). All 86 default TOML files
are copied without modification; Rust source implements the port and documented
bug fixes independently against the upstream behavior.

## Vendored protocol libraries

These are source copies of published crate versions with local integration
patches. They remain under their original licenses. Upstream Git revisions below
come from the published crates' `.cargo_vcs_info.json` metadata.

| Directory | Upstream and version | Source revision | License |
| --- | --- | --- | --- |
| `vendor/smb` | [smb-rs / smb 0.13.0](https://github.com/afiffon/smb-rs) | `7fc4051e2b1c63195b496f057840bb4b2e70173e` | [MIT](vendor/smb/LICENSE.md), copyright 2025 AVIV N |
| `vendor/sspi` | [Devolutions sspi-rs 0.24.0](https://github.com/Devolutions/sspi-rs) | `53467dabcd4ceba12a6fa41904de8718cb9259f7` | [MIT](vendor/sspi/LICENSE-MIT) OR [Apache-2.0](vendor/sspi/LICENSE-APACHE) |
| `vendor/ldap3` | [ldap3 0.12.1](https://github.com/inejge/ldap3) | `1107b192bb12783d8727025a77aeec079612afad` | [MIT](vendor/ldap3/LICENSE-MIT) OR [Apache-2.0](vendor/ldap3/LICENSE-APACHE) |
| `vendor/winscard` | [Devolutions winscard 0.5.0](https://github.com/Devolutions/sspi-rs/tree/53467dabcd4ceba12a6fa41904de8718cb9259f7/crates/winscard) | `53467dabcd4ceba12a6fa41904de8718cb9259f7` | [MIT](vendor/winscard/LICENSE-MIT) OR [Apache-2.0](vendor/winscard/LICENSE-APACHE) |
| `vendor/p12-keystore` | [p12-keystore 0.4.3](https://github.com/ancwrd1/p12-keystore) | `3375654c788196b8f8ede78d857e4ede034fe8e0` | MIT OR [Apache-2.0](vendor/p12-keystore/LICENSE-APACHE); see [license provenance](vendor/p12-keystore/LICENSE-NOTICE.md) |

The SMB crate archive omitted its repository-level license file.
`vendor/smb/LICENSE.md` was therefore copied from the exact upstream Git
revision listed above, preserving its text and copyright notice.

Local protocol changes make explicit credentials and KDC selection available to
SMB, support portable ticket-cache credentials in SSPI, add a generic SASL
exchange/security layer to LDAP, and select an explicit RustCrypto TLS provider.
The winscard package supplies the software credential container used by PKINIT;
its compression dependency is configured to use the Rust miniz implementation.
The p12-keystore patch adds guarded decoding with per-KDF work accounting and
cancellation while preserving its existing API. Its upstream README and package
metadata declare MIT/Apache-2.0 but include no separate license files; this tree
includes the standard Apache-2.0 text for that license option.
They are application patches, not claims that upstream projects support every
new integration. The LDAP changes are summarized in
[vendor/ldap3/RUSTSNAFF_PATCH.md](vendor/ldap3/RUSTSNAFF_PATCH.md).

## Registry dependencies

Other dependencies are fetched by Cargo and pinned by `Cargo.lock`, including
Tokio, serde, clap, RustCrypto algorithms, rustls, rustls-rustcrypto, picky-krb,
and their transitive dependencies. Their package metadata and
distributed license texts govern their use. The native protocol/TLS build avoids
system SMB/GSSAPI/OpenSSL implementations; optional packages appearing in a lock
file do not by themselves establish which code is linked.

Use `cargo metadata --format-version 1` and `cargo tree -e normal,build` against
the selected target/features to inspect the resolved dependency graph. Packaging
a binary requires retaining the applicable third-party notices, not merely this
summary. Patched path dependencies currently require distributing the complete
repository for path/Git consumers; the root package is not ready for a standalone
crates.io publication.
