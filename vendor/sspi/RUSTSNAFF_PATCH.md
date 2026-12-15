# RustSnaff changes to sspi 0.24.0

Source: crates.io `sspi` 0.24.0, MIT OR Apache-2.0, upstream
https://github.com/Devolutions/sspi-rs. Original licenses are retained.

* `kerberos::cached_ticket::CachedTicket` and
  `KerberosConfig::cached_tickets` accept explicitly supplied FILE-cache tickets.
  A matching unexpired service ticket proceeds through the normal AP exchange;
  a TGT proceeds through the normal TGS/referral and AP exchanges. The existing
  cryptographic token processing and mutual-authentication checks are reused.
  Cache files are parsed by RustSnaff's bounds-checked readers rather than an OS
  Kerberos library. Cache entries do not disable principal or expiry checks.
* Kerberos TLS channel bindings now encode AD-AUTH-DATA-AP-OPTIONS (143) as the
  four-byte little-endian `0x4000`, nested in AD-IF-RELEVANT (1), as MS-KILE
  3.2.5.8 requires. Upstream emits an unnested two-byte value, which Samba
  rejects. LDAP interoperability covers the corrected form over LDAPS and
  StartTLS with the tested NTLM/Kerberos credentials, including RSA PKINIT.
* `SmartCardType::Software` signs PKINIT requests directly with the supplied
  private key through Rust `picky` cryptography. It does not use the PIV emulator,
  a device, a PIN, PKCS#11, or an OS smartcard API. RSA signing is not restricted
  to the emulator's 2048-bit key size; the EC signing path supports P-256.
  Private keys retain the secret wrapper and software-signer debug output
  does not expose them. RustSnaff imports matching certificate/key pairs from
  PFX files into this mode. The companion `vendor/winscard` manifest selects
  pure Rust compression instead of libz because the upstream `scard` feature
  still includes that crate for its other, unused smartcard implementations.
* PKINIT DH parameters and public values use positive, unsigned DER INTEGER
  encodings. Ephemeral KDC DH keys can omit both `serverDHNonce` and
  `dhKeyExpiration`; in that case key derivation omits both DH nonces. Reused
  keys require those two fields together, a server nonce at least as long as
  the negotiated encryption key, a zero signed KDC nonce, and an unexpired
  key. Ephemeral replies remain bound to the request nonce. The AS-REQ body
  and PKAuthenticator use the same fresh random nonce because Heimdal echoes
  the latter in its encrypted AS-REP; both reply nonce checks remain strict.
* PKINIT CMS decoding accepts issuer/serial and subject-key-identifier signers,
  including Heimdal's explicitly tagged subject-key-identifier encoding. The
  signer is resolved against the certificates in the reply. Exactly one
  signer is required. Verification supports SHA-1, SHA-256, SHA-384, and SHA-512
  digests with supported RSA/ECDSA signature algorithms, checks that the
  signature and digest algorithms agree, verifies the signature and content
  digest, and requires the signed content-type attribute. This replaces use
  of the PKU2U verifier's RSA/SHA-1-only assumptions for PKINIT replies.
* PKINIT KDC verification binds the authenticated signer to the AS-REQ realm,
  independently of the reply's realm. It requires the PKINIT KDC EKU
  (`1.3.6.1.5.2.3.5`), digital-signature permission when KeyUsage is present,
  and either an `id-pkinit-san` principal `krbtgt/REALM@REALM` or an exact
  DNS-domain SAN match for the requested realm. DNS comparison is case
  insensitive; Kerberos principal comparison is case sensitive. Wildcards,
  hostname suffix guesses, and serverAuth-only certificates are not accepted
  as substitutes. RustSnaff sets `enforce_kdc_ca_cert`, requiring a chain to
  its explicit PKINIT CA or the system trust store. The vendored SSP's generic
  configuration default is unchanged, so other callers must enable that policy.
* KDC chain verification checks signatures and validity, intermediate CA and
  keyCertSign permissions, path-length limits, and intermediate EKU restrictions.
  Duplicate extensions, unsupported critical extensions, and unsupported name
  or policy constraints fail closed. Certificate signature-algorithm fields
  must agree, and authenticated TBS DER must survive parsing unchanged so a
  malformed constraint cannot silently disappear. Certificate count, chain
  depth, and issuer-search work are bounded. Configured trust anchors are
  trusted as anchors rather than treated as constrained intermediates. This
  verifier does not perform CRL/OCSP revocation checking.
* Kerberos contexts requesting replay or sequence detection now retain an
  inbound sequence counter initialized from the authenticated AP-REP or
  initiator authenticator. Both sealed and integrity-only WRAP tokens must
  carry the next sequence number; replays, reordering, and counter exhaustion
  are rejected. The counter advances only after successful verification and
  delivery of the plaintext. Sealed WRAP processing also checks the encrypted
  copy of the header against the outer header and handles the declared
  rotation safely. A verified establishment MIC consumes the sequence when
  it matches; Windows' establishment-MIC sequence-zero convention does not
  reset the receive counter or relax subsequent WRAP checks.

Regression coverage includes DH DER and nonce rules, native RSA/P-256 signing,
a public Heimdal SHA-512/SKI CMS reply with tampering checks, KDC realm and
certificate constraints, and WRAP replay/reordering/tampering. Live Samba tests
exercise RSA-2048 PFX authentication over SMB and all three LDAP transports,
including rejection of an unrelated KDC CA. P-256 import, signing, and ECDH
have unit coverage; live P-256 PKINIT interoperability is unverified because
both MIT and Rust clients were rejected by the disposable Samba fixture.
See `docs/VALIDATION.md` at the repository root for platform run records.

Portable cache support is deliberately FILE v3/v4 with AES128/AES256 session
keys. KCM, KEYRING, macOS API caches, Windows LSA tokens, and hardware smartcard
middleware are not emulated by this adapter; exported FILE caches, keytabs,
or explicit credentials are required for those environments.
