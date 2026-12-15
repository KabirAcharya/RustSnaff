`heimdal-pkinit.der` is a public CMS SignedData reply captured from the
disposable Samba/Heimdal KDC created by RustSnaff's `test-support/samba` lab.
It contains a synthetic KDC certificate, an ephemeral DH public value, and
the KDC's public signature. It contains no private key, password, or ticket.

The fixture exercises Heimdal's explicitly tagged subject-key-identifier
signer, SHA-512/RSA signature, and ephemeral DH reply without serverDHNonce.
Unit tests validate its CMS signature independently of certificate time.
