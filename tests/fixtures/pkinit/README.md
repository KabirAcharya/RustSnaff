# Public PKINIT parsing fixtures

`rsa2048.pfx` and `p256.pfx` are synthetic self-signed identities generated only
for RustSnaff's native PKCS#12 import tests. Both use the public password
`pkinit-fixture`. They are not trusted or registered by any external service.

They were created using OpenSSL `req -x509` with RSA 2048 and EC prime256v1,
followed by `pkcs12 -export`. OpenSSL is not used to read them, and is not a
runtime or build dependency. Real PKINIT interoperability uses independently
provisioned disposable identities in `test-support/samba`, not these files.
