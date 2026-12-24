# Public test fixtures

These synthetic Ed25519 keys and self-signed certificates were generated for
RustSnaff tests with OpenSSL 4.1.1. They are public test data, not credentials for
any service. Tests read them with the native Rust implementation; OpenSSL is
not a build or runtime requirement.

- `private.pem`: unencrypted PKCS#8 Ed25519 key.
- `public.pem`, `public.der`: corresponding self-signed certificate with CA,
  client-authentication, and `fixture.invalid` SAN extensions.
- `password.pfx`: modern PKCS#12, password `password`.
- `many-rounds.pfx`: `password.pfx` with its integrity check (MAC) recomputed at
  100,000 rounds, as older Java keytools write it.
- `legacy.pfx`: legacy RC2/3DES PKCS#12, password `password`.
- `blank.pfx`: PKCS#12 with an empty password.
- `public-only.pfx`: certificate-only PKCS#12 with an empty password.
- `encrypted.pem`: encrypted PKCS#8, password `password`.

Generation commands (run from the repository root):

```sh
openssl req -x509 -newkey ed25519 -keyout tests/fixtures/certificates/private.pem -out tests/fixtures/certificates/public.pem -nodes -days 3650 -subj /CN=RustSnaff-Test-Fixture -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,digitalSignature,keyCertSign -addext extendedKeyUsage=clientAuth -addext subjectAltName=DNS:fixture.invalid
openssl pkcs12 -export -inkey tests/fixtures/certificates/private.pem -in tests/fixtures/certificates/public.pem -out tests/fixtures/certificates/password.pfx -passout pass:password
openssl pkcs12 -export -legacy -inkey tests/fixtures/certificates/private.pem -in tests/fixtures/certificates/public.pem -out tests/fixtures/certificates/legacy.pfx -passout pass:password
openssl pkcs12 -export -inkey tests/fixtures/certificates/private.pem -in tests/fixtures/certificates/public.pem -out tests/fixtures/certificates/blank.pfx -passout pass:
openssl pkcs12 -export -nokeys -in tests/fixtures/certificates/public.pem -out tests/fixtures/certificates/public-only.pfx -passout pass:
openssl pkcs8 -topk8 -in tests/fixtures/certificates/private.pem -out tests/fixtures/certificates/encrypted.pem -passout pass:password
openssl x509 -in tests/fixtures/certificates/public.pem -outform DER -out tests/fixtures/certificates/public.der
```
