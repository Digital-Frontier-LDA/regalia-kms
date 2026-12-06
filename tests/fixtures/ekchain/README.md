# EK chain fixtures

The seven `.crt` files are synthetic public X.509 test certificates in PEM encoding.
[`make-synthetic.sh`](make-synthetic.sh) produces them with OpenSSL using throwaway signing
keys kept in its temporary directory.

`swtpm-ek-rsa-spki.pub` is the PEM-encoded SubjectPublicKeyInfo of a test software TPM's
default-template RSA endorsement key. `swtpm-ek-rsa.pub` is its TPM public-area encoding.
The generator uses the former as the leaf certificate's public key and the tests use the
latter to check its TPM Name.

The files under `infineon/` are public DER manufacturing CA certificates used to test
chain validation across certificate reissuance.
