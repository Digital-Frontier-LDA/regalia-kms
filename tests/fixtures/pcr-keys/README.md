# PCR public-key fixtures

`system-1.pub` through `system-3.pub` are fixed public RSA test keys in PEM encoding.
[`make-pcr-key-policy-v1.py`](../../vectors/make-pcr-key-policy-v1.py) consumes them to build
the shared TPM Name, fingerprint, and policy vectors. Generation of those vectors uses
the public keys alone.
