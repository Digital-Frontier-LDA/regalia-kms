# Shared test vectors

`anchor-policy-ksys.pub` is the PEM-encoded RSA-2048 public half of a one-off OpenSSL
test key. [`make-anchor-policy-v1.py`](make-anchor-policy-v1.py) reads it when producing
the anchor-policy vectors. The fixture contains one public-key block.
