# Python tests

Offline tests for configuration, scripts and the verifier (no network, no real keyboxes; verifier tests generate synthetic certificates with `openssl`):

```bash
python3 -m unittest discover -s tests -v
```

Do not add real keyboxes/private keys as fixtures here. For verifier tests, generate synthetic certificates in a temp directory at test time (software/expired/revoked cases) or point to files in a gitignored local directory.
