# Python tests

Offline sanity tests for configuration and scripts (no network, no real keyboxes):

```bash
python3 -m unittest discover -s tests -v
```

Do not add real keyboxes/private keys as fixtures here. For verifier tests, generate synthetic certificates in a temp directory at test time (software/expired/revoked cases) or point to files in a gitignored local directory.
