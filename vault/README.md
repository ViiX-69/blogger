# Encrypted source vault

All project source files are stored encrypted in `source.enc`, and mutable
state (`state/*.json`) in `state.enc`.

- Algorithm: PyNaCl `SecretBox` (XSalsa20-Poly1305, 256-bit key), over a
  deterministic gzip-compressed tar archive with SHA-256 manifest.
- Key: 32 random bytes, base64-encoded. It is **never** committed here.
  CI reads it from the `SOURCE_DECRYPT_KEY` repository secret; locally it is
  stored outside this repository.
- Public files are only the minimal bootstrap needed for GitHub Actions:
  `.github/workflows/*.yml`, `.github/actions/restore-source/action.yml`,
  `tools/vault.py`, `.gitignore`, and this note.

Restore on a local machine (requires `pynacl`):

```bash
set SOURCE_DECRYPT_KEY=<your key>
python tools/vault.py decrypt --root .
```
