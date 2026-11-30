# Changelog

## Unreleased

- SSH identity layer: parse Ed25519 and Ed25519-SK public keys, `SHA256:`
  fingerprints, SSHSIG encode/verify, and an `ssh-agent` client that signs.
  Principals are Ed25519 only: one signature scheme keeps the transcript format
  and its verification small, and avoids an RSA dependency. Signatures are made
  through the agent so private keys never enter tincan and security keys work.
  Verified against OpenSSH's own SSHSIG vectors and byte-for-byte against
  `ssh-keygen -Y sign`.
- `tincan keys` lists the agent keys usable as an identity.
