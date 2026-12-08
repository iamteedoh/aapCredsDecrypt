# Security Policy

## Reporting a vulnerability

**Do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.**

Use GitHub's private vulnerability reporting instead:

1. Open the repository's **Security** tab or go directly to
   [Report a vulnerability](https://github.com/iamteedoh/aapCredsDecrypt/security/advisories/new).
2. Provide the details requested below.

If private reporting is unavailable, contact the maintainer through the
[iamteedoh GitHub profile](https://github.com/iamteedoh).

## Triage expectations

This is a solo-maintained open-source project handled on a **best-effort**
basis. Valid security reports are prioritized as time permits. There is no paid
bug bounty program.

## What to include

- A clear description of the vulnerability and its potential impact
- Reproduction steps or a minimal proof of concept
- The affected release tag, commit SHA, OS/platform, and component
- A suggested remediation, if known

Never include live bearer tokens, passwords, SSH keys, kubeconfigs, private
hostnames, or unredacted personal data in a report.

## Security-sensitive areas

aapCredsDecrypt decrypts and exports AWX/AAP credential secrets, so the most
sensitive surfaces are:

- Decryption of secret fields and the resulting plaintext credential JSON
- Storage, transfer, and cleanup of exported credential files
- Ansible Vault password files and vault encrypt/decrypt handling in the
  import playbooks
- `awx-manage shell_plus` command construction that interpolates credential,
  organization, and role names (injection risk)
- Re-establishment of user, team, and job template access on import

## Handling exported credentials

Exports contain decrypted secrets in cleartext. Treat every export file as a
live secret: keep it off shared storage, encrypt it at rest, and delete it as
soon as the migration is complete.

## Supported versions

Security fixes land on `main` and ship in the next tagged release. Please test
against the latest release or `main` before reporting a vulnerability.
