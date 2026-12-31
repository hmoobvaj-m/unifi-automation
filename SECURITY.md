# Security Policy

## Reporting Vulnerabilities

Please report suspected security vulnerabilities through
GitHub private vulnerability reporting when available.

Do not disclose credentials, controller addresses, network
inventories, or sensitive configuration in public issues.

## Sensitive Information

The following information must remain outside version control.

- API keys and authentication credentials
- Controller addresses and identifiers
- Production firewall configurations
- Real network inventories and topology
- Private certificates and cryptographic keys
- Controller backups and configuration exports
- Deployment plans containing infrastructure information

## Development Requirements

- Use synthetic data in examples and test fixtures.
- Keep TLS certificate verification enabled by default.
- Avoid logging authentication headers and credentials.
- Use least-privilege controller access.
- Keep deployment operations disabled by default.
- Validate configuration before deployment.
- Make live integration tests explicitly opt-in.

## Accidental Disclosure

If credentials are accidentally committed, revoke or rotate
them immediately and review the repository history for
additional exposure.
