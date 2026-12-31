# UniFi Automation

A Python framework for declarative firewall policy management
and network automation in UniFi Network environments.

The project aims to bring infrastructure-as-code practices to
UniFi firewall administration through policy definitions,
validation, configuration comparison, and controlled deployment.

## Project Status

Early development. Controller integration and firewall deployment
are not yet implemented.

## Planned Features

- UniFi Network API integration
- Firewall zone and network inventory
- Configuration backup and export
- Declarative YAML firewall policies
- Reusable policy templates
- Policy validation and conflict detection
- Desired-state comparison
- Dry-run deployment planning
- Controlled deployment and recovery

## Requirements

- Python 3.12 or later
- uv
- Git

## Development Setup

Clone the repository and install the dependencies.

```bash
git clone https://github.com/hmoobvaj-m/unifi-automation.git
cd unifi-automation
uv sync
```

Create a local environment file.

```bash
(
    umask 077
    test -e .env || cp .env.example .env
)
```

Initialize a private configuration directory on first setup.

```bash
(
    umask 077
    if [ ! -e config ]; then
        cp -R examples config
    fi
)
```

## Repository Structure

| Directory | Purpose |
|---|---|
| src/unifi_firewall/ | Application source code |
| examples/ | Public configuration examples |
| config/ | Private local configuration |
| tests/ | Automated tests |
| docs/ | Project documentation |
| backups/ | Local controller backups |

## Development Checks

```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```

## Security

Keep controller credentials, network inventories, firewall
exports, deployment plans, and infrastructure configuration
outside version control.

All examples and test fixtures must use synthetic data.

See [Security Policy](SECURITY.md) for additional guidance.
