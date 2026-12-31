# Development and privacy

Use Python 3.12 and run `uv sync --locked`. On x86-64 Linux or WSL, run
`bash scripts/install-gitleaks.sh` to install the pinned release into
`~/.local/bin`. Put that directory on PATH. The installer replaces an existing
binary there. Other platforms can install Gitleaks 8.28.0 separately.

After reviewing the hook, run `git config --local core.hooksPath .githooks`
if this checkout has no other hook manager. This setting is per clone.
The hook scans staged changes with Gitleaks and runs the security tests.
Use `git diff --cached --stat` and review your changes locally before pushing.
Never include real controller data in issues, pull requests or test fixtures.

## Local checks

```bash
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pyright
uv run --locked pytest -q -m "not integration"
gitleaks git --redact --no-banner --log-opts="--all" .
```

The privacy tests inspect the Git index. Stage intentional template changes
before testing. The initial examples are deliberately empty. When schemas
are implemented, update their expected synthetic values in the same review.
A hook can be skipped. CI runs after a push, so review before publishing.
If a real credential was published, revoke it immediately.

## Repository administration

After the first merge, wait for Python quality and Secret scan on main.
The owner can run `bash scripts/protect-main.sh` once with GitHub CLI admin
access. It targets the original public repository ID only and stops if
main already has protection. It enables secret scanning, push protection,
and vulnerability alerts. All changes to main, including the owner's, must
go through a current PR with both checks passing. A solo maintainer can
merge without a second reviewer. Review the printed settings.

Dependabot checks uv and Actions weekly. Review updates to action hashes,
the uv version and installer checksums. Keep controller credentials out of CI.
