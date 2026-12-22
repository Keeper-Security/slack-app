# Changelog

All notable changes to the Keeper Slack app are documented in this file.

## [2.1.0] - 2026-12-22

### Added

- Federated (OIDC) support for Kubernetes deployments.

### Changed

- The image is based on Python 3.14 (`python:3.14-slim`) and no longer includes `gcc`.

### Security

- The container runs as the numeric non-root user `1000:1000`.
- Improved log handling: Commander command lines and record titles are no longer written to logs.
- All Python dependencies are pinned, including `keeper-secrets-manager-core` 18.0.0, `cryptography` 51.0.1,
  `urllib3` 2.8.1 and PyYAML 6.0.5 with their security fixes.
- The publish workflow pins its actions to commit SHAs and limits the `GITHUB_TOKEN` to read access.

[2.1.0]: https://github.com/Keeper-Security/slack-app/releases/tag/v2.1.0
