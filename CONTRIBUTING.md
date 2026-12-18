# Contributing to AIWAF PHP

Thank you for contributing to AIWAF PHP (`aayushgauba/aiwaf`).

## Licensing

New contributions to ELv2-covered code are submitted under the Elastic License 2.0 in `LICENSE` unless another applicable license is explicitly documented and accepted. Contributors retain their copyrights; submission is not a copyright assignment. Identify third-party material and preserve its license and attribution. Historical MIT contributions and the IPinfo Lite database retain the terms in `NOTICE`. Release artifacts must include `LICENSE`, `NOTICE`, and `licenses/`. Do not replace previously published MIT artifacts with differently licensed copies at the same version.

## Repository layout

- `src/`: PHP package source (`AIWAF\` PSR-4 root), including `src/Core/`, `src/Attributes/`, `src/Adapters/`, `src/Frameworks/`, and `src/RateLimit/`
- `bin/`: CLI tools (`bin/aiwaf`, `bin/aiwaf-detect`)
- `resources/`: Default bundled Isolation Forest model, feature schema templates, and runtime directories
- `tests/`: PHPUnit test suites and shared JSON fixture corpora (`tests/fixtures/`)
- `examples/`: Focused framework and Docker Compose sandbox setups (`examples/sandbox/`)
- `tools/`: Full verification scripts (`cover-everything.php`, `test-adapters-matrix.php`, `validate-all.php`)

## PHP development

Install dependencies and run the test suite from the repository root:

```bash
composer install
AIWAF_TEST_HTTP=1 ./vendor/bin/phpunit --colors=never --do-not-cache-result
```

Package metadata and Composer scripts live in `composer.json`. Keep `composer.json` autoloading, binaries, and license fields synchronized when changing dependencies, CLI tools, or framework service providers.

### Verification commands

- Run the unit and local HTTP adapter suite:

```bash
AIWAF_TEST_HTTP=1 ./vendor/bin/phpunit
```

- Run the live Redis, MariaDB, and APCu adapter matrix in Docker:

```bash
composer run test-adapters-matrix
```

- Run the full end-to-end Docker sandbox verification (PHPUnit + OWASP Juice Shop with Laravel, Symfony, and WordPress containers):

```bash
composer run cover-everything
```

- Run the combined validation pipeline:

```bash
composer run validate-all
```

### Code and test conventions

- Maintain PHP `>= 8.3` compatibility across `src/`, `bin/`, and `tests/`.
- Keep unit tests focused and isolated (prefer `AIWAF_STORAGE_BACKEND=memory` or temp directories cleaned up in `tearDown()` rather than mutating tracked files in `resources/`).
- Check syntax of CLI executables (`php -l bin/aiwaf bin/aiwaf-detect`) and verify Composer metadata (`composer validate --no-check-publish`) before opening a pull request.
- Test modules mirror production features across core components, shared corpus fixtures (`tests/fixtures/`), HTTP framework adapters (`TestHttpAdapterParity.php`), CLI tooling (`TestCliAndHelpersParity.php`), and end-to-end runtime lifecycles (`TestRuntimeIntegrationParity.php`).

## Releases

- Release versions and Git tags must match `CHANGELOG.md` and `composer.json`.
- Never republish or replace an existing MIT-licensed version tag with Elastic License 2.0 contents; increment to a new version for ELv2 releases.
- Preserve `LICENSE`, `NOTICE`, and `licenses/` in published release archives.
