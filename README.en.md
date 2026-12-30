# apihunter

[Русский](README.md) · **English**

apihunter is a Python CLI for reviewing REST APIs during an authorized application security assessment. It collects OpenAPI and HTTP observations and puts them in a report for a reviewer to verify.

**Published release:** [v1.2.1](https://github.com/bess1lie/apihunter/releases/tag/v1.2.1) · Python 3.11+ · [MIT](LICENSE)

## What a review produces

- A record of OpenAPI and HTTP observations, with confidence and evidence where available.
- Local SQLite history and reports in HTML, Markdown and SARIF.
- A distinction between observed configuration and findings inferred by heuristics.

For example, a report can record that a response contains a `Server` header. That observation alone says nothing about whether the server is vulnerable. See the [illustrated HTML report](docs/screenshots/report-html.svg) and the [check reference](docs/checks.md).

## Quick start

The published package is [apihunter-bess1lie on PyPI](https://pypi.org/project/apihunter-bess1lie/). The CLI is named `apihunter`.

```sh
pipx install apihunter-bess1lie
```

## Authorization and limits

Use the tool on systems you own or have explicit permission from the owner to assess. Review the [scope policy](docs/scope.md) before use. Treat heuristic findings as review leads. The report covers only the checks and responses observed, and low-confidence findings need independent confirmation.

[Changelog](CHANGELOG.md) · [CI workflow](.github/workflows/ci.yml) · [Security policy](SECURITY.md)
