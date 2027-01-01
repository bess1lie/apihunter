# apihunter

[Русский](README.md) · **English**

apihunter is a Python CLI for reviewing REST APIs during an authorized application security assessment. It collects OpenAPI and HTTP observations and puts them in a report for a reviewer to verify.

**2.0.0 source on main** · Latest published release [v1.2.1](https://github.com/bess1lie/apihunter/releases/tag/v1.2.1) · Python 3.11+ · [MIT](LICENSE)

## What a review produces

- A record of OpenAPI and HTTP observations, with confidence and evidence where available.
- Local SQLite history and reports in HTML, Markdown and SARIF.
- A distinction between observed configuration and findings inferred by heuristics.

For example, a report can record that a response contains a `Server` header. That observation alone says nothing about whether the server is vulnerable. See the [illustrated HTML report](docs/screenshots/report-html.svg) and the [check reference](docs/checks.md).

## APIHunter 2.0 local viewer

Open [offline.html](apihunter/report/offline.html) from disk in a browser. Select `GET /books` in the demo to inspect three parameter changes. Select a source in the operation details to review the fields in that snapshot.

Use Import to open two OpenAPI 3.0 or 3.1 JSON files and a SARIF 2.1.0 report. Change the selection under Documents. Comparison covers paths, methods, parameters and response codes. Bodies and nested schemas are outside its scope. The Observations tab shows confidence as reported in SARIF.

Imported paths and parameter names use aliases. Original messages and evidence text stay in the source files. JSON export and printing include all rows of the selected documents. Disable browser headers and footers when printing to PDF to omit the local path. Reloading clears the session.

The wheel and source archive built from main include `apihunter/report/offline.html`. Locate the installed file with the command below and open it in a browser.

```sh
python -c 'from importlib.resources import files; print(files("apihunter") / "report" / "offline.html")'
```

## Quick start

The published package is [apihunter-bess1lie on PyPI](https://pypi.org/project/apihunter-bess1lie/). The CLI is named `apihunter`.

```sh
pipx install apihunter-bess1lie
```

## Authorization and limits

Use the tool on systems you own or have explicit permission from the owner to assess. Review the [scope policy](docs/scope.md) before use. Treat heuristic findings as review leads. The report covers only the checks and responses observed, and low-confidence findings need independent confirmation.

[Changelog](CHANGELOG.md) · [CI workflow](.github/workflows/ci.yml) · [Security policy](SECURITY.md)
