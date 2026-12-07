# AdvisoryCheck

A GenLayer Intelligent Contract (GenVM v0.4) that answers one question for a dependency: **is the version I run inside the affected range of this security advisory?**

Register a package, the version you run and the public URL of an advisory (for example the OSV record `https://api.osv.dev/v1/vulns/GHSA-m2qf-hxjv-5gpq`). Anyone can then ask validators to read the advisory with `check`. The model only **extracts** the affected ranges (`introduced` / `fixed`). Whether your version falls inside them is decided by **plain code** in the contract.

## Why it is safe to build on
- **The model cannot invent versions.** Every version number it returns must appear on the page as its own number (`2.2.5` is not accepted from `12.2.5` or `2.2.50`), the package name must appear on the page, and the quote must appear on the page. Otherwise the result is `UNKNOWN`.
- **The verdict is not a model opinion.** `AFFECTED` / `NOT_AFFECTED` comes from comparing numbers in code (`2.10.0` is newer than `2.9.0`). Versions are plain dotted numbers only; anything with letters (`2.0.0rc1`) is refused.
- **"No fix yet" needs the page to say so.** `fixed: NONE` is only accepted if the page contains wording such as "no fix" or "unpatched".
- **UNKNOWN is never safe.** `is_safe` is true only for `NOT_AFFECTED`; `NOT_CHECKED` and `UNKNOWN` are both false.
- Untrusted page text and package names are fenced inside the prompt so they cannot add instructions. Only public https URLs are accepted. Limits: 10 entries per wallet, last 10 results kept, first 12,000 characters of a page read, at most 4 ranges.

## Methods
Write: `register(package, version, url)`, `check(entry_id)`

Read: `get_entry`, `get_verdict`, `is_affected`, `is_safe`, `get_entries_by_owner`, `get_recent`

Other contracts can call `is_safe` as a release gate, for example a registry that only lists packages whose pinned version is confirmed outside a known advisory.

## What it does not do
"Safe" means safe against **that one advisory** only. It does not look for other vulnerabilities, does not read a project's whole dependency tree, and does not understand pre-release or non-numeric version schemes. It runs on GenLayer Studio, not mainnet.

## Tests
`python -m pytest tests -q` runs 22 local tests with a stand-in for the `genlayer` module. They check the contract's own rules (grounding checks, version maths, limits), not the validators. The safety checks were also verified by deliberately breaking each one and confirming a test fails.

## Deploy
Open GenLayer Studio, paste `advisorycheck.py`, deploy with no arguments, then call `register` and `check`.
