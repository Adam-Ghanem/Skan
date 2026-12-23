# Security Policy

## Authorized use

Skan is a network reconnaissance tool. Use it only on systems and networks you own or are explicitly authorized to assess. The automated privileged validation job is restricted to a temporary isolated network namespace and documentation-only addresses.

## Reporting a vulnerability

Report vulnerabilities in Skan privately. If GitHub's private vulnerability reporting is available, use the repository's Security tab; otherwise contact the maintainer privately to agree on a reporting channel. Do not publish exploitable details in public issues or pull requests.

Include the affected release or commit, platform, expected and observed behavior, impact, and sanitized logs from an isolated or authorized environment. Do not include credentials, access tokens, third-party scan results, customer data, or unrelated personal information. Coordinate disclosure with the maintainer.

## Supported version

Security fixes currently target the latest commit on `main`. Published tags are snapshots; they are not a promise of ongoing backports or a security support window. Consult the latest release notes for the changes included in each tagged version.

## Scope boundary

Unsupported raw capability is reported explicitly. A capability failure must never be converted into fabricated scan evidence or a silent fallback.

## Release assurance

Before publishing a release, review the CI results for the exact candidate commit, including dependency and security checks, packaging verification, and regression tests. A failed or skipped check is not a passing result. Distinguish infrastructure failures from product defects, and document any remaining limitations. Verify release asset checksums against the published release metadata.

An absence of reported vulnerabilities or a successful CI run is not a guarantee of security. Retest security-sensitive changes in isolated environments and disclose unresolved issues responsibly.

## Linux package security

The Debian package installs a normal `0755` executable. It does not use setuid, assign file capabilities, install a service, execute maintainer scripts, or perform post-install network activity. Raw-packet privileges remain an explicit operator decision. Runtime databases are package-owned read-only data under `/usr/share/skan`, and explicit database paths are validated rather than downloaded or silently substituted.

Release validation runs with read-only repository permissions. The separate publication job receives the minimum `contents: write` permission only after validated artifacts are produced, and it does not check out or execute repository code. Privileged network-namespace CI is disabled for untrusted fork pull requests.
