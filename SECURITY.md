# Security policy

## Reporting

Please report vulnerabilities privately via GitHub's *Report a vulnerability*
(Security advisories) for this repository, or by e-mail to the maintainer.
Do not open a public issue for an unfixed vulnerability.

Include: version/commit, a description, and a minimal reproduction if possible.

## In scope

- the share token check (bypass, timing, logging);
- exposure of `registry.json` or any credential through logs, HTTP or the artifact;
- artifact poisoning that bypasses the TLS/`skip-cert-verify` policy;
- denial of service against the HTTP server;
- supply-chain issues in the Docker image.

## Out of scope

- the trustworthiness of third-party proxy nodes - they see your traffic by
  design, and the README says so;
- upstream sources feeding garbage - the policy and probes handle it;
- `skip-cert-verify` nodes - they are rejected by policy (unless they use
  Reality, which verifies the server with its own key), not a bug.

## What we already guarantee

- credentials never appear in stdout/logs;
- `registry.json` is written with mode 600; the `token` file is the operator's
  (keep it 600 - `validate` reports a mode open to other users);
- `config.json`, `token` and `data/` are git-ignored;
- the served artifact contains only nodes that passed a real probe.

## Supported versions

Only the latest release gets fixes.
