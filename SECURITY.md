# Security policy

## Reporting a vulnerability

Please report security problems in this project privately, through GitHub's **private vulnerability reporting**: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for them.

Include what you found, the affected file or script, the steps to reproduce, and the impact you expect. Reports are handled on a best-effort basis; you will get an acknowledgement and a note when a fix is released.

## Scope

In scope — problems in the skill's own code and behaviour, for example:
- the sandbox (`scripts/sandbox.mjs`) letting target code reach the network, the host filesystem or the host environment;
- the localhost probe (`scripts/probe.mjs`) reaching a non-loopback host;
- scripts that print or store a secret value, or a way to make `validate-report.mjs` accept a report that contains one;
- path traversal or code execution triggered by scanning a malicious repository with `inventory.mjs` or `scan.mjs`;
- the Agent SOC collector or hook accepting connections from outside `127.0.0.1` or leaking data.

Out of scope:
- everything under `evals/` — those applications are vulnerable on purpose and their credentials are fake;
- a vulnerability the skill failed to find in your code — please open a normal issue (with a minimal example if you can), so detection can be improved.

## Supported versions

Fixes are made on the latest release (`main`).
