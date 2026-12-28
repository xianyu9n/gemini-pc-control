# Security Policy

Gemini PC Control is designed around local-first security boundaries (path sandboxing, command classification, OAuth 2.1, dual-port isolation, and two-stage PIN approvals). We take security reports seriously.

## Supported Versions

Security fixes are applied to the `master` branch and the latest release.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use [GitHub Private Vulnerability Reporting](https://github.com/xianyu9n/gemini-pc-control/security/advisories/new) to report issues confidentially.

High-priority areas include:

- Workspace path sandbox escapes (symlinks, reparse points, `.git` protection bypasses)
- Command guard or static classifier bypasses
- Code Mode AST / Job Object sandbox escapes or `run_linux_sandbox` isolation breaks
- OAuth 2.1, refresh-token rotation, or local `/ui` bootstrap authentication bypasses
- Two-stage PIN approval or work-lease privilege escalation
- Secret leakage in audit logs, previews, or tool outputs

### What to Include

- A clear description of the vulnerability and affected component
- Minimal reproduction steps or a proof-of-concept test case
- The impact and any suggested remediation (if known)

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
