# Developer Preview 0.1 — source release

This preview brings together the experimental Ledger/Kernel, Product validation, Gate and participant components, synthetic verification and current architectural learning. Source code, documentation and configuration are included; compiled packages, prebuilt container images and hosted services are outside this release.

A fresh test-only clone passed Go tests, a PostgreSQL integration run, TypeScript build and tests, Python tests and a bounded five-Ledger synthetic run. Seven TypeScript tests and three Python tests were skipped. The synthetic run used a guarded local harness invoking the Garden command directly; the complete `verify.sh` and separate-composition scripts were not run as exact scripts for this candidate. The verified environment used Go 1.25.14, Node 26.8.2, npm 12.2.0, Python 3.14.3 and Docker 29.5.2 on macOS ARM64. npm blocked an optional `fsevents` install script. Earlier verification does not imply that all configurations or acceptance cases pass.

Bounded, separately authorised local participation does not establish full F1 or Garden Architecture acceptance, production readiness or off-host recovery. See the README for trust, authentication, recovery and scope limitations.
