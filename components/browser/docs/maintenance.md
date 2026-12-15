# Release and security maintenance

Use the committed npm and Cargo lockfiles. Build from a clean checkout with `npm ci`, frontend tests/build, native unit tests, native acceptance on each target OS, then the platform packaging command. Record the source revision, Node/npm/Rust versions, lockfile checksums, target OS/architecture, system WebView version, native smoke output and artifact SHA-256 with every release. A local `.app` build is not a signed/notarised public release.

Native WebViews inherit OS/runtime security updates. Track macOS WebKit/OS support and Linux WebKitGTK security releases; test navigation, focus, download and permission behaviour after engine updates. Pin dependencies with lockfiles; run npm audit and a Rust advisory scan before public release, triage findings and rerun native isolation tests after Tauri/Wry changes. Do not assume source-level capability configuration proves runtime isolation.

Security reports should be shared privately with the repository owner until a vulnerability intake address is established. Record impact, affected builds, a minimal reproduction, remediation and release notes without publishing credentials or user content. Review all capability changes and additions of native commands for origin and view scoping. The optional smoke harness must not be included in distribution builds.

Release gates: Linux native acceptance; user-mediated save/file-dialog acceptance; OS signing/notarisation and Linux artifact validation; actual screen-reader review; license/redistribution decision; agreed service contracts before claims of Garden connectivity. Windows, advanced privacy/history/bookmarks and detached tools remain later scope.
