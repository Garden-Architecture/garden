# Garden Browser architecture

Garden Browser 0.1 is a Tauri 2 desktop application. The React shell owns the tab strip, address bar, application launcher and local session preferences. Each website/application occupies a genuine native child WebView, with its own document and history. There are no remote-page iframes. `tauri/unstable` is required for this child-view model; it is contained in the Rust adapter.

## Source boundaries

| Area                | Source                            | Responsibility                                                                                        |
| ------------------- | --------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Browser chrome      | `src/main.tsx`, `src/model.ts`    | Tabs, launcher, user intent, restoration validation                                                   |
| Runtime interface   | `src/runtime.ts`                  | Engine-neutral `BrowserRuntime`, native implementation                                                |
| Native adapter      | `src-tauri/src/main.rs`           | Create/show/hide/resize/close WebViews, navigation policy, downloads, native menus, local preferences |
| Shared components   | `packages/ui`                     | Domain-neutral controls, typed relationship events, tool presentation and API contracts               |
| Independent fixture | `apps/demo`                       | Sample items, channels, timeline and simulated service outcomes; own build output                     |
| Verification        | `tests`, `src-tauri/src/smoke.rs` | Component/contract tests and optional real WebKit acceptance harness                                  |

The fixture is compiled independently into `dist/demo`. A separately served application can be registered through a user-selected JSON descriptor without rebuilding Browser. Registration is a destination declaration, never an authorisation grant. It does not expose native IPC. The fixture receives shared UI hosting through the component package; there is no general remote app-to-shell privileged bridge.

## Runtime lifecycle

The main WebView renders chrome. Content views occupy the shell CSS viewport below the 100-pixel Browser chrome and above the 28-pixel status bar. The adapter translates this rectangle into native coordinates, accounting for the macOS safe-area inset inside the shell WebView. Creation and atomic resize use the same bounds calculation. Selecting a tab hides other views without destroying them; closing destroys the view and removes its native registry entry. Native menu accelerators reach chrome even when a content view has focus. Window resizes update all content rectangles. Workspace save is atomic and debounced; disk state includes safe reopen addresses, ordering, selected tab, search preference and native window size. Website titles, query parameters and fragments are excluded. Browser never persists Garden records or credentials. URL paths can still be sensitive; clear saved sessions when necessary. WebKit owns normal origin-scoped website storage/cookies.

Reopened tabs are new documents with new session histories, not frozen page snapshots. Scroll position, unsent website forms and login outcomes are left to the website/platform. In-process tab switches retain live documents and fixture state. Fixture panel dimensions and committed sample channel/value arrangements are scoped local UI preferences; restoring a Browser tab restores that view's fixture configuration. Note drafts, local File/reference contents and credentials remain in memory. This local demonstrator configuration is not authoritative Garden domain storage.

Navigation supports HTTP(S), rejects embedded credentials and blocks file/script/custom-protocol hand-offs. New-window requests become Browser-owned web tabs, never new privileged windows. Cross-origin links from a registered application open as ordinary website tabs. Loading state comes from native page callbacks; a 30-second unfinished-load state is surfaced honestly rather than claiming an exact network diagnosis.

## Security boundary

Only the local `main` WebView is named in the shell capability. No remote origins, wildcards, shell execution, filesystem plugins or credential-forwarding APIs are granted. Every custom native command additionally checks the caller's WebView label and local chrome origin. Native events target the shell, rather than broadcasting workspace information to pages. The shell CSP disallows iframes and object plugins. The demonstrator has no native capabilities even though it is bundled.

New native site permission requests are denied. The security inspector shows this restricted initial policy; granular grants, migration of existing platform grants and a complete privacy manager are future work. Website file-input pickers remain native WebView interactions. Downloads require a save-location chooser and are never automatically opened or imported into a Garden. The native harness verified binary download bytes using a test-selected path, which does not verify the OS chooser. In current macOS Wry, renderable MIME types can display inline even with an attachment header; this is an explicit BW-008 gap. OS WebView security, TLS and cookie policies still apply.

No credentials are currently acquired or stored by Browser. A future integration that stores sessions must use scoped OS secure storage and define revocation before adding native credential commands. Same-origin website storage is the platform's normal shared browser profile; this increment does not promise isolated organisation profiles.

## Engine capability matrix

| Capability                              | macOS WKWebView                                                        | Linux WebKitGTK                                  | Windows WebView2 |
| --------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------ | ---------------- |
| Multiple child views in one window      | Verified by native harness                                             | Implemented through Tauri, unverified            | Later target     |
| Independent navigation/form/history     | Verified                                                               | Unverified                                       | Unverified       |
| Resize, focus, switch, cleanup          | Verified commands and real UI                                          | Unverified                                       | Unverified       |
| Remote native-command denial            | Verified on two origins and bundled app                                | Unverified at runtime                            | Unverified       |
| User-mediated downloads                 | Binary bytes/callback verified; native chooser pending                 | Unverified                                       | Unverified       |
| File selection                          | WebView-native plus tested reference intent; dialog acceptance pending | Unverified                                       | Unverified       |
| Public websites and restart restoration | Verified using actual chrome and a fresh process                       | Unverified                                       | Unverified       |
| Packaging                               | Local `.app` bundle                                                    | Script/CI path for deb/AppImage; no artifact yet | Later target     |

The adapter is a replaceable boundary, not a claim that engine replacement is costless. Linux runtime validation is an acceptance gate for BW-051; a macOS pass does not close it.
