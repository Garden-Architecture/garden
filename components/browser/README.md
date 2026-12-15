# Garden Browser

Garden Browser is an experimental Tauri 2, React and TypeScript native browser shell. `packages/ui` contains reusable, domain-neutral components; `apps/demo` is **Garden Studio**, a demonstrator with simulated data. Its Session and Arrangement views are not live Garden records.

Requirements: Node.js 22+, npm, Rust and the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/). From this directory:

```sh
npm ci
npm test
npm run build
npm run desktop
```

The desktop command starts the local shell and Studio development servers and launches Tauri. Open Garden Studio from the launcher. For a native release bundle, run `npm run tauri -- build`; the platform toolchain and system libraries must be installed. The shared UI library is independently reusable.

Garden Explorer is an experimental read-only Tool in a Browser tab. It uses a separately configured authenticated Runtime for progressively acquired context; Browser does not own the Product Tree or grant authority. An unconfigured or unavailable Runtime cannot provide Product knowledge. The Organisation graph and cross-Ledger acquisition are bounded experiments: this preview does not supply a live Organisation Ledger, production credentials, operational Product data or a complete end-to-end setup. See the repository README and [component contracts](components/browser/docs/component-contracts.md).

The native app is not signed or notarised by this source release. Linux native acceptance, accessibility review, fine-grained disclosure and production security remain outstanding. The shared UI includes Lexend fonts under the SIL Open Font License; their notices are in `packages/ui/assets/fonts/`.
