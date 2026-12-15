# Shared UI and application contracts

`@garden/ui` is a workspace package with React/TypeScript exports and optional `@garden/ui/style.css`. It imports no Browser shell, native adapter, Product Tree or Garden Work model. The application supplies all identities, records, display labels and time classifications. `apps/demo` is its independent example and `tests/components.test.tsx` exercises its interactions.

| Export                                         | Application supplies                                         | Events / behaviour                                                                                            |
| ---------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| `Panel`, `SplitView`, `ActionMenu`, `Launcher` | Headings, actions, side panels, optional width               | Semantic sections and resizable workspace composition                                                         |
| `Library`, `Item`                              | Stable IDs, labels, descriptions, tags, selection            | Filter/search; `onSelect(id)`, `onAdd(id)`; arrow/Home/End navigation; drag payload `application/garden-item` |
| `Channels`, `ChannelData`                      | Channels and arrays of item references                       | `attach`, `detach`, `move`, `reorder`, `remove`, `add` intentions; the application validates/applies them     |
| `Fader`                                        | Label, bounds, committed value                               | `onDraft(number)` while moving; `onCommit(number)` on pointer release, relevant key release or blur           |
| `Timeline`, `TimelineTrack`                    | Time scale, nested tracks and classified events              | Playhead, pan/zoom, expand/hide, event identity selection; no invented historical truth                       |
| `ToolWindow`, `ToolSurface`                    | Title, modal flag, opaque context, actions and view children | Open/focus/close lifecycle, resize, Escape, modal focus cycling and focus restoration                         |
| `Field`                                        | Label, dirty state, validation message, native control       | Label association and announced validation; consumer owns draft/commit behaviour                              |
| `ReferenceInput`, `Reference`                  | Intent callback                                              | Local `File` reference or HTTP(S) URL/title, never automatic upload or Ledger creation                        |
| `Inspector`                                    | Label/value properties                                       | Generic contextual display, no predefined domain fields                                                       |

Theme variables are defined at `:root`: `--surface`, `--raised`, `--line`, `--accent`, `--muted`, `--radius`. Override them in the consuming application. Inputs and controls use native semantics and visible focus. Every drag action has buttons as an alternative. Applications must provide useful labels, truthful provenance/classification, validation and screen-reader testing for their composed screens.

## Application registration v1

Use **Register application** on New Tab and choose an application JSON descriptor. Example: `apps/demo/application.json`. Fields: stable reverse-domain `id`, human-readable `name`, short Unicode `icon`, `launchTarget` and an `integrations` list containing `tools` and/or `navigation`. Launch targets are HTTPS or loopback HTTP; credentials, query parameters and fragments are rejected. Existing registrations with the same ID are replaced explicitly. Ordinary hosted applications receive no native privileges.

The initial integration points use the shared package: applications compose navigation and `ToolWindow` surfaces locally inside their view. A remote application cannot invoke Browser-native tab commands. The proposed future request contract is intentionally UI-only:

```ts
type BrowserAppRequest =
  | { version: 1; type: "tab.open"; requestId: string; target: string }
  | { version: 1; type: "tab.close"; requestId: string; ownViewId: string }
  | {
      version: 1;
      type: "workspace.navigate";
      requestId: string;
      destinationId: string;
    }
  | {
      version: 1;
      type: "layout.changed";
      requestId: string;
      layout: Record<string, number>;
    };
```

A future transport must bind requests to registered application/view identity, validate every target, prompt for exceptional requests, and prevent cross-tab targeting. This document defines a foundation contract, not an implemented remote shell bridge. Tool contexts contain opaque references; presentation confers no data/action authority.

## Garden system and Authorisation boundary

`GardenContext`, `GardenConnection`, `GardenResult` and `SessionHandoff` are exported from `@garden/ui`. `createGardenConnection` is an application-owned fetch boundary for a designated same-origin API path. It rejects out-of-origin/path requests, rejects redirects, normalises unavailable services and stops/suppresses requests after revocation. Credentials use normal same-origin browser policy; Browser chrome does not carry a bearer token. The authoritative consuming service must enforce every operation.

The contract conveys `allowed`, `not-authenticated`, `denied`, `needs-decision`, `revoked`, and `unavailable`. Status mappings are provisional until agreed with service owners: 401 sign-in, 403 deny, 409/428 decision required, 410 revoked. Garden Gate's assessment remains separate from backend enforcement. No UI state can grant real authority.

`SessionHandoff` declares a version, Garden/app/view/origin context, opaque session reference, expiry, scopes, state callback and revocation callback. This increment does not implement real sign-in, renewal, secure credential persistence or cross-origin credential brokerage. Those require Garden Architecture/Authorisation service contracts. The independent demo's selectable outcomes and operation button are clearly simulated and never make real service requests or write Garden records.

## Compact light baseline (UI Refinement 0.1, 28 October 2026)

The default token set is deliberately monochrome: `--background: #fff`, `--surface: #f7f7f7`, `--raised: #f2f2f2`, `--text: #111`, `--muted: #555`, `--line: #d9d9d9`, `--strong`/`--accent: #222`, `--selected: #e7e7e7`, `--hover: #ededed`. Geometry tokens: `--radius: 3px`, `--control-height: 28px`, `--channel-width: 144px`, `--slot-height: 26px`, `--fader-height: 140px` (110px in short viewports). Future material styling can override semantic tokens without changing data contracts; no glass, coloured accent system or remote-page styling is introduced.

- `Fader` adds optional `step` and `orientation` (`horizontal` remains the default for compatibility). Channels explicitly request vertical faders. Native range semantics, labelled min/max, `aria-orientation`, precise number input, Arrow/Home/End/Page keys and visible focus are retained. Draft changes emit `onDraft`; release, relevant key-up, precise-value Enter or blur commits only if the value differs from the last submitted value. A release followed by blur emits one commit, not two.
- `Channels` adds optional `selectedItem`, `onItemSelect(id)` and `onEdit(id)`. Single-click selects an identity; double-click or the explicit slot menu edits it. `ChannelIntent` is exported with the existing attach/detach/move/reorder/remove/add vocabulary. Channel and slot secondary actions move into labelled disclosure menus with keyboard access and Escape-to-close. Empty rows remain click/keyboard/drop targets.
- `Field` gives its direct control a stable accessible name and associates validation text with `aria-describedby`/`aria-invalid`. Adding an unsaved-draft indication does not rename the control.
- `ActionMenu` uses a compact, labelled disclosure and ordinary buttons; it does not pretend to be an ARIA menu requiring a different keyboard model.
- The independently owned Studio fixture composes its own library/canvas/optional-inspector layout; generic components contain no Studio view switch or domain rules. The library is 220px by default, adjustable 200–260px; earlier compatible width preferences are clamped into that range. Its collapsed state is independent of the Inspector.
- Session and Arrangement panels stay mounted and use `hidden` to separate their presentation. This preserves fader drafts, timeline pan/zoom/groups, selection, references, tool drafts and channel references in memory while making inactive controls unavailable to focus/accessibility queries. Session has no permanently visible timeline.
- Recorded, planned and hypothetical time classifications retain labels and distinct solid/dashed/dotted/patterned monochrome presentations. These are supplied classifications, not invented historical truth.

## Density/readout/splitter adjustments (0.2, 28 October 2026)

This supersedes the 0.1 geometry and precise numeric-input presentation. Default channel width is now 104px, header 24px and slot height/pitch 20px with no gutters. Channels share at least 12 rows, expand together for longer content, synchronise vertical slot scroll and keep mixers aligned at the bottom. Empty cells retain full action labels and keyboard/drop behaviour but reveal only a small plus on hover/focus. Context actions remain discoverable through focus/hover/touch and use viewport-clamped portalled disclosures rather than being clipped by a scroll container.

`Fader` retains the same value/bounds/step/orientation/draft/commit props and deduplication. Its numeric control is intentionally removed by the 0.2 contract: a 36×20px dark, tabular numeric `<output>` shows the current draft, with no input/caret/spinner/Value caption or separate tab stop. The native range remains the only parameter control and provides its accessible current value/name and keyboard operations. Channels no longer repeat their header label or min/max scale as visual fader text.

`Splitter` / `SplitterProps` are exported from `@garden/ui`. Required props: `label`, divider `orientation`, controlled `value`, `min`, `max`, `defaultValue`, `onChange`. Optional `reverse` handles a right/bottom panel; `controls` identifies the controlled panel. The consuming application owns persistence and responsive constraints. The primitive captures a pointer gesture, clamps movement, cleans up selection/cursor state on release/cancel/unmount, resets on double-click/Enter, and exposes separator orientation/value/min/max plus 10px arrows (Shift: 1px), Home/End and visible focus. Its 8px target contains a 1px divider. It does not mutate records, selection or drag relationships.

Studio composes these separators around its library, optional inspector and optional lower detail editor. `apps/demo/src/preferences.ts` validates/clamps sample UI preferences; committed fixture values/arrangements and dimensions are local, per-view configuration. Browser runtime APIs, Garden contracts and privileges are unchanged. See `docs/ui-refinement-0.2.md` for measured evidence and limitations.
