import { chromium, expect } from "@playwright/test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, writeFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
const output = "context/evidence/ui-refinement-0.2";
mkdirSync(output, { recursive: true });
const cache = path.join(homedir(), "Library/Caches/ms-playwright");
const cached = existsSync(cache)
  ? readdirSync(cache)
      .filter((n) => n.startsWith("chromium-"))
      .sort()
      .reverse()
      .map((n) =>
        path.join(
          cache,
          n,
          "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        ),
      )
      .find(existsSync)
  : undefined;
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE || cached,
});
const base = process.env.GARDEN_UI_URL || "http://127.0.0.1:1422";
const results = [];
try {
  const p = await browser.newPage({ viewport: { width: 1440, height: 800 } });
  const errors = [];
  p.on("pageerror", (e) => errors.push(e.message));
  await p.goto(`${base}/demo/index.html`);
  await p.evaluate(() => localStorage.clear());
  await p.reload();
  await expect(p.getByRole("tabpanel", { name: "Session" })).toBeVisible();
  await expect(p.locator("#studio-inspector")).toBeHidden();
  await expect(p.locator(".timeline")).toBeHidden();
  for (const [width, height] of [
    [1695, 740],
    [1440, 800],
    [1280, 640],
  ]) {
    await p.setViewportSize({ width, height });
    const metrics = await p.evaluate(() => {
      const area = document.querySelector(".channels"),
        r = area.getBoundingClientRect();
      return {
        visible: [...area.querySelectorAll(".channel")].filter((c) => {
          const b = c.getBoundingClientRect();
          return b.left >= r.left - 0.5 && b.right <= r.right + 0.5;
        }).length,
        stripWidth: area.querySelector(".channel").getBoundingClientRect()
          .width,
        slotHeight: area.querySelector(".slot").getBoundingClientRect().height,
        vertical: getComputedStyle(area.querySelector("input[type=range]"))
          .writingMode,
        documentOverflow: document.documentElement.scrollWidth > innerWidth,
        scrollWidth: area.scrollWidth,
        clientWidth: area.clientWidth,
        background: getComputedStyle(document.querySelector(".demo"))
          .backgroundColor,
        splitterHitWidth: document
          .querySelector('[aria-label="Library width"]')
          .getBoundingClientRect().width,
        readout: {
          width: area.querySelector("output").getBoundingClientRect().width,
          height: area.querySelector("output").getBoundingClientRect().height,
          tag: area.querySelector("output").tagName,
          background: getComputedStyle(area.querySelector("output"))
            .backgroundColor,
        },
        faderHeight: area
          .querySelector("input[type=range]")
          .getBoundingClientRect().height,
        rows: area.querySelector(".slots").children.length,
        rowPitch:
          area.querySelector(".slots").children[1].getBoundingClientRect().top -
          area.querySelector(".slots").children[0].getBoundingClientRect().top,
        channelGap:
          area.querySelectorAll(".channel")[1].getBoundingClientRect().left -
          area.querySelector(".channel").getBoundingClientRect().right,
        mixerAlignment:
          Math.max(
            ...[...area.querySelectorAll(".channel-mixer")].map(
              (e) => e.getBoundingClientRect().top,
            ),
          ) -
          Math.min(
            ...[...area.querySelectorAll(".channel-mixer")].map(
              (e) => e.getBoundingClientRect().top,
            ),
          ),
      };
    });
    assert(metrics.visible >= 10, JSON.stringify(metrics));
    assert.equal(metrics.stripWidth, 104);
    assert.equal(metrics.slotHeight, 20);
    assert.equal(metrics.rowPitch, 20);
    assert.equal(metrics.channelGap, 0);
    assert.equal(metrics.mixerAlignment, 0);
    assert(metrics.rows >= 12);
    assert.equal(metrics.splitterHitWidth, 8);
    assert.equal(metrics.readout.width, 36);
    assert.equal(metrics.readout.height, 20);
    assert.equal(metrics.readout.tag, "OUTPUT");
    assert.equal(metrics.faderHeight, 140);
    assert.equal(metrics.vertical, "vertical-lr");
    assert.equal(metrics.documentOverflow, false);
    results.push({ viewport: { width, height }, ...metrics });
    await p.screenshot({ path: `${output}/session-${width}.png` });
    if (width === 1280) {
      assert(metrics.scrollWidth > metrics.clientWidth);
      await p
        .locator(".channels")
        .evaluate((el) => (el.scrollLeft = el.scrollWidth));
      await expect(p.locator(".channel").last()).toBeInViewport({ ratio: 1 });
      await p.locator(".channels").evaluate((el) => (el.scrollLeft = 0));
    }
  }
  await p.setViewportSize({ width: 1440, height: 800 });
  const fader = p.getByRole("slider", { name: "Explore level", exact: true });
  await fader.focus();
  await p.keyboard.press("ArrowUp");
  await expect(fader).toHaveValue("66");
  await p.keyboard.press("Home");
  await expect(fader).toHaveValue("0");
  await p.keyboard.press("End");
  await expect(fader).toHaveValue("100");
  await p.keyboard.press("PageDown");
  await p.keyboard.press("PageDown");
  await p.keyboard.press("PageDown");
  await expect(fader).toHaveValue("70");
  await fader.blur();
  await expect(
    p.getByLabel("Explore level readout", { exact: true }),
  ).toHaveText("70");
  await expect(p.getByRole("spinbutton")).toHaveCount(0);
  await expect(
    p.getByLabel("Library panel width", { exact: true }),
  ).toHaveCount(0);
  const library = p.getByRole("separator", { name: "Library width" });
  const drag = async (separator, dx, dy) => {
    const r = await separator.boundingBox();
    assert(r);
    await p.mouse.move(r.x + r.width / 2, r.y + r.height / 2);
    await p.mouse.down();
    await p.mouse.move(r.x + r.width / 2 + dx, r.y + r.height / 2 + dy, {
      steps: 8,
    });
    await p.mouse.up();
  };
  await drag(library, 60, 0);
  await expect(library).toHaveAttribute("aria-valuenow", "280");
  await library.dblclick();
  await expect(library).toHaveAttribute("aria-valuenow", "220");
  await library.focus();
  await p.keyboard.press("ArrowRight");
  await expect(library).toHaveAttribute("aria-valuenow", "230");
  await p.keyboard.press("End");
  await expect(library).toHaveAttribute("aria-valuenow", "360");
  await library.dblclick();
  await p.getByRole("tab", { name: "Arrangement" }).click();
  await expect(p.locator(".channels")).toBeHidden();
  await expect(p.locator(".timeline")).toBeVisible();
  await p.getByRole("slider", { name: "Playhead", exact: true }).fill("68");
  await p.getByRole("slider", { name: "Timeline zoom" }).fill("2");
  await p.getByRole("slider", { name: "Timeline pan" }).fill("10");
  await p.screenshot({ path: `${output}/arrangement.png` });
  await p.getByRole("button", { name: "Expand Studio activity" }).click();
  await expect(p.getByText("Observations", { exact: true })).toBeHidden();
  await p.getByRole("button", { name: "Expand Studio activity" }).click();
  await p.getByRole("tab", { name: "Session" }).click();
  await expect(fader).toHaveValue("70");
  await p.getByRole("button", { name: "Share", exact: true }).click();
  await p
    .getByRole("button", { name: "Add Aerial study to selected channel" })
    .click();
  await p
    .locator('[data-item="aerial"]')
    .dragTo(
      p.locator('.channel[aria-label="Review channel"] .empty-slot').first(),
    );
  await p.getByRole("button", { name: "Select Aerial study in Share" }).click();
  await p.getByRole("button", { name: "Inspector", exact: true }).click();
  await expect(p.locator(".properties dd").nth(1)).toHaveText("aerial");
  await expect(p.locator(".properties dd").nth(2)).toHaveText(
    "Explore, Develop, Share, Review",
  );
  const inspector = p.getByRole("separator", { name: "Inspector width" });
  await drag(inspector, -40, 0);
  await expect(inspector).toHaveAttribute("aria-valuenow", "304");
  await drag(library, 60, 0);
  await expect(library).toHaveAttribute("aria-valuenow", "280");
  await p.screenshot({ path: `${output}/inspector.png` });
  await p.getByRole("button", { name: "Open editor", exact: true }).click();
  await expect(p.getByRole("dialog")).toBeVisible();
  await p
    .getByRole("textbox", { name: "Studio note", exact: true })
    .fill("Retained editor draft");
  await p.screenshot({ path: `${output}/inspector-editor.png` });
  await p.getByRole("button", { name: "Detail", exact: true }).click();
  const detail = p.getByRole("separator", { name: "Detail height" });
  await drag(detail, 0, -40);
  await expect(detail).toHaveAttribute("aria-valuenow", "220");
  await expect(p.getByRole("dialog")).toBeVisible();
  await detail.dblclick();
  await expect(detail).toHaveAttribute("aria-valuenow", "180");
  await detail.focus();
  await p.keyboard.press("ArrowUp");
  await expect(detail).toHaveAttribute("aria-valuenow", "190");
  await p.screenshot({ path: `${output}/detail-editor.png` });
  await p.getByRole("button", { name: "Close detail" }).click();
  await p.getByRole("button", { name: "Close tool" }).click();
  await p.getByRole("button", { name: "Inspect in modal editor" }).click();
  await expect(p.getByRole("dialog")).toHaveAttribute("aria-modal", "true");
  await expect(
    p.getByRole("textbox", { name: "Studio note", exact: true }),
  ).toHaveValue("Retained editor draft");
  await p.keyboard.press("Escape");
  await expect(p.getByRole("dialog")).toBeHidden();
  await p.getByText("References · 0", { exact: true }).click();
  await p
    .getByLabel("Reference title", { exact: true })
    .fill("Example reference");
  await p
    .getByLabel("Reference URL", { exact: true })
    .fill("https://example.com");
  await p.getByRole("button", { name: "Add reference", exact: true }).click();
  await expect(p.getByText("Example reference", { exact: true })).toBeVisible();
  await p.getByLabel("Select a file reference").setInputFiles({
    name: "fixture.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("local reference only"),
  });
  await expect(p.getByText("fixture.txt", { exact: true })).toBeVisible();
  await p.getByText("Simulated Garden contract", { exact: true }).click();
  await p.getByLabel("Simulated service response").selectOption("revoked");
  await p.getByRole("button", { name: "Exercise contract" }).click();
  await expect(
    p.getByText("SIMULATED revoked · Protected operation did not run."),
  ).toBeVisible();
  await p.getByRole("button", { name: "Close inspector" }).click();
  await p.getByRole("tab", { name: "Session" }).focus();
  await p.keyboard.press("ArrowRight");
  await expect(p.getByRole("tab", { name: "Arrangement" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(
    p.getByRole("slider", { name: "Playhead", exact: true }),
  ).toHaveValue("68");
  await expect(p.getByRole("slider", { name: "Timeline zoom" })).toHaveValue(
    "2",
  );
  await p.getByRole("tab", { name: "Session" }).click();
  await p.getByLabel("Explore channel actions", { exact: true }).focus();
  await p.keyboard.press("Enter");
  await p
    .getByRole("button", { name: "Move Explore channel later", exact: true })
    .click();
  await expect(p.locator(".channel").first()).toHaveAttribute(
    "aria-label",
    "Develop channel",
  );
  await expect(fader).toHaveValue("70");
  await p.getByLabel("aerial in Share slot actions", { exact: true }).focus();
  await p.keyboard.press("Enter");
  await p
    .getByRole("button", { name: "Remove aerial from Share", exact: true })
    .click();
  await expect(p.locator('[data-item="aerial"]')).toBeVisible();
  await expect(
    p.getByRole("button", { name: "Select Aerial study in Share" }),
  ).toHaveCount(0);
  await p
    .getByLabel("Keep channel actions", { exact: true })
    .scrollIntoViewIfNeeded();
  await p.getByLabel("Keep channel actions", { exact: true }).focus();
  await p.keyboard.press("Enter");
  await p.getByRole("button", { name: "Remove Keep", exact: true }).click();
  await expect(p.locator(".channel")).toHaveCount(15);
  await p.reload();
  await expect(p.locator(".channel").first()).toHaveAttribute(
    "aria-label",
    "Develop channel",
  );
  await expect(p.locator(".channel")).toHaveCount(15);

  await expect(
    p.getByRole("slider", { name: "Explore level", exact: true }),
  ).toHaveValue("70");
  await expect(
    p.getByRole("separator", { name: "Library width" }),
  ).toHaveAttribute("aria-valuenow", "280");
  await p.getByRole("button", { name: "Inspector", exact: true }).click();
  await expect(
    p.getByRole("separator", { name: "Inspector width" }),
  ).toHaveAttribute("aria-valuenow", "304");
  await p.getByRole("button", { name: "Detail", exact: true }).click();
  await expect(
    p.getByRole("separator", { name: "Detail height" }),
  ).toHaveAttribute("aria-valuenow", "190");
  await p.setViewportSize({ width: 800, height: 440 });
  await expect(p.locator(".studio-canvas")).toBeVisible();
  await expect
    .poll(async () => (await p.locator(".studio-canvas").boundingBox()).width)
    .toBeGreaterThanOrEqual(300);
  await p.setViewportSize({ width: 1440, height: 800 });
  await p.goto(base);
  await expect(
    p.getByLabel("Address or search", { exact: true }),
  ).toBeVisible();
  await p.screenshot({ path: `${output}/browser-after.png` });
  assert.deepEqual(errors, []);
  writeFileSync(
    `${output}/web-verification.json`,
    JSON.stringify(
      {
        passed: true,
        renderer: "Chromium; UI screenshots are not native-window screenshots",
        metrics: results,
        checks: [
          "ten-plus visible channels",
          "horizontal access to final channel",
          "vertical keyboard fader and read-only readout; reordered value persisted",
          "separate views and retained timeline/fader values",
          "shared identity via add and actual drag; unlink leaves library identity intact",
          "modal/modeless draft retention",
          "URL/file reference intents",
          "explicitly simulated revoked outcome",
          "view-switch keyboard semantics and persisted panel sizes; pointer/keyboard splitters",
        ],
        pageErrors: errors,
      },
      null,
      2,
    ),
  );
  console.log(JSON.stringify({ passed: true, metrics: results }));
} finally {
  await browser.close();
}
