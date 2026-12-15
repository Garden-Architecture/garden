import { spawnSync } from "node:child_process";
const bundles =
  process.platform === "darwin"
    ? "app"
    : process.platform === "linux"
      ? "deb,appimage"
      : "nsis";
const result = spawnSync(
  "npm",
  ["exec", "tauri", "--", "build", "--bundles", bundles],
  { stdio: "inherit" },
);
process.exit(result.status ?? 1);
