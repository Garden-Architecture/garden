import { spawn } from "node:child_process";
const children = [
  spawn("npm", ["exec", "vite", "--", "--host", "127.0.0.1"], {
    stdio: "inherit",
  }),
  spawn(
    "npm",
    ["exec", "vite", "--", "--config", "apps/demo/vite.config.ts", "apps/demo"],
    { stdio: "inherit" },
  ),
];
let exiting = false;
function stop(code) {
  if (exiting) return;
  exiting = true;
  children.forEach((c) => c.kill());
  process.exit(code);
}
children.forEach((c) => c.on("exit", (code) => stop(code ?? 0)));
process.on("SIGINT", () => stop(0));
process.on("SIGTERM", () => stop(0));
