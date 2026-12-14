#!/usr/bin/env node
"use strict";

const { spawnSync } = require("child_process");
const path = require("path");

const engine = path.join(__dirname, "..", "vmssh.py");
const args = process.argv.slice(2);

function findPython() {
  const candidates =
    process.platform === "win32"
      ? [
          ["py", ["-3"]],
          ["python3", []],
          ["python", []],
        ]
      : [
          ["python3", []],
          ["python", []],
        ];
  for (const [cmd, prefix] of candidates) {
    const check = spawnSync(cmd, [...prefix, "--version"], { stdio: "ignore" });
    if (check.status === 0) {
      return [cmd, prefix];
    }
  }
  return null;
}

const py = findPython();
if (!py) {
  process.stderr.write(
    "[FAIL] vmssh requires Python 3.8+ on PATH (standard library only, zero pip packages).\n"
  );
  process.exit(1);
}

const [cmd, prefix] = py;
const res = spawnSync(cmd, [...prefix, engine, ...args], {
  stdio: "inherit",
});

if (res.error) {
  process.stderr.write(`[FAIL] Failed to launch vmssh: ${res.error.message}\n`);
  process.exit(1);
}
process.exit(res.status === null ? 1 : res.status);
