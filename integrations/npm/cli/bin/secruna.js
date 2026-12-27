#!/usr/bin/env node
// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Launcher of @secruna/cli (tech-stack §8): runs the binary of the
// platform package with inherited stdio and the same exit code; any failure
// to find or start it is exit 2, never 0.
"use strict";

const { spawn } = require("node:child_process");

const supported = ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-x64"];
const key = `${process.platform}-${process.arch}`;
const releases = "https://github.com/secruna/secruna/releases";

function die(message) {
  process.stderr.write(`secruna: ${message}\n`);
  process.exit(2);
}

if (!supported.includes(key)) {
  die(`the platform ${key} is not supported by the npm package; supported: ${supported.join(", ")}. ` +
    `Release archives: ${releases}`);
}

const pkg = `@secruna/cli-${key}`;
let binary;
try {
  binary = require.resolve(`${pkg}/bin/secruna${process.platform === "win32" ? ".exe" : ""}`);
} catch {
  die(`the package ${pkg} is not installed; reinstall @secruna/cli without --omit=optional ` +
    `(or --no-optional), or use a release archive: ${releases}`);
}

function cannotRun(error) {
  die(`cannot run ${binary}: ${error.code || "error"}`);
}

let child;

// A signal sent to this process alone must reach the binary; the launcher
// then ends the way the binary does. On Windows a console event reaches the
// binary by itself and child.kill() would end it without cleanup, so there
// the launcher only waits. The handlers come before the start of the binary,
// so that no signal finds a running binary and no handler.
const forwarded = ["SIGINT", "SIGTERM", "SIGHUP"];
for (const name of forwarded) {
  process.on(name, () => {
    if (process.platform !== "win32") {
      child.kill(name);
    }
  });
}

try {
  child = spawn(binary, process.argv.slice(2), { stdio: "inherit", windowsHide: true });
} catch (error) {
  cannotRun(error);
}
child.on("error", cannotRun);

child.on("exit", (status, signal) => {
  if (signal) {
    forwarded.forEach((name) => process.removeAllListeners(name));
    process.kill(process.pid, signal);
  }
  process.exit(typeof status === "number" ? status : 2);
});
