#!/usr/bin/env node
// nosemgrep: all — npm run shim, not application code
"use strict";

const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const ISSUES_URL = "https://github.com/jpvelasco/nyx/issues";
const REINSTALL = "Reinstall without omitting optional dependencies: npm install -g nyx-audit-cli";

function binaryName(platform) {
  return platform === "win32" ? "nyx.exe" : "nyx";
}

// The platform package must be one the launcher declares, so an arbitrary
// installed package can never be resolved and executed.
// Windows packages are named "windows", not Node's "win32": a win32-x64 name
// was refused by npm's spam filter at first publish.
function platformPackage(platform, arch, optionalDependencies) {
  const name = `nyx-audit-cli-${platform === "win32" ? "windows" : platform}-${arch}`;
  return Object.hasOwn(optionalDependencies || {}, name) ? name : undefined;
}

function readVersion(pkgJsonPath) {
  try {
    return JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")).version;
  } catch (_) {
    return undefined;
  }
}

// Returns the absolute path of the binary to run, or throws with a recovery
// message. A 0.0.0 launcher is a git checkout and runs a local build instead.
function locateBinary({ platform, arch, pkg, dir = __dirname, resolve = require.resolve }) {
  const name = platformPackage(platform, arch, pkg.optionalDependencies);
  if (!name) {
    throw new Error(`unsupported platform ${platform}/${arch}. Please file an issue: ${ISSUES_URL}`);
  }
  const exe = binaryName(platform);

  if (pkg.version === "0.0.0") {
    const local = path.join(dir, "bin", exe);
    if (!fs.existsSync(local)) {
      throw new Error(
        "package version is 0.0.0 (git checkout) and no local build exists.\n" +
          `Build locally: go build -o npm/bin/${exe} ./cmd/nyx\n` +
          "Or install a published release: npm install -g nyx-audit-cli"
      );
    }
    return local;
  }

  let pkgDir;
  try {
    pkgDir = path.dirname(resolve(`${name}/package.json`, { paths: [dir] }));
  } catch (_) {
    throw new Error(`platform package ${name} is not installed.\n${REINSTALL}`);
  }

  const binVersion = readVersion(path.join(pkgDir, "package.json"));
  if (binVersion !== pkg.version) {
    throw new Error(
      `launcher v${pkg.version} does not match binary package v${binVersion}.\n${REINSTALL}`
    );
  }

  const bin = path.join(pkgDir, "bin", exe);
  if (!fs.existsSync(bin)) {
    throw new Error(`binary not found at ${bin}.\n${REINSTALL}`);
  }
  return bin;
}

function runBinary(bin) {
  const child = spawn(bin, process.argv.slice(2), { stdio: "inherit" });

  // Forward signals so the Go binary shuts down cleanly
  ["SIGINT", "SIGTERM", "SIGHUP"].forEach((sig) => {
    process.on(sig, () => child.kill(sig));
  });

  child.on("error", (err) => {
    console.error(`nyx: failed to start ${bin}: ${err.message}`);
    process.exit(1);
  });

  child.on("exit", (code, signal) => {
    process.exit(signal ? 1 : code || 0);
  });
}

// npm bin entrypoint: run only when executed directly, so requiring this
// file (e.g. from node --test) does not spawn the binary.
if (require.main === module) {
  let bin;
  try {
    bin = locateBinary({
      platform: process.platform,
      arch: process.arch,
      pkg: require("./package.json"),
    });
  } catch (err) {
    console.error(`nyx: ${err.message}`);
    process.exit(1);
  }
  runBinary(bin);
}

module.exports = { locateBinary, platformPackage };
