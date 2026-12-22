#!/usr/bin/env node
// Prepare packages/npm for publishing @armurai/trishul:
//   - stamp the version into packages/npm/package.json
//   - write packages/npm/checksums.json from the GitHub release's checksums.txt,
//     keeping only the trishul_<version>_* and trishul-ci_<version>_* archives
//     the launcher downloads.
//
// Usage: node scripts/npm/prepare.mjs --version 0.2.1 --checksums path/to/checksums.txt
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

const args = {};
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  if (argv[i].startsWith("--")) args[argv[i].slice(2)] = argv[++i];
}

const version = String(args.version || process.env.GITHUB_REF_NAME || "").replace(/^v/, "");
if (!/^\d+\.\d+\.\d+/.test(version)) throw new Error("pass --version X.Y.Z");
if (!args.checksums) throw new Error("pass --checksums <path to the release's checksums.txt>");

const want = new RegExp(
  `^trishul(-ci)?_${version.replace(/\./g, "\\.")}_(darwin|linux|windows)_(amd64|arm64)\\.(tar\\.gz|zip)$`
);
const sums = {};
for (const line of fs.readFileSync(args.checksums, "utf8").split(/\r?\n/)) {
  const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(\S+)$/);
  if (m && want.test(m[2])) sums[m[2]] = m[1].toLowerCase();
}
const n = Object.keys(sums).length;
if (n < 12) throw new Error(`expected 12 trishul/trishul-ci ${version} archives in checksums.txt, found ${n}`);

const pkgDir = path.join(root, "packages/npm");
fs.writeFileSync(path.join(pkgDir, "checksums.json"), JSON.stringify(sums, null, 2) + "\n");
const pkgPath = path.join(pkgDir, "package.json");
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
pkg.version = version;
fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
console.log(`prepared ${pkg.name}@${version} with ${n} checksums`);
