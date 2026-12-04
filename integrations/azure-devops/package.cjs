// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0
// Offline staging only. Run the pinned tfx separately; this script never publishes.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
// Usage: node package.cjs <destination> [release.json]; the release file defaults to the unprovisioned one.
const destination = path.resolve(process.argv[2]);
const release = JSON.parse(fs.readFileSync(path.resolve(process.argv[3] || path.join(__dirname, 'release.json')), 'utf8'));
const version = release.version;
const checksums = release.checksums;
if (typeof version !== 'string' || typeof checksums !== 'string' || !version !== !checksums ||
    (version && !/^\d+\.\d+\.\d+$/.test(version))) {
  throw new Error('invalid release: version and checksum lines are both set or both empty');
}
// Every checksum line names an archive of this version, so the installer cannot download another release.
const line = new RegExp(`^[a-f0-9]{64}  secruna_${version.replace(/\./g, '\\.')}_(linux|darwin)_(amd64|arm64)\\.tar\\.gz$`);
if (checksums && !checksums.trim().split('\n').every(entry => line.test(entry))) {
  throw new Error('invalid release checksums');
}
const ci = path.join(__dirname, '../ci');
let installer = fs.readFileSync(path.join(ci, 'install-ci.sh.tmpl'), 'utf8');
for (const [placeholder, value] of [['@VERSION@', version], ['@CHECKSUMS@', checksums],
  ['@HELPER@', fs.readFileSync(path.join(ci, 'secruna-pr-base'), 'utf8')]]) {
  const parts = installer.split(placeholder);
  if (parts.length !== 2) throw new Error(`installer template must contain ${placeholder} exactly once`);
  installer = parts.join(value);
}
fs.mkdirSync(destination); // Refuse to reuse a potentially stale package tree.
const task = path.join(destination, 'SecrunaScan');
fs.mkdirSync(task);
for (const name of ['vss-extension.json', 'README.md']) {
  fs.copyFileSync(path.join(__dirname, name), path.join(destination, name));
}
for (const name of ['task.json', 'index.js', 'scan.sh']) {
  fs.copyFileSync(path.join(__dirname, name), path.join(task, name));
}
fs.writeFileSync(path.join(task, 'release.json'), JSON.stringify({ version, checksums }, null, 2) + '\n');
fs.writeFileSync(path.join(task, 'install-ci.sh'), installer);

// Resolve each production edge from the prepared pnpm tree. Keep nested versions
// separate, dereference links and retain licence notices; exclude development tools.
function bundle(name, from, into) {
  const manifest = require.resolve(`${name}/package.json`, { paths: [from] });
  const dir = path.dirname(manifest);
  const target = path.join(into, 'node_modules', name);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.cpSync(dir, target, { recursive: true, dereference: true,
    filter: file => path.basename(file) !== 'node_modules' });
  const data = JSON.parse(fs.readFileSync(manifest, 'utf8'));
  delete data.scripts;
  fs.writeFileSync(path.join(target, 'package.json'), JSON.stringify(data, null, 2) + '\n');
  for (const dependency of Object.keys(data.dependencies || {}).sort()) bundle(dependency, dir, target);
}
bundle('azure-pipelines-task-lib', __dirname, task);
console.log('Azure extension staged with production dependencies.');
