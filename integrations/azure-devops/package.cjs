// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0
// Offline staging only. Run the pinned tfx separately; this script never publishes.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const destination = path.resolve(process.argv[2]);
fs.mkdirSync(destination); // Refuse to reuse a potentially stale package tree.
const task = path.join(destination, 'SecrunaScan');
fs.mkdirSync(task);
for (const name of ['vss-extension.json', 'README.md']) {
  fs.copyFileSync(path.join(__dirname, name), path.join(destination, name));
}
for (const name of ['task.json', 'index.js', 'scan.sh', 'release.json']) {
  fs.copyFileSync(path.join(__dirname, name), path.join(task, name));
}
const release = JSON.parse(fs.readFileSync(path.join(__dirname, 'release.json'), 'utf8'));
if (release.version && !/^\d+\.\d+\.\d+$/.test(release.version)) throw new Error('invalid release version');
if (typeof release.checksums !== 'string' || (release.checksums &&
    !release.checksums.trim().split('\n').every(line => /^[a-f0-9]{64}  secruna_[0-9.]+_(linux|darwin)_(amd64|arm64)\.tar\.gz$/.test(line)))) {
  throw new Error('invalid release checksums');
}
const ci = path.join(__dirname, '../ci');
const installer = fs.readFileSync(path.join(ci, 'install-ci.sh.tmpl'), 'utf8')
  .replace('@VERSION@', () => release.version)
  .replace('@CHECKSUMS@', () => release.checksums)
  .replace('@HELPER@', () => fs.readFileSync(path.join(ci, 'secruna-pr-base'), 'utf8'));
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
