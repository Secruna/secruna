// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
// Read inputs before loading the SDK, whose getInput debug messages include values.
const inputs = {};
for (const name of ['PATH', 'FAILON', 'FORMAT', 'BASELINE', 'VERSION', 'ARGS', 'ADVANCEDSECURITY']) {
  inputs[name] = process.env[`INPUT_${name}`] || '';
  delete process.env[`INPUT_${name}`];
}
const task = require('azure-pipelines-task-lib/task');
// Pipeline variables become environment variables, so the child process gets only what it needs: the search path,
// home and temporary directories, the build facts scan.sh reads, and the proxy and CA settings of curl and git.
const passed = ['PATH', 'HOME', 'TMPDIR', 'BUILD_REASON', 'BUILD_SOURCEVERSION',
  'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
  'CURL_CA_BUNDLE', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'GIT_SSL_CAINFO'];
const fail = () => { throw new Error('invalid task input or execution'); };
try {
  if (!['linux', 'darwin'].includes(process.platform)) fail();
  for (const value of Object.values(inputs)) {
    if (Buffer.byteLength(value) > 8192 || /[\x00-\x1f\x7f]/.test(value)) fail();
  }
  const release = JSON.parse(fs.readFileSync(path.join(__dirname, 'release.json'), 'utf8'));
  if (!/^\d+\.\d+\.\d+$/.test(release.version || '') ||
      (inputs.VERSION && inputs.VERSION !== release.version)) fail();
  const severities = ['critical', 'high', 'medium', 'low', 'info'];
  const failOn = inputs.FAILON || 'high';
  if (!severities.includes(failOn)) fail();
  const formats = (inputs.FORMAT || 'json').split(',').map(s => s.trim());
  if (formats.some(s => !['md', 'junit', 'json', 'sarif'].includes(s))) fail();
  const advanced = inputs.ADVANCEDSECURITY || 'false';
  if (!['true', 'false'].includes(advanced)) fail();
  // Repository-relative only: the base helper refuses the rest in PR mode; refuse it here in every mode.
  const baseline = inputs.BASELINE;
  if (baseline && (path.isAbsolute(baseline) || baseline.startsWith('-') ||
      baseline.split(/[\\/]/).includes('..'))) fail();
  // No flag that narrows the failure threshold or the evaluated rules is accepted.
  const args = inputs.ARGS.trim() ? inputs.ARGS.trim().split(/ +/) : [];
  for (let i = 0; i < args.length; i++) {
    switch (args[i]) {
      case '--deterministic': break;
      case '--today': if (!/^\d{4}-\d{2}-\d{2}$/.test(args[++i] || '')) fail(); break;
      case '--scope': if (args[++i] !== 'repo') fail(); break;
      default: fail();
    }
  }
  const temp = process.env.AGENT_TEMPDIRECTORY;
  const repo = process.env.BUILD_SOURCESDIRECTORY;
  if (!temp || !repo || !path.isAbsolute(temp) || !path.isAbsolute(repo)) fail();
  // AdvancedSecurity-Publish@1 reads $(Build.ArtifactStagingDirectory)/CodeAnalysisLogs by default.
  const staging = process.env.BUILD_ARTIFACTSTAGINGDIRECTORY;
  if (advanced === 'true' && (!staging || !path.isAbsolute(staging))) fail();
  const out = fs.mkdtempSync(path.join(temp, 'secruna-'));
  const env = { ...Object.fromEntries(passed.filter(name => name in process.env).map(name => [name, process.env[name]])),
    SECRUNA_TASK: __dirname, SECRUNA_OUT: out,
    SECRUNA_PATH: inputs.PATH || '.', SECRUNA_FAIL_ON: failOn, SECRUNA_BASELINE: baseline,
    SECRUNA_ARGS: args.join(' '), SECRUNA_JSON: String(formats.includes('json')),
    SECRUNA_SARIF: String(advanced === 'true' || formats.includes('sarif')) };
  // Only a constant script filename is passed to sh; inputs travel through the environment.
  const result = spawnSync('/bin/sh', [path.join(__dirname, 'scan.sh')], {
    cwd: repo, env, encoding: 'utf8', timeout: 600000, maxBuffer: 1048576,
  });
  if (result.error || ![0, 1].includes(result.status)) fail();
  for (const name of ['scan.xml', 'scan.md', ...(env.SECRUNA_JSON === 'true' ? ['scan.json'] : []),
    ...(env.SECRUNA_SARIF === 'true' ? ['sarif/scan.sarif'] : [])]) {
    const stat = fs.lstatSync(path.join(out, name));
    if (!stat.isFile() || stat.size === 0 || stat.size > 67108864) fail();
  }
  task.command('results.publish', { type: 'JUnit', resultFiles: path.join(out, 'scan.xml'),
    mergeResults: 'true', testRunTitle: 'Secruna Scan', publishRunAttachments: 'true' }, '');
  task.uploadSummary(path.join(out, 'scan.md'));
  if (advanced === 'true') {
    const logs = path.join(staging, 'CodeAnalysisLogs');
    fs.mkdirSync(logs, { recursive: true });
    // The temporary directory's unique name keeps repeated runs in one job from overwriting each other.
    fs.copyFileSync(path.join(out, 'sarif/scan.sarif'), path.join(logs, `${path.basename(out)}.sarif`),
      fs.constants.COPYFILE_EXCL);
    task.setVariable('SecrunaSarifDirectory', path.join(out, 'sarif'));
  }
  task.setResult(result.status === 0 ? task.TaskResult.Succeeded : task.TaskResult.Failed,
    result.status === 0 ? 'Scan completed.' : 'Scan reported findings.');
  process.exitCode = result.status;
} catch {
  // Never replay scanner output, argv or input text as agent logging commands.
  task.setResult(task.TaskResult.Failed, 'Scan not assessed: invalid input, missing pins or execution failure.');
  process.exitCode = 2;
}
