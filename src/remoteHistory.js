/**
 * Checks and cleans the whole git history of a GitHub repository.
 *
 * The repo is downloaded into a temporary folder as git data only: no file of it
 * is ever written out as a file or run. The rules of historyCleaner apply:
 * only confirmed malware, backup first, scanned again, push with a lease.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { scanHistory, cleanHistory, pushPlan } = require('./historyCleaner');

/** Backups are kept here until the user deletes them (they contain the malware). */
function backupDir() {
  return path.join(process.env.HOME || process.env.USERPROFILE || os.homedir(), '.gitsafty', 'history-backup');
}

/** Git settings for one command: the token is never in the arguments or on the disk. */
function gitEnv(token) {
  const settings = [['credential.helper', ''], ['core.hooksPath', os.devNull]];
  if (token) {
    const basic = Buffer.from(`x-access-token:${token}`).toString('base64');
    settings.push(['http.https://github.com/.extraheader', `Authorization: Basic ${basic}`]);
  }
  const first = Number(process.env.GIT_CONFIG_COUNT) || 0;
  const env = { GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_COUNT: String(first + settings.length) };
  settings.forEach(([key, value], i) => {
    env[`GIT_CONFIG_KEY_${first + i}`] = key;
    env[`GIT_CONFIG_VALUE_${first + i}`] = value;
  });
  return env;
}

/** Runs git without blocking, so several repos download at the same time. */
function gitAsync(cwd, args, token) {
  return new Promise((resolve) => {
    const child = spawn('git', args, { cwd, env: { ...process.env, ...gitEnv(token) }, stdio: ['ignore', 'ignore', 'pipe'] });
    let err = '';
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', (e) => resolve({ ok: false, err: e.message }));
    child.on('close', (code) => resolve({ ok: code === 0, err: err.trim() }));
  });
}

/**
 * Downloads all branches and tags of a repo and scans every commit.
 * @param {string} repo owner/name
 * @param {string} dir empty folder to use
 * @returns {Promise<{ repo: string, dir: string, scan: object }>}
 */
async function openHistory(repo, dir, token, url = `https://github.com/${repo}.git`) {
  fs.mkdirSync(dir, { recursive: true });
  for (const args of [
    ['init', '-q', '--bare', '--template=', '.'],
    ['remote', 'add', 'origin', url],
    ['fetch', '-q', '--no-auto-gc', 'origin', '+refs/heads/*:refs/remotes/origin/*', '+refs/tags/*:refs/tags/*']
  ]) {
    const r = await gitAsync(dir, args, token);
    if (!r.ok) throw new Error(r.err.split('\n').pop() || `git ${args[0]} failed`);
  }
  return { repo, dir, scan: scanHistory(dir) };
}

/**
 * Removes the malware from every commit and replaces the history on GitHub.
 * @returns {Promise<{ result: object, pushed: string[], failed: Array<{ name: string, error: string }> }>}
 */
async function cleanRemoteHistory({ repo, dir, scan }, token) {
  const result = cleanHistory(dir, scan, { backupTo: path.join(backupDir(), repo.replace('/', '-')) });
  const pushed = [];
  const failed = [];
  for (const p of pushPlan(dir, result, gitEnv(token))) {
    const r = await gitAsync(dir, p.args, token);
    if (r.ok) pushed.push(p.name.replace(/^origin\//, ''));
    else failed.push({ name: p.name.replace(/^origin\//, ''), error: r.err });
  }
  return { result, pushed, failed };
}

module.exports = { openHistory, cleanRemoteHistory, gitEnv };
