const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { openHistory, gitEnv } = require('../src/remoteHistory');
const { cleanHistories, scanGitHubUser } = require('../src/userScanner');
const { scanHistory } = require('../src/historyCleaner');

// Built at runtime, so this file does not match the malware rules itself.
const REAL = "module.exports = { content: ['./src/**/*.js'] };";
const LOADER = ['glo', "bal['!']='9-1';var _$_1e42=(function(l,e){var h=l.length;return h})('x',1);glo", "bal['r']=require;"].join('');

describe('History of GitHub repos', () => {
  let box, remote, work, saved;
  const git = (cwd, ...a) => execFileSync('git', a, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  const commit = (file, text, msg) => {
    fs.writeFileSync(path.join(work, file), text);
    git(work, 'add', '-A');
    git(work, 'commit', '-q', '-m', msg);
  };
  const quiet = async (fn) => {
    const log = console.log;
    const out = [];
    console.log = (...a) => out.push(a.join(' '));
    try { return { value: await fn(), out: out.join('\n') }; } finally { console.log = log; }
  };

  beforeEach(() => {
    box = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-rhist-'));
    remote = path.join(box, 'remote.git');
    work = path.join(box, 'work');
    const noConfig = path.join(box, 'empty.gitconfig');
    fs.writeFileSync(noConfig, '');
    saved = { ...process.env };
    Object.assign(process.env, { HOME: box, USERPROFILE: box, GIT_CONFIG_GLOBAL: noConfig, GIT_CONFIG_SYSTEM: noConfig });
    git(box, 'init', '-q', '--bare', '-b', 'main', remote);
    git(box, 'init', '-q', '-b', 'main', work);
    for (const [k, v] of [['user.name', 'Dev'], ['user.email', 'dev@example.com'], ['core.autocrlf', 'false']]) git(work, 'config', k, v);
    // The newest files are clean: the malware is only in an old commit and in another branch.
    commit('a.config.js', REAL + '\n', 'first');
    commit('a.config.js', REAL + ' '.repeat(500) + LOADER + '\n', 'bad');
    git(work, 'branch', 'old');
    git(work, 'tag', 'v1');
    commit('a.config.js', REAL + '\n// more\n', 'fixed');
    git(work, 'push', '-q', remote, 'main', 'old', 'v1');
  });
  afterEach(() => {
    for (const k of ['HOME', 'USERPROFILE', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM']) {
      if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
    }
    fs.rmSync(box, { recursive: true, force: true });
  });

  const open = async (over) => ({ repo: 'o/r', canPush: true, history: await openHistory('o/r', path.join(box, 'tmp'), null, remote), ...over });

  it('one yes cleans all branches and tags on the remote and keeps a backup', async () => {
    const r = await open();
    assert.strictEqual(r.history.scan.infectedCommits.length, 1);
    const tree = git(remote, 'rev-parse', 'main^{tree}');
    const { value, out } = await quiet(() => cleanHistories([r], 't', { ask: async () => '' }));
    assert.strictEqual(value, true, out);
    assert.deepStrictEqual(scanHistory(remote).infected, []);
    assert.strictEqual(git(remote, 'rev-parse', 'main^{tree}'), tree, 'newest files stay the same');
    assert.strictEqual(git(remote, 'show', 'old:a.config.js'), REAL);
    assert.strictEqual(fs.readdirSync(path.join(box, '.gitsafty', 'history-backup', 'o-r')).length, 1);
  });

  it('changes nothing after "no", without a way to ask, or without write access', async () => {
    const r = await open();
    const before = git(remote, 'for-each-ref');
    for (const [repo, opts] of [[r, { ask: async () => 'n' }], [r, {}], [{ ...r, canPush: false }, { yes: true }]]) {
      assert.strictEqual((await quiet(() => cleanHistories([repo], 't', opts))).value, false);
    }
    assert.strictEqual(git(remote, 'for-each-ref'), before);
  });

  it('never overwrites a commit pushed after the scan', async () => {
    const r = await open();
    commit('b.txt', 'b\n', 'newer');
    git(work, 'push', '-q', remote, 'main');
    const tip = git(remote, 'rev-parse', 'main');
    const { value, out } = await quiet(() => cleanHistories([r], 't', { yes: true }));
    assert.strictEqual(value, false);
    assert.match(out, /could not push main/);
    assert.strictEqual(git(remote, 'rev-parse', 'main'), tip);
  });

  it('smart scan goes on when only old commits have malware; a failed check is reported', async () => {
    const realFetch = global.fetch;
    global.fetch = async (url) => {
      const p = url.replace('https://api.github.com', '');
      const data = p.startsWith('/users/u/repos')
        ? Array.from({ length: 12 }, (_, i) => ({ full_name: `u/r${i}`, default_branch: 'main', size: 1, permissions: { push: i !== 0 } }))
        : p.startsWith('/user/repos') ? [] : p === '/user' ? { login: 'x' } : p === '/users/u' ? { type: 'User' } : { tree: [] };
      return { ok: true, status: 200, json: async () => data };
    };
    try {
      const sizes = [];
      const res = await scanGitHubUser('u', {
        token: 't',
        onBatch: (n) => sizes.push(n),
        history: async (repo) => {
          if (repo === 'u/r1') throw new Error('offline');
          return { scan: { commits: [], infected: repo === 'u/r0' ? [{}] : [], infectedCommits: [] } };
        }
      });
      assert.deepStrictEqual(sizes, [10, 2]);
      assert.strictEqual(res.results[0].canPush, false);
      assert.strictEqual(res.results[1].historyError, 'offline');
      assert.strictEqual(res.results[2].canPush, true);
    } finally { global.fetch = realFetch; }
  });

  it('the token is only in the environment and only for github.com', () => {
    const env = gitEnv('secret-token');
    const keys = Object.keys(env).filter(k => env[k].includes('Authorization'));
    assert.strictEqual(keys.length, 1);
    assert.strictEqual(env[keys[0].replace('VALUE', 'KEY')], 'http.https://github.com/.extraheader');
  });
});
