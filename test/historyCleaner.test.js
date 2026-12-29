const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { scanHistory, cleanHistory, pushCommands } = require('../src/historyCleaner');

// Built at runtime, so this file does not match the malware rules itself.
const REAL = "module.exports = { content: ['./src/**/*.js'] };";
const LOADER = ['glo', "bal['!']='9-1';var _$_1e42=(function(l,e){var h=l.length;return h})('x',1);glo", "bal['r']=require;"].join('');
const INFECTED = REAL + ' '.repeat(500) + LOADER + '\n';
const TASKS = JSON.stringify({
  version: '2.0.0',
  tasks: [{ label: 'x', type: 'shell', command: 'node .vscode/payload', hide: true, presentation: { reveal: 'never' }, runOptions: { runOn: 'folderOpen' } }]
});

describe('History cleaner', () => {
  let box, repo, remote;
  let env;
  const git = (...a) => execFileSync('git', a, { cwd: repo, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  const write = (f, c) => { fs.mkdirSync(path.dirname(path.join(repo, f)), { recursive: true }); fs.writeFileSync(path.join(repo, f), c); };
  const commit = (m) => { git('add', '-A'); git('commit', '-q', '-m', m); return git('rev-parse', 'HEAD'); };

  beforeEach(() => {
    box = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-hist-'));
    repo = path.join(box, 'repo');
    remote = path.join(box, 'remote.git');
    // An empty file, not os.devNull: git on Windows can't read that as a config file.
    const noConfig = path.join(box, 'empty.gitconfig');
    fs.writeFileSync(noConfig, '');
    env = { ...process.env, GIT_CONFIG_GLOBAL: noConfig, GIT_CONFIG_SYSTEM: noConfig };
    fs.mkdirSync(repo);
    git('init', '-q', '-b', 'main');
    git('init', '-q', '--bare', remote);
    for (const [k, v] of [['user.name', 'Dev'], ['user.email', 'dev@example.com'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false']]) git('config', k, v);
    git('remote', 'add', 'origin', remote);
  });
  afterEach(() => fs.rmSync(box, { recursive: true, force: true }));

  it('removes malware from every branch and tag, keeps real code, and the push commands work', () => {
    write('a.config.js', REAL + '\n');
    const first = commit('first');
    write('a.config.js', INFECTED);
    write('খাতা.txt', 'real work\n');
    const bad = commit('feature + malware ✓');
    git('tag', '-a', 'v1', '-m', 'release');
    write('.vscode/tasks.json', TASKS);
    write('.vscode/payload', 'payload();\n');
    commit('ide task');
    git('checkout', '-q', '-b', 'side', bad);
    write('side.txt', 'side\n');
    commit('side work');
    git('checkout', '-q', 'main');
    git('merge', '-q', '--no-ff', '-m', 'merge side', 'side');
    git('push', '-q', 'origin', 'main', 'side', 'v1');
    git('branch', '-q', '-D', 'side'); // now only on the remote
    write('untracked.txt', 'mine');

    const scan = scanHistory(repo);
    assert.ok(scan.infectedCommits.some(c => c.oid === bad && c.files.includes('a.config.js')));
    const before = git('rev-parse', 'HEAD');
    const r = cleanHistory(repo, scan);

    assert.strictEqual(git('status', '--porcelain'), '?? untracked.txt');
    assert.strictEqual(fs.readFileSync(path.join(repo, 'a.config.js'), 'utf8'), REAL + '\n');
    assert.strictEqual(fs.readFileSync(path.join(repo, 'খাতা.txt'), 'utf8'), 'real work\n');
    assert.ok(!fs.existsSync(path.join(repo, '.vscode', 'payload')));
    assert.strictEqual(git('rev-list', '--max-parents=0', 'HEAD'), first, 'clean commits before the malware keep their id');
    assert.match(git('log', '--format=%an %s'), /Dev feature \+ malware ✓/);
    assert.strictEqual(git('rev-list', '--merges', '--count', 'HEAD'), '1');
    git('fsck', '--strict');

    const cmds = pushCommands(repo, r.refs);
    assert.strictEqual(cmds.length, 3);
    for (const c of cmds) git(...c.split(' ').slice(1));
    assert.deepStrictEqual(scanHistory(remote).infected, []);
    assert.ok(git('ls-remote', 'origin', 'refs/heads/side'));

    const restored = path.join(box, 'restored');
    git('clone', '-q', r.backup, restored);
    assert.strictEqual(execFileSync('git', ['rev-parse', 'HEAD'], { cwd: restored, env, encoding: 'utf8' }).trim(), before);
  });

  it('drops a commit that only added malware', () => {
    write('a.config.js', REAL + '\n');
    commit('first');
    write('a.config.js', INFECTED);
    commit('only malware');
    write('b.txt', 'b\n');
    commit('real');
    const r = cleanHistory(repo);
    assert.strictEqual(r.dropped, 1);
    assert.deepStrictEqual(git('log', '--format=%s').split('\n'), ['real', 'first']);
  });

  it('changes nothing with uncommitted work, or when the remote has commits this branch misses', () => {
    write('a.config.js', INFECTED);
    commit('bad');
    write('b.txt', 'b\n');
    const tip = commit('newer');
    git('push', '-q', 'origin', 'main');
    write('b.txt', 'edited\n');
    assert.throws(() => cleanHistory(repo), /uncommitted changes/);
    assert.strictEqual(fs.readFileSync(path.join(repo, 'b.txt'), 'utf8'), 'edited\n');
    git('checkout', '-q', '--', 'b.txt');
    assert.strictEqual(git('rev-parse', 'HEAD'), tip);
    git('reset', '-q', '--hard', 'HEAD~1');
    assert.throws(() => cleanHistory(repo), /does not have all commits/);
  });

  it('a clean history is left alone', () => {
    write('a.config.js', REAL);
    const tip = commit('first');
    assert.strictEqual(cleanHistory(repo).changed, false);
    assert.strictEqual(git('rev-parse', 'HEAD'), tip);
  });
});
