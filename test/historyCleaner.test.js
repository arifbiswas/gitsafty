const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { scanHistory, cleanHistory, pushPlan, runHistoryClean } = require('../src/historyCleaner');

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

    const plan = pushPlan(repo, r);
    assert.deepStrictEqual(plan.map(p => p.name).sort(), ['origin/main', 'origin/side', 'tag v1']);
    for (const p of plan) git(...p.args);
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

  // Runs the whole command quietly, answering its question.
  const runAll = async (answer, opts) => {
    const log = console.log;
    const out = [];
    console.log = (...a) => out.push(a.join(' '));
    try { return { code: await runHistoryClean(repo, { ask: async () => answer, ...opts }), out: out.join('\n') }; } finally { console.log = log; }
  };

  it('one yes: cleans files, commits, cleans history and pushes; unfinished work stays untouched', async () => {
    write('a.config.js', INFECTED);
    write('work.txt', 'v1\n');
    write('staged.txt', 'v1\n');
    write('.vscode/settings.json', '{}');
    commit('bad');
    git('push', '-q', 'origin', 'main');
    fs.rmSync(path.join(repo, '.vscode'), { recursive: true });
    write('work.txt', 'half done\n');
    write('staged.txt', 'staged\n');
    git('add', 'staged.txt');

    const tip = git('rev-parse', 'HEAD');
    assert.strictEqual((await runAll('n')).code, 1);
    assert.strictEqual(git('rev-parse', 'HEAD'), tip, '"no" changes nothing');
    assert.strictEqual(fs.readFileSync(path.join(repo, 'a.config.js'), 'utf8'), INFECTED);

    const r = await runAll('y');
    assert.strictEqual(r.code, 0, r.out);
    assert.deepStrictEqual(scanHistory(remote).infected, []);
    assert.strictEqual(git('ls-remote', 'origin', 'refs/heads/main').split('\t')[0], git('rev-parse', 'HEAD'));
    assert.strictEqual(git('show', 'HEAD:a.config.js'), REAL);
    assert.strictEqual(git('ls-tree', '-r', '--name-only', 'HEAD', '.vscode'), '');
    assert.deepStrictEqual(git('status', '--porcelain').split('\n').map(l => l.trim().replace(/ +/, ' ')).sort(), ['M staged.txt', 'M work.txt']);
    assert.strictEqual(git('show', 'HEAD:work.txt'), 'v1');
    assert.strictEqual(git('show', ':staged.txt'), 'staged');
    assert.strictEqual((await runAll('y')).code, 0, 'second run: nothing to do');
  });

  it('takes newer remote commits along, and can be run again after a refused push', async () => {
    write('a.config.js', INFECTED);
    commit('bad');
    write('b.txt', 'b\n');
    commit('newer');
    git('push', '-q', 'origin', 'main');
    git('reset', '-q', '--hard', 'HEAD~1');

    execFileSync('git', ['config', 'receive.denyNonFastForwards', 'true'], { cwd: remote, env });
    const refused = await runAll('y');
    assert.strictEqual(refused.code, 1);
    assert.match(refused.out, /remote still has malware in: origin\/main/);
    assert.ok(scanHistory(remote).infected.length);

    execFileSync('git', ['config', 'receive.denyNonFastForwards', 'false'], { cwd: remote, env });
    const again = await runAll('y');
    assert.strictEqual(again.code, 0, again.out);
    assert.deepStrictEqual(scanHistory(remote).infected, []);
    assert.deepStrictEqual(git('log', '--format=%s', 'origin/main').split('\n'), ['newer', 'bad']);
  });

  it('local and remote have different commits: both are cleaned, no commit is lost', async () => {
    write('a.config.js', INFECTED);
    commit('bad');
    write('b.txt', 'b\n');
    commit('theirs');
    git('push', '-q', 'origin', 'main');
    git('reset', '-q', '--hard', 'HEAD~1');
    write('c.txt', 'c\n');
    commit('mine');
    const r = await runAll('');
    assert.strictEqual(r.code, 0, r.out);
    assert.match(r.out, /Run git pull/);
    assert.deepStrictEqual(scanHistory(repo).infected, []);
    assert.deepStrictEqual(scanHistory(remote).infected, []);
    assert.deepStrictEqual(git('log', '--format=%s', 'origin/main').split('\n'), ['theirs', 'bad']);
    assert.ok(git('log', '--format=%s').split('\n').includes('mine'));
    git('pull', '-q', '--no-rebase', '--no-edit', 'origin', 'main');
    assert.strictEqual(git('show', 'HEAD:b.txt') + git('show', 'HEAD:c.txt'), 'bc');
  });

  it('uncommitted changes in a file that is newer on the remote are kept, the remote is still cleaned', async () => {
    write('a.config.js', INFECTED);
    write('work.txt', 'v1\n');
    commit('bad');
    write('work.txt', 'v2\n');
    commit('newer');
    git('push', '-q', 'origin', 'main');
    git('reset', '-q', '--hard', 'HEAD~1');
    write('work.txt', 'half done\n');
    const r = await runAll('');
    assert.strictEqual(r.code, 0, r.out);
    assert.strictEqual(fs.readFileSync(path.join(repo, 'work.txt'), 'utf8'), 'half done\n');
    assert.deepStrictEqual(scanHistory(repo).infected, []);
    assert.deepStrictEqual(scanHistory(remote).infected, []);
    assert.strictEqual(git('show', 'origin/main:work.txt'), 'v2');
  });

  it('a shallow clone gets its old commits first', async () => {
    write('a.config.js', INFECTED);
    commit('bad');
    write('b.txt', 'b\n');
    commit('newer');
    git('push', '-q', 'origin', 'main');
    execFileSync('git', ['symbolic-ref', 'HEAD', 'refs/heads/main'], { cwd: remote, env });
    fs.rmSync(repo, { recursive: true, force: true });
    execFileSync('git', ['clone', '-q', '--depth', '1', require('url').pathToFileURL(remote).href, repo], { env });
    git('config', 'user.name', 'Dev');
    git('config', 'user.email', 'dev@example.com');
    const r = await runAll('');
    assert.strictEqual(r.code, 0, r.out);
    assert.deepStrictEqual(scanHistory(remote).infected, []);
  });

  it('a clean history is left alone', () => {
    write('a.config.js', REAL);
    const tip = commit('first');
    assert.strictEqual(cleanHistory(repo).changed, false);
    assert.strictEqual(git('rev-parse', 'HEAD'), tip);
  });
});
