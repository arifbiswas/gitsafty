/**
 * Finds the commits that contain CONFIRMED malware in the whole git history
 * (all branches and tags) and rewrites the history without it.
 *
 * Safety rules:
 *   - Scanning never changes anything.
 *   - Only CONFIRMED findings are removed, with the same repair as a normal scan:
 *     the malware is taken out of the commit, the real code in it is kept.
 *     A commit is dropped only when nothing but malware was in it.
 *   - A full backup (git bundle) is made and verified before any branch moves.
 *   - The new history is scanned again first. Malware left = nothing is changed.
 *   - Pushing uses --force-with-lease, so newer commits of others are never overwritten.
 *   - Uncommitted work that has nothing to do with the malware is not touched.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { detectMalware, CONFIRMED } = require('./rules/malware');
const { applyRepairs, relatedMalwareFiles, scanFilesOnDisk, removeConfirmedMalware } = require('./malwareCleaner');
const { colors } = require('./reporter');

const MAX_BLOB_BYTES = 32 * 1024 * 1024;
const BATCH_BYTES = 64 * 1024 * 1024;
const BATCH_COUNT = 5000;
const CLEAN_REMOTE_REFS = 'refs/gitsafty/clean/';

// Git data is handled as latin1, so file names and messages in any encoding
// keep their exact bytes. Only names shown or scanned are decoded.
const toUtf8 = (s) => Buffer.from(s, 'latin1').toString('utf8');
const toRaw = (s) => Buffer.from(s, 'utf8').toString('latin1');

function run(cwd, args, { input, env } = {}) {
  const r = spawnSync('git', args, {
    cwd,
    input: input === undefined ? undefined : (Buffer.isBuffer(input) ? input : Buffer.from(input, 'latin1')),
    maxBuffer: 1024 * 1024 * 1024,
    env: { ...process.env, GIT_NO_REPLACE_OBJECTS: '1', ...env }
  });
  if (r.error) throw r.error;
  return { ok: r.status === 0, out: r.stdout, err: r.stderr.toString('utf8').trim() };
}

function git(cwd, args, opts) {
  const r = run(cwd, args, opts);
  if (!r.ok) throw new Error(`git ${args[0]} failed: ${r.err}`);
  return r.out.toString('latin1');
}

const lines = (text) => text.split('\n').filter(Boolean);

/** Is commit b part of the history of a? */
const contains = (cwd, a, b) => run(cwd, ['merge-base', '--is-ancestor', b, a]).ok;

/** Branches, tags and remote branches: [{ ref, oid, type }] */
function listRefs(cwd) {
  return lines(git(cwd, ['for-each-ref', '--format=%(objectname) %(objecttype) %(symref) %(refname)', 'refs/heads', 'refs/tags', 'refs/remotes']))
    .map((l) => {
      const [oid, type, symref, ...ref] = l.split(' ');
      return { oid, type, symref, ref: ref.join(' ') };
    })
    .filter(r => !r.symref);
}

/** Reads blobs in batches, so a big history does not fill the memory. */
function readBlobs(cwd, oids, onBlob) {
  if (!oids.length) return;
  const sizes = lines(git(cwd, ['cat-file', '--batch-check'], { input: oids.join('\n') + '\n' })).map(l => l.split(' '));
  let batch = [];
  let bytes = 0;
  const flush = () => {
    if (!batch.length) return;
    const r = run(cwd, ['cat-file', '--batch'], { input: batch.join('\n') + '\n' });
    if (!r.ok) throw new Error(`git cat-file failed: ${r.err}`);
    let pos = 0;
    for (const oid of batch) {
      const nl = r.out.indexOf(10, pos);
      const size = Number(r.out.toString('latin1', pos, nl).split(' ')[2]);
      onBlob(oid, r.out.subarray(nl + 1, nl + 1 + size));
      pos = nl + 1 + size + 1;
    }
    batch = [];
    bytes = 0;
  };
  for (const [oid, type, size] of sizes) {
    if (type !== 'blob' || Number(size) > MAX_BLOB_BYTES) continue;
    if (bytes + Number(size) > BATCH_BYTES || batch.length >= BATCH_COUNT) flush();
    batch.push(oid);
    bytes += Number(size);
  }
  flush();
}

/** Every file version in the history: Map<blob, Map<path, Set<commit that added it>>> */
function fileVersions(cwd, commits) {
  const versions = new Map();
  if (!commits.length) return versions;
  const out = git(cwd, ['diff-tree', '--stdin', '--root', '-r', '-m', '-z', '--raw', '--no-abbrev', '--no-renames'], { input: commits.join('\n') + '\n' });
  const tokens = out.split('\0');
  let commit = null;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (!t.startsWith(':')) {
      const m = t.match(/^\s*([0-9a-f]{40,64})/);
      if (m) commit = m[1];
      continue;
    }
    const [, mode, , blob] = t.split(' ');
    const file = tokens[++i];
    if (!/^100/.test(mode)) continue; // deleted, symlink or submodule
    if (!versions.has(blob)) versions.set(blob, new Map());
    const paths = versions.get(blob);
    if (!paths.has(file)) paths.set(file, new Set());
    paths.get(file).add(commit);
  }
  return versions;
}

/**
 * @param {string} cwd repo root
 * @param {string[]} [tips] commits / refs to scan (default: all branches, tags, remote branches)
 */
function scanHistory(cwd, tips) {
  const from = tips || ['--branches', '--tags', '--remotes'];
  const commits = lines(git(cwd, ['rev-list', '--topo-order', '--reverse', ...from, '--']));
  const versions = fileVersions(cwd, commits);
  const infected = [];
  readBlobs(cwd, [...versions.keys()], (blob, buffer) => {
    for (const [file, addedBy] of versions.get(blob)) {
      const findings = detectMalware(toUtf8(file), buffer).filter(f => f.verdict === CONFIRMED);
      if (!findings.length) continue;
      const fixable = findings.some(f => f.remedy.type !== 'manual' && f.remedy.type !== 'covered');
      infected.push({ blob, file, name: toUtf8(file), content: Buffer.from(buffer), findings, fixable, commits: [...addedBy] });
    }
  });

  const order = new Map(commits.map((c, i) => [c, i]));
  const byCommit = new Map();
  for (const v of infected) {
    for (const c of v.commits) {
      if (!byCommit.has(c)) byCommit.set(c, new Set());
      byCommit.get(c).add(v.name);
    }
  }
  const list = [...byCommit].sort((a, b) => order.get(a[0]) - order.get(b[0])).map(([oid, files]) => {
    const [author, date, subject] = toUtf8(git(cwd, ['show', '-s', '--no-show-signature', '--encoding=UTF-8', '--format=%an%x00%ad%x00%s', '--date=short', oid, '--'])).trim().split('\0');
    return { oid, author, date, subject, files: [...files].sort() };
  });
  return { commits, infected, infectedCommits: list };
}

/** Why the history can't be rewritten right now, or null. */
function blockedReason(cwd) {
  if (isShallow(cwd)) return 'This is a shallow clone. Run: git fetch --unshallow';
  const gitDir = path.resolve(cwd, toUtf8(git(cwd, ['rev-parse', '--git-dir'])).trim());
  if (['rebase-merge', 'rebase-apply', 'MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'BISECT_LOG'].some(f => fs.existsSync(path.join(gitDir, f)))) {
    return 'A merge, rebase, cherry-pick, revert or bisect is not finished. Finish or abort it first.';
  }
  if (!run(cwd, ['symbolic-ref', '-q', 'HEAD']).ok) return 'You are not on a branch (detached HEAD). Run: git switch <branch>';
  if (lines(git(cwd, ['worktree', 'list', '--porcelain'])).filter(l => l.startsWith('worktree ')).length > 1) {
    return 'This repo has extra git worktrees. Remove them first: git worktree list';
  }
  return null;
}

/** Returns a function: tree id -> tree id without malware. */
function treeCleaner(cwd, infected) {
  const bad = new Map(infected.filter(v => v.fixable).map(v => [`${v.blob} ${v.file}`, v]));
  const repairs = new Map();
  const trees = new Map();

  const repair = (v) => {
    const key = `${v.blob} ${v.file}`;
    if (!repairs.has(key)) {
      const plan = applyRepairs(v.name, v.content, v.findings);
      const good = plan.mode === 'repair' && !detectMalware(v.name, plan.content).some(f => f.verdict === CONFIRMED);
      repairs.set(key, good ? git(cwd, ['hash-object', '-w', '--stdin'], { input: plan.content }).trim() : null);
    }
    return repairs.get(key);
  };

  return (tree) => {
    if (trees.has(tree)) return trees.get(tree);
    const entries = new Map();
    for (const e of git(cwd, ['ls-tree', '-r', '-z', tree]).split('\0').filter(Boolean)) {
      const tab = e.indexOf('\t');
      const [mode, type, oid] = e.slice(0, tab).split(' ');
      entries.set(e.slice(tab + 1), { mode, type, oid });
    }
    const edits = new Map(); // path -> new blob, or null = delete
    const findings = [];
    for (const [file, e] of entries) {
      const v = bad.get(`${e.oid} ${file}`);
      if (!v || !/^100/.test(e.mode)) continue;
      edits.set(file, repair(v));
      findings.push(...v.findings);
    }
    // Files a malicious IDE task launches are part of the malware.
    const related = relatedMalwareFiles(findings, (p) => {
      const e = entries.get(toRaw(p));
      return e && e.type === 'blob' ? run(cwd, ['cat-file', 'blob', e.oid]).out : null;
    });
    for (const p of related) if (entries.has(toRaw(p))) edits.set(toRaw(p), null);

    let result = tree;
    if (edits.size) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitsafty-idx-'));
      try {
        const env = { GIT_INDEX_FILE: path.join(dir, 'index') };
        git(cwd, ['read-tree', tree], { env });
        const zero = '0'.repeat(tree.length);
        const input = [...edits].map(([file, blob]) => (blob ? `${entries.get(file).mode} ${blob}\t${file}\0` : `0 ${zero}\t${file}\0`)).join('');
        git(cwd, ['update-index', '-z', '--index-info'], { env, input });
        result = git(cwd, ['write-tree'], { env }).trim();
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
    trees.set(tree, result);
    return result;
  };
}

/** Header lines of a raw commit/tag, without its signature (a rewritten object can't keep it). */
function splitObject(raw) {
  const end = raw.indexOf('\n\n');
  const header = (end < 0 ? raw : raw.slice(0, end)).split('\n');
  const out = [];
  let skipping = false;
  let signed = false;
  for (const l of header) {
    if (l.startsWith(' ')) { if (!skipping) out.push(l); continue; }
    skipping = /^gpgsig(-sha256)? /.test(l);
    if (skipping) signed = true; else out.push(l);
  }
  return { header: out, body: end < 0 ? '\n' : raw.slice(end), signed };
}

/** Rewrites the commits (oldest first). @returns {{ map: Map<string,string>, ... }} old id -> new id */
function rewriteCommits(cwd, commits, infected) {
  const cleanTree = treeCleaner(cwd, infected);
  const map = new Map();
  const treeOf = new Map(); // original commit -> [original tree, clean tree]
  let rewritten = 0;
  let dropped = 0;
  let signatures = 0;
  for (const oid of commits) {
    const { header, body, signed } = splitObject(git(cwd, ['cat-file', 'commit', oid]));
    const tree = header[0].slice(5);
    const parents = header.filter(l => l.startsWith('parent ')).map(l => l.slice(7));
    const newTree = cleanTree(tree);
    treeOf.set(oid, [tree, newTree]);
    const newParents = [...new Set(parents.map(p => map.get(p)))];
    if (tree === newTree && parents.every((p, i) => p === newParents[i])) { map.set(oid, oid); continue; }

    // Only malware was changed in this commit: nothing is left of it.
    if (parents.length === 1) {
      const [parentTree, parentClean] = treeOf.get(parents[0]);
      if (tree !== parentTree && newTree === parentClean) {
        map.set(oid, newParents[0]);
        dropped++;
        continue;
      }
    }
    const rest = header.slice(1).filter(l => !l.startsWith('parent '));
    const raw = [`tree ${newTree}`, ...newParents.map(p => `parent ${p}`), ...rest].join('\n') + body;
    map.set(oid, git(cwd, ['hash-object', '-t', 'commit', '-w', '--stdin'], { input: raw }).trim());
    rewritten++;
    if (signed) signatures++;
  }
  return { map, rewritten, dropped, signatures };
}

/** New id for what a ref points to (annotated tags are written again). */
function mapRefTarget(cwd, oid, type, map) {
  if (type === 'commit') return map.get(oid) || oid;
  if (type !== 'tag') return oid;
  const { header, body } = splitObject(git(cwd, ['cat-file', 'tag', oid]));
  const target = header[0].slice(7);
  const newTarget = mapRefTarget(cwd, target, header[1].slice(5), map);
  if (newTarget === target) return oid;
  const sig = body.search(/^-----BEGIN (PGP|SSH) (SIGNATURE|MESSAGE)-----/m);
  const raw = [`object ${newTarget}`, ...header.slice(1)].join('\n') + (sig < 0 ? body : body.slice(0, sig));
  return git(cwd, ['hash-object', '-t', 'tag', '-w', '--stdin'], { input: raw }).trim();
}

function writeBackupBundle(cwd, backupTo) {
  const gitDir = path.resolve(cwd, toUtf8(git(cwd, ['rev-parse', '--git-common-dir'])).trim());
  const dir = backupTo || path.join(gitDir, 'gitsafty-history-backup');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}.bundle`);
  git(cwd, ['bundle', 'create', file, '--all']);
  git(cwd, ['bundle', 'verify', file]);
  return file;
}

/**
 * Removes the malware from every commit. Throws (and changes no branch) when it is not safe.
 * @param {string} cwd repo root
 * @param {object} [scan] result of scanHistory
 * @param {{ tipIsCleanup?: boolean, keepBehind?: boolean, backupTo?: string }} [opts] tipIsCleanup: the current commit is the
 *   cleanup commit of commitCleanFiles. keepBehind: do not bring the current branch up to date.
 *   backupTo: folder for the backup (default: inside .git).
 */
function cleanHistory(cwd, scan = scanHistory(cwd), { tipIsCleanup = false, keepBehind = false, backupTo } = {}) {
  const reason = blockedReason(cwd);
  if (reason) throw new Error(reason);
  if (!scan.infected.some(v => v.fixable)) return { changed: false, refs: [], rewritten: 0, dropped: 0, signatures: 0, backup: null, cleanupCommit: null, needPull: [] };

  const refs = listRefs(cwd);
  const { map, rewritten, dropped, signatures } = rewriteCommits(cwd, scan.commits, scan.infected);
  const head = git(cwd, ['symbolic-ref', 'HEAD']).trim();
  const cleaned = refs.map(r => ({ ...r, newOid: mapRefTarget(cwd, r.oid, r.type, map) }));
  const tip = cleaned.find(r => r.ref === head);
  const cleanupCommit = tipIsCleanup ? tip.newOid : null;

  // Compare the cleaned histories: this also works when only the push failed last time.
  const needPull = [];
  for (const r of cleaned.filter(x => x.newOid !== x.oid)) {
    const { branch } = remoteBranch(cwd, r.ref);
    const local = branch && cleaned.find(x => x.ref === `refs/heads/${branch}`);
    if (!local || contains(cwd, local.newOid, r.newOid)) continue;
    // Both have commits the other one misses: each side is cleaned on its own, nothing is merged.
    if (!contains(cwd, r.newOid, local.newOid) || (keepBehind && local.ref === head)) {
      needPull.push(toUtf8(branch));
      continue;
    }
    local.newOid = r.newOid; // only behind: take the newer commits along
  }
  const moved = cleaned.filter(r => r.newOid !== r.oid);

  const left = moved.length ? scanHistory(cwd, moved.map(r => r.newOid)).infected.filter(v => v.fixable) : [];
  if (left.length) throw new Error(`Malware is still in the cleaned history (${left[0].name}). Nothing was changed.`);

  const backup = writeBackupBundle(cwd, backupTo);

  // Remote branches are only known to this repo: keep their clean copy under our own ref.
  const updates = moved.map((r) => {
    if (!r.ref.startsWith('refs/remotes/')) return `update ${r.ref} ${r.newOid} ${r.oid}`;
    return `update ${CLEAN_REMOTE_REFS}${r.ref.slice(13)} ${r.newOid}`;
  });
  const current = moved.find(r => r.ref === head);
  // Files on disk first: git refuses this step when it would overwrite something.
  if (current) {
    run(cwd, ['update-index', '-q', '--refresh']);
    git(cwd, ['read-tree', '-m', '-u', current.oid, current.newOid]);
  }
  try {
    git(cwd, ['update-ref', '-m', 'gitsafty: remove malware from history', '--stdin'], { input: updates.join('\n') + '\n' });
  } catch (err) {
    if (current) run(cwd, ['read-tree', '-m', '-u', current.newOid, current.oid]);
    throw err;
  }
  return { changed: true, refs: moved, rewritten, dropped, signatures, backup, cleanupCommit, needPull };
}

const quote = (s) => (/^[\w./:@=+-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);

/** Folders whose deleted files belong to a cleanup (malware lives in IDE folders). */
const IDE_FOLDER = /(^|\/)(\.vscode|\.idea|\.cursor)\//;

/**
 * Removes malware from the files on disk and commits that cleanup.
 * Other uncommitted work is never committed: it stays as it is.
 * @returns {{ committed: string[], kept: string[] }}
 */
function commitCleanFiles(cwd, scan) {
  const onDisk = git(cwd, ['ls-files', '-z', '-c', '-o', '--exclude-standard']).split('\0').filter(Boolean).map(toUtf8);
  const bad = scanFilesOnDisk(onDisk, cwd).filter(f => f.verdict === CONFIRMED).map(f => f.filePath);
  if (bad.length) {
    const failed = removeConfirmedMalware(bad, cwd, { reason: 'clean-history' }).results.filter(r => r.action === 'failed');
    if (failed.length) throw new Error(`Could not clean ${failed[0].file}: ${failed[0].error}`);
  }

  const known = new Set(scan.infected.map(v => v.file));
  const changes = git(cwd, ['diff', '--name-status', '--no-renames', '--no-ext-diff', '-z', 'HEAD']).split('\0').filter(Boolean);
  const mine = [];
  const kept = [];
  for (let i = 0; i < changes.length; i += 2) {
    const [status, file] = [changes[i], changes[i + 1]];
    let cleanup = status === 'D' && (known.has(file) || IDE_FOLDER.test(file));
    if (!cleanup && (status === 'D' || status === 'M')) {
      const old = run(cwd, ['cat-file', 'blob', `HEAD:${toUtf8(file)}`]);
      cleanup = old.ok && detectMalware(toUtf8(file), old.out).some(f => f.verdict === CONFIRMED);
    }
    (cleanup ? mine : kept).push(file);
  }
  if (mine.length) {
    // No project hooks here: in an infected repo they may be part of the malware.
    const noHooks = fs.mkdtempSync(path.join(os.tmpdir(), 'gitsafty-hooks-'));
    try {
      git(cwd, ['--literal-pathspecs', '-c', `core.hooksPath=${noHooks}`, 'commit', '-q', '--no-verify', '--no-gpg-sign', '--only',
        '-m', 'security: remove injected malware', '--pathspec-from-file=-', '--pathspec-file-nul'], { input: mine.join('\0') + '\0' });
    } finally {
      fs.rmSync(noHooks, { recursive: true, force: true });
    }
  }
  return { committed: mine.map(toUtf8), kept: kept.map(toUtf8) };
}

/**
 * Brings the current branch up to date when it only misses commits of its remote branch.
 * @returns {boolean} false when uncommitted changes are in the way (nothing is changed then)
 */
function fastForward(cwd) {
  const branch = git(cwd, ['symbolic-ref', 'HEAD']).trim().slice('refs/heads/'.length);
  for (const r of listRefs(cwd).filter(x => remoteBranch(cwd, x.ref).branch === branch)) {
    const behind = git(cwd, ['rev-parse', 'HEAD']).trim() !== r.oid && run(cwd, ['merge-base', '--is-ancestor', 'HEAD', r.oid]).ok;
    if (!behind) continue;
    const m = run(cwd, ['read-tree', '-m', '-u', 'HEAD', r.oid]);
    if (!m.ok) return false;
    git(cwd, ['update-ref', '-m', 'gitsafty: fast-forward', 'HEAD', r.oid]);
  }
  return true;
}

const isShallow = (cwd) => git(cwd, ['rev-parse', '--is-shallow-repository']).trim() === 'true';

/** Gets the newest commits of every remote, and the old ones a shallow clone misses. */
function fetchAll(cwd) {
  let f = run(cwd, ['fetch', '--all', '--quiet']);
  for (const remote of lines(git(cwd, ['remote'])).map(toUtf8)) {
    if (f.ok && isShallow(cwd)) f = run(cwd, ['fetch', '--quiet', '--unshallow', remote]);
  }
  if (!f.ok) throw new Error(`Could not reach the remote, the git history was not changed. Clean only this PC with: gitsafty clean-history --no-push\n${f.err}`);
}

/** refs/remotes/<remote>/<branch> -> { remote, branch } (remote names may contain "/") */
function remoteBranch(cwd, ref) {
  const remote = ref.startsWith('refs/remotes/') && lines(git(cwd, ['remote'])).find(n => ref.startsWith(`refs/remotes/${n}/`));
  return remote ? { remote, branch: ref.slice(`refs/remotes/${remote}/`.length) } : {};
}

/**
 * The pushes that replace the infected history on the remotes. Only branches and
 * tags the remote already has. The lease makes git refuse when somebody pushed in
 * the meantime, so no work of others is overwritten.
 * @param {object} result of cleanHistory
 * @param {object} [env] extra environment for git (login)
 * @returns {Array<{ name: string, args: string[] }>}
 */
function pushPlan(cwd, result, env) {
  const locals = new Map(listRefs(cwd).map(r => [r.ref, r.oid]));
  const plan = [];
  for (const r of result.refs) {
    const { remote, branch } = remoteBranch(cwd, r.ref);
    if (!remote) continue;
    // A local branch that misses commits of the remote is not pushed: that would delete them.
    const mine = locals.get(`refs/heads/${branch}`);
    const local = mine && contains(cwd, mine, r.newOid) ? `refs/heads/${branch}` : null;
    const source = local || `${CLEAN_REMOTE_REFS}${r.ref.slice(13)}`;
    // Work that was never pushed goes through the normal push checks (secrets, .env).
    const own = local ? lines(git(cwd, ['rev-list', local, '--not', r.newOid])).filter(c => c !== result.cleanupCommit) : [];
    plan.push({
      name: toUtf8(`${remote}/${branch}`),
      args: ['push', ...(own.length ? [] : ['--no-verify']), `--force-with-lease=refs/heads/${branch}:${r.oid}`, remote, `${source}:refs/heads/${branch}`].map(toUtf8)
    });
  }
  const tags = result.refs.filter(r => r.ref.startsWith('refs/tags/'));
  for (const remote of tags.length ? lines(git(cwd, ['remote'])) : []) {
    const there = new Set(lines(git(cwd, ['ls-remote', '--tags', remote], { env })).map(l => l.split('\t').join(' ')));
    for (const t of tags.filter(x => there.has(`${x.oid} ${x.ref}`))) {
      plan.push({
        name: toUtf8(`tag ${t.ref.slice(10)}`),
        args: ['push', '--no-verify', `--force-with-lease=${t.ref}:${t.oid}`, remote, `${t.ref}:${t.ref}`].map(toUtf8)
      });
    }
  }
  return plan;
}

function printScan(scan) {
  const { dim, reset, red, green, yellow, bold } = colors;
  if (!scan.infected.length) {
    console.log(`\n${green}${bold}✔ No confirmed malware in the history${reset} ${dim}(${scan.commits.length} commits checked)${reset}\n`);
    return;
  }
  console.log(`\n${red}${bold}✖ ${scan.infectedCommits.length} of ${scan.commits.length} commits added malware:${reset}\n`);
  for (const c of scan.infectedCommits) {
    console.log(`  ${yellow}${c.oid.slice(0, 8)}${reset} ${c.date}  ${bold}${c.author}${reset}  ${dim}${c.subject}${reset}`);
    for (const f of c.files) console.log(`      ${red}${f}${reset}`);
  }
  const authors = [...new Set(scan.infectedCommits.map(c => c.author))];
  console.log(`\n  ${dim}Commits by: ${authors.join(', ')}. Malware often adds itself to normal commits, so scan the PCs these came from.${reset}`);
  const manual = [...new Set(scan.infected.filter(v => !v.fixable).map(v => v.name))];
  if (manual.length) console.log(`  ${yellow}⚠ Can't be removed automatically, check by hand: ${manual.join(', ')}${reset}`);
}

function printCleaned(r, files) {
  const { dim, reset, green, yellow, bold } = colors;
  console.log(`\n${green}${bold}✔ History cleaned and scanned again${reset}`);
  console.log(`  ${r.rewritten} commit(s) rewritten, ${r.dropped} removed (nothing but malware in them)`);
  if (files.committed.length) console.log(`  Cleaned files saved in git: ${files.committed.join(', ')}`);
  if (files.kept.length) console.log(`  ${yellow}Your other uncommitted changes were left as they are (${files.kept.length} file(s)).${reset}`);
  if (r.needPull.length) console.log(`  ${yellow}Not up to date with the remote: ${r.needPull.join(', ')}. Run git pull there when this is done.${reset}`);
  if (r.signatures) console.log(`  ${yellow}${r.signatures} commit signature(s) removed: a changed commit can't keep its signature.${reset}`);
  if (r.backup) console.log(`  ${dim}Backup of the old history (contains the malware): ${r.backup}${reset}`);
}

/** Runs the pushes. @returns {boolean} true when every remote branch and tag is clean */
function pushClean(cwd, plan) {
  const { reset, green, yellow, bold, cyan } = colors;
  const failed = [];
  console.log('');
  for (const p of plan) {
    const r = spawnSync('git', p.args, { cwd, stdio: ['inherit', 'pipe', 'pipe'], encoding: 'utf8' });
    if (r.status === 0) {
      console.log(`  ${green}✔ Pushed ${p.name}${reset}`);
    } else {
      failed.push(p);
      console.log(`  ${yellow}✖ Could not push ${p.name}${reset}\n${`${r.stdout || ''}${r.stderr || ''}`.trim().split('\n').slice(-12).map(l => `      ${l}`).join('\n')}`);
    }
  }
  if (failed.length) {
    console.log(`\n${yellow}${bold}The remote still has malware in: ${failed.map(p => p.name).join(', ')}${reset}`);
    console.log('  Protected branch? Allow force pushes for it in the repo settings (or ask the owner). Then run this command again, or:');
    for (const p of failed) console.log(`  ${cyan}git ${p.args.map(quote).join(' ')}${reset}`);
  }
  return !failed.length;
}

/**
 * CLI entry: one question, then everything is done: clean the files, commit,
 * clean the history, push. Without a way to ask (and without yes) it only reports.
 * @param {{ scanOnly?: boolean, yes?: boolean, push?: boolean, ask?: (q: string) => Promise<string> }} [opts]
 * @returns {Promise<number>} exit code (0 = clean, 1 = malware left)
 */
async function runHistoryClean(target, { scanOnly = false, yes = false, push = true, ask } = {}) {
  const { dim, reset, green, yellow, bold, cyan } = colors;
  const top = run(path.resolve(target), ['rev-parse', '--show-toplevel']);
  if (!top.ok) throw new Error(`Not a git project: ${target}`);
  const cwd = top.out.toString('utf8').replace(/\r?\n$/, '');
  const willPush = push && !scanOnly && lines(git(cwd, ['remote'])).length > 0;
  const canClean = !scanOnly && (yes || !!ask);

  if (willPush && canClean) {
    console.log(`${dim}Getting the newest commits from the remote...${reset}`);
    fetchAll(cwd);
  }
  console.log(`${cyan}Checking every commit of ${cwd} ...${reset}`);
  let scan = scanHistory(cwd);
  printScan(scan);
  if (!scan.infected.length) return 0;
  if (!scan.infected.some(v => v.fixable)) return 1;
  if (!canClean) {
    console.log(`\n  Nothing was changed. Remove it: ${cyan}gitsafty clean-history${scanOnly ? '' : ' --yes'}${reset}\n`);
    return 1;
  }
  const reason = blockedReason(cwd);
  if (reason) {
    console.log(`\n${yellow}${bold}Can't clean the history yet.${reset} ${reason}\n`);
    return 1;
  }
  if (!yes) {
    console.log(`\n${bold}GitSafty will now:${reset}`);
    console.log('  1. Remove the malware from your files and from every old commit (your code is kept, a backup is made first)');
    if (willPush) console.log(`  2. Replace the history on the remote ${yellow}(force push)${reset}. Commits you did not push yet go along.`);
    console.log(`  Commit ids change${willPush ? ', so everyone else on this project must clone it again' : ''}.`);
    if (!/^(y(es)?)?$/i.test((await ask(`${bold}${cyan}? Do it? (Enter = yes, n = no): ${reset}`)).trim())) {
      console.log(`${dim}The git history was not changed.${reset}\n`);
      return 1;
    }
  }

  const upToDate = fastForward(cwd);
  const before = git(cwd, ['rev-parse', 'HEAD']).trim();
  const files = commitCleanFiles(cwd, scan);
  if (git(cwd, ['rev-parse', 'HEAD']).trim() !== before) scan = scanHistory(cwd);
  const result = cleanHistory(cwd, scan, { tipIsCleanup: files.committed.length > 0, keepBehind: !upToDate });
  printCleaned(result, files);
  if (run(cwd, ['rev-parse', '-q', '--verify', 'refs/stash']).ok) {
    console.log(`  ${yellow}⚠ You have a git stash. It keeps old commits on this PC: git stash list${reset}`);
  }

  const plan = pushPlan(cwd, result);
  if (!plan.length) { console.log(''); return 0; }
  if (!willPush) {
    console.log(`\n${yellow}${bold}Not pushed: the remote still has the malware.${reset} Push it with:`);
    for (const p of plan) console.log(`  ${cyan}git ${p.args.map(quote).join(' ')}${reset}`);
    console.log('');
    return 1;
  }
  if (!pushClean(cwd, plan)) { console.log(''); return 1; }
  console.log(`\n${green}${bold}✔ Done: the malware is gone from this project and its remote.${reset}`);
  console.log(`${bold}So it does not come back:${reset}`);
  console.log('  - Everyone else deletes their old copy and clones again. A push from an old copy brings the malware back.');
  console.log('  - Scan the PCs of the people listed above: gitsafty full-scan <folder>. Then change the passwords and tokens used there.');
  console.log(`  ${dim}Forks, pull requests and GitHub's cache can still show old commits. GitHub Support can remove those.${reset}\n`);
  return 0;
}

module.exports = { scanHistory, cleanHistory, pushPlan, runHistoryClean };
