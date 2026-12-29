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
 *   - Nothing is pushed. The exact push commands are printed instead.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { detectMalware, CONFIRMED } = require('./rules/malware');
const { applyRepairs, relatedMalwareFiles } = require('./malwareCleaner');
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
  if (git(cwd, ['rev-parse', '--is-shallow-repository']).trim() === 'true') return 'This is a shallow clone. Run: git fetch --unshallow';
  const gitDir = path.resolve(cwd, toUtf8(git(cwd, ['rev-parse', '--git-dir'])).trim());
  if (['rebase-merge', 'rebase-apply', 'MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'BISECT_LOG'].some(f => fs.existsSync(path.join(gitDir, f)))) {
    return 'A merge, rebase, cherry-pick, revert or bisect is not finished. Finish or abort it first.';
  }
  if (!run(cwd, ['symbolic-ref', '-q', 'HEAD']).ok) return 'You are not on a branch (detached HEAD). Run: git switch <branch>';
  if (git(cwd, ['status', '--porcelain', '--untracked-files=no']).trim()) return 'You have uncommitted changes. Commit them first (git stash also works).';
  if (lines(git(cwd, ['worktree', 'list', '--porcelain'])).filter(l => l.startsWith('worktree ')).length > 1) {
    return 'This repo has extra git worktrees. Remove them first: git worktree list';
  }
  // Rewriting a branch that misses remote commits would drop those commits on push.
  const refs = listRefs(cwd);
  for (const r of refs.filter(x => x.ref.startsWith('refs/remotes/'))) {
    const branch = r.ref.split('/').slice(3).join('/');
    const local = refs.find(x => x.ref === `refs/heads/${branch}`);
    if (local && !run(cwd, ['merge-base', '--is-ancestor', r.oid, local.oid]).ok) {
      return `Branch ${toUtf8(branch)} does not have all commits of ${toUtf8(r.ref.slice(13))}. Update it first: git switch ${toUtf8(branch)} && git pull`;
    }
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

function writeBackupBundle(cwd) {
  const gitDir = path.resolve(cwd, toUtf8(git(cwd, ['rev-parse', '--git-common-dir'])).trim());
  const dir = path.join(gitDir, 'gitsafty-history-backup');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}.bundle`);
  git(cwd, ['bundle', 'create', file, '--all']);
  git(cwd, ['bundle', 'verify', file]);
  return file;
}

/**
 * Removes the malware from every commit. Throws (and changes no branch) when it is not safe.
 * @param {string} cwd repo root
 * @param {object} [scan] result of scanHistory
 */
function cleanHistory(cwd, scan = scanHistory(cwd)) {
  const reason = blockedReason(cwd);
  if (reason) throw new Error(reason);
  if (!scan.infected.some(v => v.fixable)) return { changed: false, refs: [], rewritten: 0, dropped: 0, signatures: 0, backup: null };

  const refs = listRefs(cwd);
  const { map, rewritten, dropped, signatures } = rewriteCommits(cwd, scan.commits, scan.infected);
  const moved = refs.map(r => ({ ...r, newOid: mapRefTarget(cwd, r.oid, r.type, map) })).filter(r => r.newOid !== r.oid);

  const left = moved.length ? scanHistory(cwd, moved.map(r => r.newOid)).infected.filter(v => v.fixable) : [];
  if (left.length) throw new Error(`Malware is still in the cleaned history (${left[0].name}). Nothing was changed.`);

  const backup = writeBackupBundle(cwd);

  // Remote branches are only known to this repo: keep their clean copy under our own ref.
  const updates = moved.map((r) => {
    if (!r.ref.startsWith('refs/remotes/')) return `update ${r.ref} ${r.newOid} ${r.oid}`;
    return `update ${CLEAN_REMOTE_REFS}${r.ref.slice(13)} ${r.newOid}`;
  });
  const head = git(cwd, ['symbolic-ref', 'HEAD']).trim();
  const current = moved.find(r => r.ref === head);
  // Files on disk first: git refuses this step when it would overwrite something.
  if (current) git(cwd, ['read-tree', '-m', '-u', current.oid, current.newOid]);
  try {
    git(cwd, ['update-ref', '-m', 'gitsafty: remove malware from history', '--stdin'], { input: updates.join('\n') + '\n' });
  } catch (err) {
    if (current) run(cwd, ['read-tree', '-m', '-u', current.newOid, current.oid]);
    throw err;
  }
  return { changed: true, refs: moved, rewritten, dropped, signatures, backup };
}

const quote = (s) => (/^[\w./:@=+-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);

/**
 * Push commands for the cleaned refs. The lease makes git refuse when somebody
 * pushed in the meantime, so no work of others is overwritten.
 */
function pushCommands(cwd, refs) {
  const remotes = lines(git(cwd, ['remote'])).map(toUtf8);
  const all = refs.map(r => ({ ...r, ref: toUtf8(r.ref) }));
  const cmds = [];
  for (const r of all.filter(x => x.ref.startsWith('refs/remotes/'))) {
    const remote = remotes.find(n => r.ref.startsWith(`refs/remotes/${n}/`));
    if (!remote) continue;
    const branch = r.ref.slice(`refs/remotes/${remote}/`.length);
    const local = all.find(x => x.ref === `refs/heads/${branch}`);
    const source = local ? local.ref : `${CLEAN_REMOTE_REFS}${r.ref.slice(13)}`;
    cmds.push(`git push ${quote(`--force-with-lease=refs/heads/${branch}:${r.oid}`)} ${quote(remote)} ${quote(`${source}:refs/heads/${branch}`)}`);
  }
  const tags = all.filter(x => x.ref.startsWith('refs/tags/'));
  if (tags.length && remotes.length) {
    const remote = remotes.includes('origin') ? 'origin' : remotes[0];
    cmds.push(`git push --force ${quote(remote)} ${tags.map(t => quote(t.ref)).join(' ')}`);
  }
  return cmds;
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

function printCleaned(cwd, r) {
  const { dim, reset, green, yellow, bold, cyan } = colors;
  console.log(`\n${green}${bold}✔ History cleaned on this PC and scanned again${reset}`);
  console.log(`  ${r.rewritten} commit(s) rewritten, ${r.dropped} removed (nothing but malware in them)`);
  if (r.signatures) console.log(`  ${yellow}${r.signatures} commit signature(s) removed: a changed commit can't keep its signature.${reset}`);
  console.log(`  ${dim}Backup of the old history (contains the malware): ${r.backup}${reset}`);
  const cmds = pushCommands(cwd, r.refs);
  if (cmds.length) {
    console.log(`\n${yellow}${bold}The remote still has the malware.${reset} Clean the infected PCs first, then replace its history:`);
    for (const c of cmds) console.log(`  ${cyan}${c}${reset}`);
    console.log('\n  After that:');
    console.log('  - Everyone must delete their old copy and clone again. A push from an old copy brings the malware back.');
    console.log('  - Change the passwords and tokens that were used on an infected PC.');
    console.log('  - Forks, pull requests and GitHub\'s cache can still show old commits. GitHub Support can remove those.');
  }
  console.log('');
}

/**
 * CLI entry. @returns {Promise<number>} exit code (0 = clean, 1 = malware found / failed)
 * @param {{ clean?: boolean, yes?: boolean, ask?: (q: string) => Promise<string> }} [opts]
 */
async function runHistoryClean(target, { clean = false, yes = false, ask } = {}) {
  const top = run(path.resolve(target), ['rev-parse', '--show-toplevel']);
  if (!top.ok) throw new Error(`Not a git project: ${target}`);
  const cwd = top.out.toString('utf8').replace(/\r?\n$/, '');
  console.log(`${colors.cyan}Checking every commit of ${cwd} ...${colors.reset}`);
  const scan = scanHistory(cwd);
  printScan(scan);
  if (!scan.infected.length) return 0;
  if (!scan.infected.some(v => v.fixable)) return 1;

  if (!clean) {
    console.log(`\n  Nothing was changed. Remove it from the history: ${colors.cyan}gitsafty clean-history --clean${colors.reset}\n`);
    return 1;
  }
  const reason = blockedReason(cwd);
  if (reason) {
    console.log(`\n${colors.yellow}${colors.bold}Can't clean the history yet.${colors.reset} ${reason}\n`);
    return 1;
  }
  if (!yes) {
    console.log(`\n  Cleaning gives these commits, and all commits after them, new ids. A backup is made first. Nothing is pushed.`);
    const answer = ask ? await ask(`${colors.bold}${colors.cyan}? Rewrite the history of this project now? (y/N): ${colors.reset}`) : '';
    if (!/^y(es)?$/i.test(answer)) {
      console.log(`${colors.dim}Nothing was changed.${ask ? '' : ' Add --yes to confirm without a question.'}${colors.reset}\n`);
      return 1;
    }
  }
  printCleaned(cwd, cleanHistory(cwd, scan));
  return 0;
}

module.exports = { scanHistory, cleanHistory, pushCommands, runHistoryClean };
