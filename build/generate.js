// Turns every analytics rule in Azure/Azure-Sentinel into a Microsoft Defender XDR custom detection,
// using the IT Professor rule converter (https://itprofessor.cloud/rule-converter/).
//
//   node build/generate.js --sentinel <Azure-Sentinel checkout> [--engine <cd-engine.js path or URL>] [--sha <commit>]
//
// Writes detections/, index.json, README.md, HEALTH.md and CHANGELOG.md in the repository root, and
// build/commit-message.txt for the workflow. When nothing changed it writes nothing and says so.
'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os');
const yaml = require('js-yaml');

const arg = n => { const i = process.argv.indexOf('--' + n); return i > 0 ? process.argv[i + 1] : ''; };
const SENTINEL = arg('sentinel'), SHA = arg('sha'), REPO = path.join(__dirname, '..');
const ENGINE = arg('engine') || 'https://www.itprofessor.cloud/assets/rule-converter/cd-engine.js';
if (!SENTINEL) { console.error('usage: node build/generate.js --sentinel <Azure-Sentinel checkout> [--engine <path or URL>] [--sha <commit>]'); process.exit(1); }
const UPSTREAM = 'https://github.com/Azure/Azure-Sentinel/blob/master/';
const RAW = 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/';
const CONVERTER = 'https://itprofessor.cloud/rule-converter/';
// GitHub's heading anchors: lower case, punctuation dropped, spaces to hyphens
const anchor = s => s.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').trim().replace(/\s/g, '-');
// "PT1H" -> "every hour"
function every(s) {
  const p = s && (s.frequency || s.period);
  if (!p || p === '0' || p === 'PT0S') return 'continuously';
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$/.exec(p);
  if (!m) return p;
  const min = (+m[1] || 0) * 1440 + (+m[2] || 0) * 60 + (+m[3] || 0);
  return min === 60 ? 'every hour' : min === 1440 ? 'every day' : min % 1440 === 0 ? 'every ' + min / 1440 + ' days' : min % 60 === 0 ? 'every ' + min / 60 + ' hours' : 'every ' + min + ' minutes';
}
const STATUS = { ready: 'Ready', check: 'Check first', manual: 'Needs a fix', deprecated: 'Deprecated' };

async function loadEngine() {
  let file = ENGINE;
  if (/^https?:/.test(ENGINE)) {
    const res = await fetch(ENGINE);
    if (!res.ok) throw new Error('could not download the converter: ' + res.status + ' ' + ENGINE);
    file = path.join(os.tmpdir(), 'cd-engine-' + process.pid + '.js');
    fs.writeFileSync(file, await res.text());
  }
  const E = require(path.resolve(file));
  if (file !== ENGINE) fs.unlinkSync(file);
  if (typeof E.convert !== 'function') throw new Error('that file is not the rule converter: ' + ENGINE);
  return E;
}

/* ---- read the rules: every Content Hub solution's Analytic Rules, plus Detections/ ---- */
function walk(dir, out) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else if (/\.ya?ml$/i.test(e.name)) out.push(p);
  }
  return out;
}
const vnum = v => String(v || '0').split('.').map(n => parseInt(n, 10) || 0).reduce((a, n) => a * 1000 + n, 0);
function readRules(root) {
  const files = [], solDir = path.join(root, 'Solutions');
  for (const s of fs.readdirSync(solDir)) walk(path.join(solDir, s, 'Analytic Rules'), []).forEach(f => files.push({ f, solution: s, src: 'solution' }));
  walk(path.join(root, 'Detections'), []).forEach(f => files.push({ f, solution: '', src: 'detections' }));
  const byId = new Map();
  let bad = 0;
  for (const { f, solution, src } of files) {
    let d;
    try { d = yaml.load(fs.readFileSync(f, 'utf8')); } catch (e) { bad++; continue; }
    if (!d || typeof d !== 'object' || !d.query || !d.name) continue;
    const kind = d.kind || 'Scheduled';
    if (!/^(Scheduled|NRT)$/i.test(kind)) continue;
    const rule = {
      id: String(d.id || '').toLowerCase(), name: String(d.name).trim(),
      description: String(d.description || '').trim().replace(/^'+|'+$/g, '').replace(/\s+/g, ' '),
      severity: d.severity || 'Medium', kind,
      queryFrequency: d.queryFrequency || '', queryPeriod: d.queryPeriod || '',
      triggerOperator: d.triggerOperator || 'gt', triggerThreshold: d.triggerThreshold == null ? 0 : d.triggerThreshold,
      tactics: d.tactics || [], techniques: d.relevantTechniques || [],
      query: String(d.query).replace(/\r\n/g, '\n').trim(),
      entityMappings: d.entityMappings || [], customDetails: d.customDetails || null, alertDetailsOverride: d.alertDetailsOverride || null,
      eventGrouping: (d.eventGroupingSettings && d.eventGroupingSettings.aggregationKind) || '',
      version: String(d.version || ''), status: d.status || '', solution, src,
      path: path.relative(root, f).replace(/\\/g, '/'),
    };
    const key = rule.id || rule.name.toLowerCase(), prev = byId.get(key);
    // the Content Hub solution copy wins over Detections/, then the higher version
    if (!prev || (prev.src !== 'solution' && rule.src === 'solution') || (prev.src === rule.src && vnum(rule.version) > vnum(prev.version))) byId.set(key, rule);
  }
  return { rules: [...byId.values()].sort((a, b) => a.name.localeCompare(b.name)), files: files.length, bad };
}

/* ---- helpers ---- */
const hash = s => crypto.createHash('sha256').update(s).digest('hex').slice(0, 16);
const folder = s => (s || 'Other detections').replace(/[<>:"/\\|?*\x00-\x1f]/g, '').replace(/\s+/g, ' ').trim() || 'Other detections';
const cap = s => String(s).charAt(0).toUpperCase() + String(s).slice(1);
const md = s => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const enc = p => p.split('/').map(encodeURIComponent).join('/');
const link = (text, p) => '[' + md(text) + '](' + enc(p) + ')';
// The kinds of problem the health report groups notes into: [test on the note's text, title]. First match wins.
const KINDS = [
  [/alerts when the query finds nothing/, 'Alerts when data is missing, which custom detections can’t do'],
  [/No user, device, mailbox or other entity is mapped/, 'No entity mapped'],
  [/near-real-time rule\. Defender can’t run it continuously/, 'Near-real-time rule that Defender can’t run continuously'],
  [/only gets that much history if it runs/, 'Needs more history than an hourly rule gets'],
  [/watchlist/i, 'Reads a Sentinel watchlist'],
  [/^Defender wants (ReportId|DeviceId)/, 'ReportId or DeviceId missing from the results'],
  [/^Not fixed: the query drops/, 'Event time dropped from the results, not fixable automatically'],
  [/vague 400 error/, 'tostring() on a dynamic column'],
  [/but the query’s final results don’t have th(at|ose) column/, 'Maps or shows a column the query doesn’t return'],
  [/built with make_set or make_list/, 'Entity column holds a list'],
  [/no time filter of its own, so each run now sees/, 'No time filter, so each run sees 30 days'],
  [/^The final results drop \w+\. The converter added/, 'Event time rebuilt from a column that looks like it'],
  [/^The final results drop (TimeGenerated|Timestamp)/, 'Event time dropped from the results'],
  [/^Added (TimeGenerated|Timestamp) to the/, 'Event time dropped from the results'],
  [/^Added "where … > ago/, 'No time filter of its own'],
  [/different \{\{columns\}\} in the alert title/, 'Too many {{columns}} in the alert title and description'],
  [/matched on DeviceId as well/, 'Device matched on its name only'],
  [/widened its own time window/, 'Runs less often in Defender, so its time window was widened'],
  [/only alerted when the query found more than/, 'Alert threshold moved into the query'],
  [/^Added ReportId/, 'ReportId or DeviceId missing from the results'],
  [/IdentityInfo names some columns differently/, 'IdentityInfo column names differ in Defender'],
  [/^Removed the comments/, 'Comments removed, because Continuous rules don’t accept them'],
  [/only looked at the last .* never be checked/, 'Time window shorter than the schedule'],
];
// The Check first problems that are safe to fix or simply live with. Anything else stays in Check first.
const CHECK_KIND = [[/No user, device, mailbox or other entity is mapped/, 'entity'], [/near-real-time rule\. Defender can’t run it continuously/, 'nrt'],
  [/only gets that much history if it runs/, 'history'], [/watchlist/i, 'watchlist'], [/vague 400 error/, 'tostring'],
  [/^The final results drop \w+\. The converter added/, 'time-guess']];
const EASY = new Set(['entity', 'nrt', 'history', 'watchlist', 'tostring', 'time-guess']);
const checkKinds = c => c.notes.filter(n => n.level === 'check').map(n => { const k = CHECK_KIND.find(([re]) => re.test(n.text)); return k ? k[1] : 'other'; });
const ENT = { accounts: 'user', hosts: 'device', ips: 'IP address', mailboxes: 'mailbox' };
// one plain line per thing worth knowing, for the folder README
function goodToKnow(c, sug) {
  const g = [], kinds = checkKinds(c), when = every(c.body.schedule);
  sug.forEach(s => g.push('The alert’s ' + (ENT[s.kind] || s.kind) + ' comes from `' + Object.values(s.cols)[0] + '`. Sentinel didn’t map one, so the converter picked the obvious column.'));
  if (kinds.includes('entity')) g.push('There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.');
  if (kinds.includes('nrt') || c.notes.some(n => /near-real-time rule/.test(n.text))) g.push('It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs ' + when + '.');
  if (kinds.includes('history')) g.push('It needs more history than an hourly rule gets, so it runs ' + when + '.');
  if (kinds.includes('watchlist')) g.push('It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.');
  if (kinds.includes('time-guess')) { const m = /todatetime\((\w+)\)/.exec(c.notes.map(n => n.text).join(' ')); g.push('Its event time comes from ' + (m ? '`' + m[1] + '`' : 'the column that looks most like one') + '.'); }
  return g;
}
const kindOf = t => { const k = KINDS.find(([re]) => re.test(t)); return k ? k[1] : t.replace(/“[^”]*”|"[^"]*"|\([^)]*\)/g, '…').replace(/\d+/g, 'N').split(/(?<=\.)\s/)[0].slice(0, 120); };

async function main() {
  const E = await loadEngine();
  const { rules, files, bad } = readRules(SENTINEL);
  const prevIndex = fs.existsSync(path.join(REPO, 'index.json')) ? JSON.parse(fs.readFileSync(path.join(REPO, 'index.json'), 'utf8')) : { rules: [] };
  const prev = new Map(prevIndex.rules.map(r => [r.key, r]));

  const out = {}, index = [], usedIds = {}, bodiesBySol = {};
  let errors = 0;
  for (const r of rules) {
    let c, good = [];
    try { c = E.convert(r, { enabled: true }); } catch (e) { errors++; console.warn('could not convert', r.name, '-', e.message); continue; }
    // A Check first rule whose only problems are obvious ones gets fixed and becomes Ready. The fixed rule is
    // converted again and checked again: if anything else turns up, it stays as it was.
    if (!c.deprecated && c.status === 'check' && checkKinds(c).every(k => EASY.has(k))) {
      const kinds = checkKinds(c), o = { enabled: true };
      if (kinds.includes('tostring')) o.period = '1H';                 // run hourly instead of continuously
      const sug = kinds.includes('entity') ? (c.suggestions || []) : [];
      if (sug.length) o.manualAssets = sug.map(s => ({ kind: s.kind, cols: Object.assign({}, s.cols) }));
      let c2 = null;
      try { c2 = E.convert(r, o); } catch (e) { c2 = null; }
      if (c2 && c2.status !== 'manual' && checkKinds(c2).every(k => EASY.has(k) && k !== 'tostring' && !(k === 'entity' && sug.length))) {
        good = goodToKnow(c2, sug);
        c2.status = 'ready'; c = c2;
      }
    }
    const status = c.deprecated ? 'deprecated' : c.status;
    const key = r.id || r.name.toLowerCase();
    const entry = {
      key, name: r.name, solution: r.solution || '', status: STATUS[status] || status, source: r.path, upstreamVersion: r.version,
      upstreamHash: hash(JSON.stringify(r)), file: '', fileHash: '',
      notes: c.notes.filter(n => n.level !== 'info' || status !== 'ready').map(n => ({ level: n.level, text: n.text })),
    };
    // promoted rules: their heads-ups become plain information, so HEALTH.md doesn't list them under Check first
    if (good.length) { entry.goodToKnow = good; entry.notes.forEach(n => { if (n.level === 'check') n.level = 'info'; }); }
    // Only Ready rules go in the repository. A Check first rule needs a decision first (which column is the user,
    // whether the watchlist exists...), and the converter on the site is where you make it.
    if (status === 'ready') {
      const body = JSON.parse(JSON.stringify(c.body));
      let id = body.id, k = 2;
      while (usedIds[id]) id = body.id + '-' + (k++);
      usedIds[id] = 1; body.id = id;
      body.queryCondition.queryText = body.queryCondition.queryText.replace(/\r\n/g, '\n');
      const text = JSON.stringify(body, null, 2) + '\n';
      entry.file = 'detections/' + folder(r.solution) + '/' + id + '.json';
      entry.fileHash = hash(text);
      out[entry.file] = text;
      (bodiesBySol[folder(r.solution)] = bodiesBySol[folder(r.solution)] || []).push(body);
    }
    index.push(entry);
  }

  /* ---- one deploy.ps1 per solution: the site's tested script (setup check, test, ask, report, undo) ---- */
  const scripts = {};
  for (const [sol, bodies] of Object.entries(bodiesBySol)) {
    let ps = E.toPowerShell(bodies);
    ps = ps.replace('$TurnOffInSentinel = $false', '$TurnOffInSentinel = $false\r\n\r\n' +
      '# Switch the rules on as they\'re created? Leave it empty and the script asks. $true or $false skips the question.\r\n' +
      '# A new rule checks the last 30 days straight away, so a noisy one alerts at once.\r\n$SwitchOn = \'\'');
    ps = ps.replace(/(\$rules = @\(\r\n[\s\S]*?\r\n\)\r\n)/, (all) => all +
      'if ($SwitchOn -eq \'\' -and $Mode -ne \'TestOnly\') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they\'re created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match \'^\\s*y\' }\r\n' +
      'if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace(\'"status":"enabled"\', \'"status":"disabled"\') }) }\r\n');
    if (!/\$SwitchOn -ne \$true/.test(ps) || !/\$SwitchOn = ''/.test(ps)) throw new Error('the deploy script template changed: update the $SwitchOn edits in generate.js');
    scripts['detections/' + sol + '/deploy.ps1'] = ps;
  }
  const scriptsHash = hash(Object.keys(scripts).sort().map(k => k + scripts[k]).join(''));

  /* ---- what changed since the last run ---- */
  const now = new Map(index.map(r => [r.key, r]));
  const added = index.filter(r => !prev.has(r.key));
  const removed = prevIndex.rules.filter(r => !now.has(r.key));
  const upstream = index.filter(r => prev.has(r.key) && prev.get(r.key).upstreamHash !== r.upstreamHash);
  const moved = index.filter(r => prev.has(r.key) && prev.get(r.key).status !== r.status);
  const converter = index.filter(r => prev.has(r.key) && prev.get(r.key).upstreamHash === r.upstreamHash && (prev.get(r.key).fileHash !== r.fileHash || prev.get(r.key).file !== r.file));
  const scriptsChanged = prevIndex.rules.length && prevIndex.scriptsHash !== scriptsHash;
  const changed = added.length + removed.length + upstream.length + moved.length + converter.length + (scriptsChanged ? 1 : 0);
  if (prevIndex.rules.length && !changed) { console.log('No changes since the last run.'); return; }

  const today = new Date().toISOString().slice(0, 10);
  const count = s => index.filter(r => r.status === s).length;
  const totals = { ready: count('Ready'), check: count('Check first'), manual: count('Needs a fix'), deprecated: count('Deprecated') };

  /* ---- detections/: rewritten in full, so rules Microsoft removes disappear here too ---- */
  fs.rmSync(path.join(REPO, 'detections'), { recursive: true, force: true });
  for (const [f, text] of Object.entries(Object.assign({}, out, scripts))) { fs.mkdirSync(path.dirname(path.join(REPO, f)), { recursive: true }); fs.writeFileSync(path.join(REPO, f), text); }

  const bySol = {};
  index.forEach(r => { (bySol[folder(r.solution)] = bySol[folder(r.solution)] || []).push(r); });
  const sols = Object.keys(bySol).sort((a, b) => a.localeCompare(b));

  /* ---- CHECK-FIRST.md: the rules that need a decision, each with a link that opens it in the converter ---- */
  const chkAll = index.filter(r => r.status === 'Check first');
  const ck = ['# Check first', '',
    'These ' + chkAll.length + ' rules converted fine. Each one just needs a decision a script can’t make for you. Which column is the user. Whether your watchlist exists. That sort of thing.', '',
    'So they’re not in `detections/`. Click **Open in the converter** next to one, answer what it asks, and it hands you a script for that rule. Same tests, same report, same undo.', ''];
  sols.forEach(sol => {
    const list = bySol[sol].filter(r => r.status === 'Check first');
    if (!list.length) return;
    ck.push('## ' + sol, '');
    list.forEach(r => ck.push('- **' + md(r.name) + '**: ' + md(r.notes.filter(n => n.level === 'check').map(n => n.text).join(' ')) +
      ' [Open in the converter](' + CONVERTER + '#r=' + encodeURIComponent(r.name) + ')'));
    ck.push('');
  });
  fs.writeFileSync(path.join(REPO, 'CHECK-FIRST.md'), ck.join('\n'));

  /* ---- one README per solution folder: the one line to run, and what's in it ---- */
  for (const sol of Object.keys(bodiesBySol)) {
    const ready = bySol[sol].filter(r => r.status === 'Ready'), chk = bySol[sol].filter(r => r.status === 'Check first').length;
    const raw = RAW + 'detections/' + enc(sol) + '/deploy.ps1';
    const rows = bodiesBySol[sol].map(b => '| ' + md(b.displayName) + ' | ' + cap((b.detectionAction && b.detectionAction.alertTemplate && b.detectionAction.alertTemplate.severity) || '') +
      ' | ' + every(b.schedule) + ' | [`' + b.id + '.json`](' + enc(b.id + '.json') + ') |');
    fs.writeFileSync(path.join(REPO, 'detections', sol, 'README.md'), [
      '# ' + sol, '',
      ready.length + (ready.length === 1 ? ' rule' : ' rules') + ', ready for Defender.' +
        (chk ? ' ' + chk + ' more from this solution are waiting in [Check first](../../CHECK-FIRST.md#' + anchor(sol) + ').' : ''), '',
      '## Put them in Defender', '', 'Paste this into PowerShell:', '', '```powershell', 'irm \'' + raw + '\' | iex', '```', '',
      'It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.', '',
      'First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.', '',
      '## What’s in here', '', '| Rule | Severity | Runs | File |', '|---|---|---|---|', ...rows, '',
      ...(ready.some(r => r.goodToKnow) ? ['## Good to know', '', ...ready.filter(r => r.goodToKnow).map(r => '- **' + md(r.name) + '**: ' + r.goodToKnow.join(' ')), ''] : [])].join('\n'));
  }

  /* ---- index.json: every rule, for scripts ---- */
  fs.writeFileSync(path.join(REPO, 'index.json'), JSON.stringify({ updated: today, upstreamCommit: SHA || prevIndex.upstreamCommit || '', totals, scriptsHash, rules: index }, null, 1) + '\n');

  /* ---- README.md ---- */
  const solRows = sols.map(sol => {
    const n = s => bySol[sol].filter(r => r.status === s).length;
    return '| ' + (n('Ready') ? link(sol, 'detections/' + sol + '/') : md(sol)) + ' | ' + (n('Ready') || '') + ' | ' +
      (n('Check first') ? '[' + n('Check first') + '](CHECK-FIRST.md#' + anchor(sol) + ')' : '') + ' |';
  });
  const tpl = fs.readFileSync(path.join(__dirname, 'README.template.md'), 'utf8');
  fs.writeFileSync(path.join(REPO, 'README.md'), tpl
    .replace('{{updated}}', today)
    .replace('{{commit}}', SHA ? '[`' + SHA.slice(0, 7) + '`](https://github.com/Azure/Azure-Sentinel/tree/' + SHA + ')' : 'the latest commit')
    .replace('{{total}}', String(index.length)).replace('{{ready}}', String(totals.ready)).replace('{{check}}', String(totals.check))
    .replace('{{manual}}', String(totals.manual)).replace('{{deprecated}}', String(totals.deprecated))
    .replace('{{solutions}}', ['| Solution | Ready | Check first |', '|---|--:|--:|', ...solRows].join('\n')));

  /* ---- HEALTH.md: what the upstream rules get wrong, grouped by kind ---- */
  const kinds = {};
  index.filter(r => r.status !== 'Deprecated').forEach(r => r.notes.filter(n => n.level === 'auto' || n.level === 'check' || n.level === 'manual').forEach(n => {
    const k = n.level + '|' + kindOf(n.text);
    (kinds[k] = kinds[k] || { level: n.level, title: kindOf(n.text), example: n.text, rules: new Set() }).rules.add(r);
  }));
  const LV = { manual: 'Needs a fix', check: 'Check first', auto: 'Fixed by the converter' };
  const groups = Object.values(kinds).filter(g => g.rules.size >= 1).sort((a, b) => ['manual', 'check', 'auto'].indexOf(a.level) - ['manual', 'check', 'auto'].indexOf(b.level) || b.rules.size - a.rules.size);
  const h = ['# Health report', '',
    'What the converter found in the ' + index.length + ' analytics rules in [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) on ' + today + '.',
    'The converter fixes most of it on its own. It is also a list of things worth fixing in the original rules.', '',
    '| | Rules |', '|---|--:|',
    '| Ready, needing nothing beyond the new format | ' + index.filter(r => r.status === 'Ready' && !r.notes.some(n => n.level === 'auto')).length + ' |',
    '| Ready, after fixes made by the converter | ' + index.filter(r => r.status === 'Ready' && r.notes.some(n => n.level === 'auto')).length + ' |',
    '| Check first (something to confirm in your tenant) | ' + totals.check + ' |',
    '| Needs a fix (can’t be converted as it is) | ' + totals.manual + ' |',
    '| Deprecated by Microsoft (not converted) | ' + totals.deprecated + ' |', ''];
  let lastLevel = '';
  groups.forEach(g => {
    if (g.level !== lastLevel) { lastLevel = g.level; h.push('', '## ' + LV[g.level], '', { manual: 'Rules that can’t be converted as they are.', check: 'Converted, with something to confirm in your tenant before switching the rule on.', auto: 'Problems in the original rules that the converter fixed.' }[g.level], ''); }
    const list = [...g.rules].sort((a, b) => a.name.localeCompare(b.name));
    h.push('### ' + md(g.title) + ' (' + list.length + (list.length === 1 ? ' rule' : ' rules') + ')', '', 'For example: ' + md(g.example), '',
      '<details><summary>Rules</summary>', '', ...list.map(r => '- [' + md(r.name) + '](' + UPSTREAM + enc(r.source) + ')'), '', '</details>', '');
  });
  index.filter(r => r.status === 'Deprecated').forEach((r, i) => {
    if (!i) h.push('## Deprecated, not converted', '', 'Turn these off in Sentinel instead of migrating them.', '');
    h.push('- [' + md(r.name) + '](' + UPSTREAM + enc(r.source) + ')');
  });
  fs.writeFileSync(path.join(REPO, 'HEALTH.md'), h.join('\n') + '\n');

  /* ---- CHANGELOG.md and the commit message ---- */
  const parts = [];
  if (!prevIndex.rules.length) parts.push('First build: ' + index.length + ' rules (' + totals.ready + ' ready, ' + totals.check + ' check first).');
  else {
    if (added.length) parts.push(added.length + ' new');
    if (upstream.length) parts.push(upstream.length + ' changed by Microsoft');
    if (converter.length) parts.push(converter.length + ' reconverted with an improved converter');
    if (moved.length) parts.push(moved.length + ' with a new status');
    if (removed.length) parts.push(removed.length + ' removed');
  }
  const summary = parts.join(', ');
  const cl = ['## ' + today, '', summary + (prevIndex.rules.length ? '.' : ''), ''];
  const listOf = (title, list, fmt) => { if (list.length) cl.push('<details><summary>' + title + ' (' + list.length + ')</summary>', '', ...list.slice(0, 500).map(fmt), '', '</details>', ''); };
  if (prevIndex.rules.length) {
    listOf('New', added, r => '- ' + md(r.name) + ' (' + r.status + ')');
    listOf('Changed by Microsoft', upstream, r => '- ' + md(r.name));
    listOf('New status', moved, r => '- ' + md(r.name) + ': ' + prev.get(r.key).status + ' → ' + r.status);
    listOf('Removed', removed, r => '- ' + md(r.name));
  }
  const clFile = path.join(REPO, 'CHANGELOG.md');
  const old = fs.existsSync(clFile) ? fs.readFileSync(clFile, 'utf8').replace(/^# Changelog\s*/, '') : '';
  fs.writeFileSync(clFile, '# Changelog\n\n' + cl.join('\n') + '\n' + old);
  fs.writeFileSync(path.join(__dirname, 'commit-message.txt'), (prevIndex.rules.length ? 'Weekly update: ' : '') + summary + '\n');

  console.log(`read ${files} files (${bad} unreadable), ${rules.length} rules, ${errors} not converted`);
  console.log(`ready ${totals.ready}, check first ${totals.check}, needs a fix ${totals.manual}, deprecated ${totals.deprecated}`);
  console.log(summary);
}
main().catch(e => { console.error(e.message); process.exit(1); });
