#!/usr/bin/env bash
# Generates docs/verification-report.md from the specification (use cases, requirements), tasks.md (implementation tasks and files) and
# docs/architecture/traceability.md (tests and recorded results). It invents nothing: a status is derived from the recorded result text.
#   "pass..." only            -> Implemented and verified
#   any "partial"             -> Partially implemented
#   "fail", "blocked"         -> Blocked
#   "not run", empty          -> Implemented but not verified
# Edit docs/architecture/traceability.md (and run the suites) to change a status; never edit the generated file by hand.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 -I - "$PWD" <<'PY'
import re, sys, glob, os, datetime
root = sys.argv[1]
spec = open(glob.glob(root + '/specs/*/spec.md')[0]).read()
tasks = open(glob.glob(root + '/specs/*/tasks.md')[0]).read()
trace = open(root + '/docs/architecture/traceability.md').read()
ucs = re.findall(r'^\| (UC-\d+) \| ([^|]+) \| (P\d) \|', spec, re.M)
ucmap = {m[0]: (m[1].strip(), m[2].strip()) for m in re.findall(r'^\| (UC-\d+) \| ([^|]+) \| ([^|]+) \|\s*$', spec[spec.index('| UC-01 | FR-001'):], re.M)} if '| UC-01 | FR-001' in spec else {}
ucrows = re.findall(r'^\| (UC-\d+) \| (FR-[^|]+|[^|]*) \| (AC-[^|]+) \|\s*$', spec, re.M)
def expand_ac(t):
    out = []
    for part in re.split(r',\s*', t.strip()):
        m = re.match(r'AC-(\d+) to AC-(\d+)', part)
        if m: out += [f'AC-{n:03d}' for n in range(int(m.group(1)), int(m.group(2)) + 1)]
        elif re.match(r'AC-\d+', part): out.append(part.strip())
    return out
uc_ac = {u: (reqs.strip(), expand_ac(acs)) for u, reqs, acs in ucrows}
ac = {}
for row in re.findall(r'^\| (AC-\d+) \|.*$', trace, re.M):
    pass
for line in trace.split('\n'):
    m = re.match(r'\| (AC-\d+) \|', line)
    if m:
        c = [x.strip() for x in line.strip().strip('|').split(' | ')]
        ac[c[0]] = dict(criterion=c[1], uc=c[2], reqs=c[3], phase=c[4], layer=c[5], test=c[-2], result=c[-1])
# tasks: id -> files, and AC -> tasks from the index at the end of tasks.md
tfiles = {}; treqs = {}
for m in re.finditer(r'^- \[[ xX]\] (T\d+)[^\n]*\n((?:  - [^\n]*\n)+)', tasks, re.M):
    f = re.search(r'\*\*Files\*\*: ([^\n]+)', m.group(2)); r = re.search(r'\*\*Reqs\*\*: ([^\n]+)', m.group(2))
    tfiles[m.group(1)] = re.findall(r'`([^`]+)`', f.group(1)) if f else []
    treqs[m.group(1)] = r.group(1) if r else ''
ac_tasks = {}
for m in re.finditer(r'^\| (AC-\d+) \| ([^|]+) \|', tasks, re.M):
    ac_tasks[m.group(1)] = [t for t in re.findall(r'T\d+', m.group(2)) if int(t[1:]) < 176]
def status(res):
    r = res.lower()
    if r.startswith('pass') and 'partial' not in r: return 'Implemented and verified'
    if 'partial' in r: return 'Partially implemented'
    if r.startswith('fail') or 'blocked' in r: return 'Blocked'
    return 'Implemented but not verified'
limit = {
 'AC-077': 'L14: "no account is created" is proven by a wiring test only',
 'AC-054': 'L1: an issued internal token lives up to 150 s',
 'AC-066': 'L1: an issued internal token lives up to 150 s',
 'AC-064': 'Unbound mode: replay by the same workload identity is not prevented',
 'AC-070': 'Development CA only; no revocation checking',
 'AC-034': 'Both services share one JVM (L2)',
 'AC-062': 'Verified on one machine (macOS, Docker Desktop); host port 9000 was busy so 19000 was used',
}
order = {'Implemented and verified': 0, 'Partially implemented': 1, 'Implemented but not verified': 2, 'Blocked': 3}
out = ['# Final implementation verification report', '',
 f'Generated {datetime.date.today().isoformat()} by `scripts/gen-verification-report.sh` from `spec.md`, `tasks.md` and `docs/architecture/traceability.md`. Statuses use the project vocabulary: *Implemented and verified*, *Implemented but not verified*, *Partially implemented*, *Not implemented*, *Deferred by approved scope*, *Blocked*. A status is "verified" only where the recorded result names an executed test or script run; see `docs/test-evidence.md` for the runs.', '',
 'No reviewer sign-off exists on the requirements checklists (the project owner chose to proceed with the gates open). Nothing here is a security certification.', '', '## Use cases', '',
 '| Use case | Requirement IDs | Acceptance criteria | Status | Remaining limitation |', '|---|---|---|---|---|']
uc_status = {}
for u, name, pr in re.findall(r'^\| (UC-\d+) \| ([^|]+) \| (P\d) \|', spec, re.M):
    reqs, acs = uc_ac.get(u, ('', []))
    sts = [status(ac[a]['result']) for a in acs if a in ac]
    st = max(sts, key=lambda s: order[s]) if sts else 'Implemented but not verified'
    uc_status[u] = st
    lims = sorted({limit[a] for a in acs if a in limit})
    out.append(f'| {u} {name.strip()} | {reqs} | {", ".join(acs)} | {st} | {"; ".join(lims) or "—"} |')
out += ['', '## Acceptance criteria (all mandatory)', '',
 '| AC | Use case | Requirement IDs | Implementation tasks | Implementation location | Test location | Status | Actual result | Remaining limitation |', '|---|---|---|---|---|---|---|---|---|']
for a in sorted(ac):
    d = ac[a]
    ts = list(ac_tasks.get(a, []))
    ids = set(re.findall(r'(?:FR|SEC)-\d+', d['reqs']))
    for t, rq in treqs.items():
        if int(t[1:]) < 176 and t not in ts and (a in rq or any(i in rq for i in ids)) and any(not (f.startswith('integration-tests') or '/src/test/' in f or f.startswith('docs/') or f.startswith('specs/') or f.startswith('scripts/test')) for f in tfiles.get(t, [])): ts.append(t)
    files = []
    for t in ts:
        for f in tfiles.get(t, []):
            if '/src/test/' in f or f.startswith('integration-tests') or f.startswith('docs/') or f.startswith('specs/'): continue
            if f not in files: files.append(f)
    loc = ', '.join(files[:3]) + (f' (+{len(files)-3} more)' if len(files) > 3 else '') if files else '(documentation or test only)'
    res = d['result']; res = re.sub(r'\s+', ' ', res)
    if len(res) > 160: res = res[:157] + '…'
    out.append(f"| {a} | {d['uc']} | {d['reqs']} | {', '.join(ts[:6]) + (' …' if len(ts) > 6 else '') or '—'} | {loc} | {d['test']} | {status(d['result'])} | {res} | {limit.get(a, '—')} |")
counts = {}
for a in ac: counts[status(ac[a]['result'])] = counts.get(status(ac[a]['result']), 0) + 1
out += ['', '## Totals', '', '| Status | Criteria |', '|---|---|'] + [f'| {k} | {v} |' for k, v in sorted(counts.items(), key=lambda kv: order[kv[0]])]
out += ['', '| Use-case status | Use cases |', '|---|---|']
uc_counts = {}
for u, s in uc_status.items(): uc_counts[s] = uc_counts.get(s, 0) + 1
out += [f'| {k} | {v} |' for k, v in sorted(uc_counts.items(), key=lambda kv: order[kv[0]])]
head = open(root + '/docs/verification-report.header.md').read() if os.path.exists(root + '/docs/verification-report.header.md') else ''
i = next(k for k, l in enumerate(out) if l == '## Use cases')
open(root + '/docs/verification-report.md', 'w').write('\n'.join(out[:i]) + '\n' + head + '\n' + '\n'.join(out[i:]) + '\n')
print('generated body:', len(ac), 'criteria,', len(uc_status), 'use cases;', counts)
PY
