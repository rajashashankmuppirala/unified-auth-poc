#!/usr/bin/env bash
# Documentation consistency gate (T002, Const §XII). Usage: scripts/check-docs.sh [repo-root]
# Fails when: an AC in the spec is missing from the trace matrix (or the reverse); an FR/SEC has no AC;
# an identifier is cited but not defined; a relative link is broken; tasks cite an unknown identifier.
set -euo pipefail
ROOT=$(cd "${1:-$(dirname "$0")/..}" && pwd)
exec python3 -I - "$ROOT" <<'PY'
import glob, os, re, sys
root = sys.argv[1]
feat = glob.glob(os.path.join(root, 'specs', '*', 'spec.md'))
if not feat: print('check-docs: no spec.md found'); sys.exit(2)
fdir = os.path.dirname(feat[0]); spec = open(feat[0]).read()
trace_p = os.path.join(root, 'docs', 'architecture', 'traceability.md')
trace = open(trace_p).read() if os.path.exists(trace_p) else ''
tasks_p = os.path.join(fdir, 'tasks.md'); tasks = open(tasks_p).read() if os.path.exists(tasks_p) else ''
errors = []
defined = {
  'FR': set(re.findall(r'^- \*\*(FR-\d+)', spec, re.M)), 'SEC': set(re.findall(r'^- \*\*(SEC-\d+)', spec, re.M)),
  'AC': set(re.findall(r'^\| (AC-\d+) \|', spec, re.M)), 'UC': set(re.findall(r'^\| (UC-\d+) \|', spec, re.M)),
  'SC': set(re.findall(r'^- \*\*(SC-\d+)', spec, re.M)),
}
trace_ac = set(re.findall(r'^\| (AC-\d+) \|', trace, re.M))
for a in sorted(defined['AC'] - trace_ac): errors.append(f'{a} is in the spec but not in the traceability matrix')
for a in sorted(trace_ac - defined['AC']): errors.append(f'{a} is in the traceability matrix but not in the spec')
ac_rows = ' '.join(re.findall(r'^\| AC-\d+ \|.*$', spec, re.M))
def expand(t):
    out = set(re.findall(r'(?:FR|SEC)-\d+', t))
    for p, x, y in re.findall(r'(FR|SEC)-(\d+) to (?:FR|SEC)-(\d+)', t): out |= {f'{p}-{n:03d}' for n in range(int(x), int(y) + 1)}
    return out
covered = expand(ac_rows)
for r in sorted((defined['FR'] | defined['SEC']) - covered): errors.append(f'{r} has no acceptance criterion')
scan = glob.glob(os.path.join(root, 'docs', '**', '*.md'), recursive=True) + glob.glob(os.path.join(fdir, '**', '*.md'), recursive=True) + glob.glob(os.path.join(fdir, '**', '*.yaml'), recursive=True)
for f in scan:
    txt = open(f).read(); rel = os.path.relpath(f, root)
    for kind in ('FR', 'SEC', 'AC', 'UC', 'SC'):
        for x in sorted(set(re.findall(r'\b%s-\d{2,3}\b' % kind, txt))):
            if x not in defined[kind]: errors.append(f'{rel}: {x} is cited but not defined')
    if f.endswith('.md'):
        for l in re.findall(r'\]\((?!https?:|mailto:)([^)#\s]+)(?:#[^)]*)?\)', txt):
            if not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(f), l))): errors.append(f'{rel}: broken link {l}')
# every test class cited in the traceability matrix must exist; a "pass" result needs a real test or script
classes = {os.path.basename(f)[:-5] for f in glob.glob(os.path.join(root, '**', '*.java'), recursive=True) if '/target/' not in f}
for row in re.findall(r'^\| AC-\d+ \|.*$', trace, re.M):
    cells = [c.strip() for c in row.strip().strip('|').split(' | ')]
    ac, planned, result = cells[0], cells[-2], cells[-1]
    cited = re.findall(r'\b([A-Z][A-Za-z0-9]+(?:IT|Test))\b', planned)      # every class named in the cell, including several in one code span
    for c in set(cited):
        if c not in classes: errors.append(f'{ac}: cites test class {c}, which does not exist')
    for sc in re.findall(r'scripts/[a-z0-9-]+\.sh', planned):
        if not os.path.exists(os.path.join(root, sc)): errors.append(f'{ac}: cites {sc}, which does not exist')
    if result.lower().startswith('pass') and not (cited or 'scripts/' in planned): errors.append(f'{ac}: result is pass but no test class or script is cited')
if errors:
    print('check-docs: FAILED'); [print('  -', e) for e in errors[:40]]; sys.exit(1)
print(f"check-docs: OK ({len(defined['AC'])} criteria, {len(defined['FR'])} FR, {len(defined['SEC'])} SEC, {len(scan)} documents)")
PY
