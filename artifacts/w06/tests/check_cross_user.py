"""Verify scoped sets and shared cache in one process. Output only counts and outcomes."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, 'platform')
from fde_product.w06.runtime import SecureMemberService

home, request_path, *accounts = sys.argv[1:]
home = Path(home)
request = json.loads(Path(request_path).read_text(encoding='utf-8'))
service = SecureMemberService(home / 'member-binding.json')
w05 = service.implementation
sets = ('member_ids', 'unknown_members', 'blocked_members')


def value(who):
    r, _ = service.call_as(who, request['name'], request['args'])
    return (r['status'], r.get('code'), {k: sorted(r.get(k, [])) for k in sets})


def fingerprint():
    data = {key: value for key, value in w05.cache.items() if key.startswith('[')}
    return len(data), hashlib.sha256(json.dumps(data, default=str, sort_keys=True).encode()).hexdigest()


references = {}
for account in dict.fromkeys(accounts):
    w05.cache.clear()
    references[account] = value(account)
w05.cache.clear()
rows, snapshots = [], []
for account in accounts:
    actual = value(account)
    snapshots.append(fingerprint())
    rows.append(dict(account=account, same=actual == references[account], status=actual[0],
                     code=actual[1], counts={k: len(v) for k, v in actual[2].items()}))
cache_ok = bool(snapshots and snapshots[0][0] and all(s == snapshots[0] for s in snapshots))
base = value('hq-ops-01')
legacy = w05.cohort(request['args'])
hq_match = all(base[2][key] == sorted(legacy[key]) for key in sets)
scoped_match = True
for account, ref in references.items():
    stores = service.identity(account)['store_ids']
    if stores is not None:
        expected = {k: sorted(mid for mid in base[2][k] if set(stores).intersection(
            w05.members[mid]['registered_stores'])) for k in sets}
        scoped_match &= expected == ref[2]
passed = cache_ok and hq_match and scoped_match and all(row['same'] for row in rows)
print(json.dumps(dict(passed=passed, same_process=True, cache_ok=cache_ok, rows=rows,
                      hq_sets_unchanged=hq_match, scoped_results_are_subsets=scoped_match)))
sys.exit(0 if passed else 1)
