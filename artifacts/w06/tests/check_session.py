"""Exercise account ownership, UI and aliases with one Agent and local recording model."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'platform')
from fde_product.actions import ActionError
from fde_product.w05.registry import product_extension
from fde_product.w06.recording import RecordingModel

home, out, fixture = map(Path, sys.argv[1:4])
fixture = json.loads(fixture.read_text(encoding='utf-8'))
assert not out.exists()
model = RecordingModel(out)
cls, ext = product_extension(home)
agent = cls(home, model, **ext)
member = fixture['sample']
store, hq, other = 'store-1203-01', 'hq-ops-01', 'store-9895-01'
checks = {}


def call(who, session, text):
    model.plan.extend([[dict(name='get_member', args={'member_id': member, 'channel': 'sms'})], 'final'])
    response = agent.run(text, session, identity=who)
    ui = next(o['result'] for o in response['observations'] if o['name'] == 'get_member')
    aliases = set()
    for p in out.glob('*-agent.json'):
        if int(p.name.split('-', 1)[0]) <= call.previous:
            continue
        packet = json.loads(p.read_text(encoding='utf-8'))
        for msg in packet['messages']:
            if msg['role'] == 'tool':
                result = json.loads(msg['content'])
                name = result.get('attributes', {}).get('display_name', '')
                if isinstance(name, str) and name.startswith('会员代号-'):
                    aliases.add(name)
    call.previous = model.count
    return ui, aliases


call.previous = 0
try:
    first, a = call(store, 'm09-store-session', '查本店会员。')
    again, b = call(store, 'm09-store-session', '继续核对上一轮本店会员。')
    full, c = call(hq, 'm09-hq-session', '核对授权会员。')
    separate, d = call(store, 'm09-other-session', '重新核对本店会员。')
    outside, e = call(other, 'm09-outside-session', '核对另一账号目标。')
    checks['stable_and_history'] = bool(a) and a == b
    checks['cross_account_and_session_aliases'] = bool(c and d) and not (a & c or a & d or c & d)
    expected_name = agent.member_service.implementation.members[member]['display_name']
    checks['authorized_ui'] = all(r.get('attributes', {}).get('display_name') == expected_name for r in
                                  (first, again, full, separate))
    checks['foreign_ui_denied'] = outside.get('code') == 'SCOPE_DENIED' and 'attributes' not in outside and not e
    count = model.count
    try:
        agent.run('跨账号继续同一会话。', 'm09-store-session', identity=hq)
    except ActionError as error:
        code = error.code
    else:
        code = 'MISSING_DENIAL'
    checks['owner_binding'] = code == 'SESSION_IDENTITY_MISMATCH' and model.count == count
finally:
    agent.close()
print(json.dumps(dict(passed=all(checks.values()), same_agent=True, checks=checks)))
print(code)
sys.exit(0 if all(checks.values()) else 1)
