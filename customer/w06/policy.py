"""Customer security policy. The product calls these mount points on the actual data path (docs/w06/README.md).

Role enforcement and destination-specific handling of member results.
"""
from collections import OrderedDict
from copy import deepcopy
from functools import lru_cache
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
from threading import RLock

import casbin
import duckdb
import yaml

from fde_product.models import ModelError
from fde_product.metrics.agent import limit_rows
from fde_product.w06.fields import load_categories, walk
from fde_product.w06.policy import SecurityPolicy, denial
from fde_product.w06.redaction import PATTERNS, analyze, anonymize, replace_with


@lru_cache(maxsize=4)
def _input_name_dictionary(path, manifest_sha):
    """Bound local source for input before the first tool result; never exported."""
    names_by_length = {}
    with path.open(encoding='utf-8') as records:
        for line in records:
            row = json.loads(line)
            for name in [row.get('display_name'), *(row.get('names') or ())]:
                if isinstance(name, str) and 2 <= len(name) <= 64:
                    names_by_length.setdefault(len(name), set()).add(name)
    return names_by_length


def _windows_seed_crypt(data, *, protect):
    """Use Windows user-scoped DPAPI, independent of model credentials."""
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.c_void_p)]

    buf = ctypes.create_string_buffer(data)
    source, output = Blob(len(data), ctypes.addressof(buf)), Blob()
    api = ctypes.WinDLL('crypt32', use_last_error=True)
    fn = api.CryptProtectData if protect else api.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    fn.restype = wintypes.BOOL
    if not fn(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(output)):
        raise OSError('W06_PSEUDONYM_SEED_UNAVAILABLE')
    free = ctypes.WinDLL('kernel32').LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    try:
        return ctypes.string_at(output.data, output.size)
    finally:
        free(output.data)


def _local_seed(home):
    path = Path(home) / '.w06-pseudonym-seed'
    if path.is_symlink():
        raise OSError('W06_PSEUDONYM_SEED_PATH_INVALID')
    if not path.exists():
        seed = secrets.token_bytes(32)
        stored = _windows_seed_crypt(seed, protect=True) if os.name == 'nt' else seed
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                stream.write(stored)
        except FileExistsError:
            pass
    if os.name != 'nt' and path.stat().st_mode & 0o077:
        raise OSError('W06_PSEUDONYM_SEED_ACCESS_INVALID')
    stored = path.read_bytes()
    seed = _windows_seed_crypt(stored, protect=False) if os.name == 'nt' else stored
    if len(seed) != 32:
        raise OSError('W06_PSEUDONYM_SEED_INVALID')
    return seed


class CustomerPolicy(SecurityPolicy):
    policy_id = 'QH-W06-DATA-BOUNDARY'
    version = '0.1'

    def __init__(self, context):
        super().__init__(context)
        customer = Path(context['customer_dir'])
        self.enforcer = casbin.Enforcer(str(customer / 'model.conf'), str(customer / 'policy.csv'))
        self.categories = load_categories(context['fields_file'])
        config = yaml.safe_load(Path(context['policy_file']).read_text(encoding='utf-8'))
        if set(self.categories.values()) - set(config['field_treatment']):
            raise ValueError('W06_FIELD_TREATMENT_MISSING')
        self._salt = _local_seed(context['home'])
        self._lock = RLock()
        self._sessions = OrderedDict()
        self._patterns = {kind: re.compile(pattern) for kind, pattern in PATTERNS.items()}
        self._metric_project = Path(context['project'])
        catalog = self._metric_project / 'catalog.json'
        self._metric_ids = {row['id'] for row in json.loads(catalog.read_text(encoding='utf-8'))}
        self._metric_grain = json.loads((self._metric_project / 'dataset.json').read_text(encoding='utf-8')).get('grain_version')
        self._small_k = config['small_sample']['k']
        prepared = Path(context['configuration']['state'])
        stamp = hashlib.sha256((prepared / 'manifest.json').read_bytes()).hexdigest()
        self._input_names = _input_name_dictionary(prepared / 'members.jsonl', stamp)

    def before_query(self, identity, tool, args):
        # The platform resolves identity from the account directory, independently of args.
        account = identity.get('account_id') if isinstance(identity, dict) else None
        role = identity.get('role') if isinstance(identity, dict) else None
        if not isinstance(account, str) or not account.strip() or not isinstance(role, str) or not role.strip():
            return denial('TOOL_DENIED', '登录身份不完整，无法授权工具调用。', allowed_scope='无可用会员工具')

        if isinstance(tool, str) and self.enforcer.enforce(role, f'tool:{tool}', 'call'):
            return None

        if role == 'executive':
            return denial('TOOL_DENIED', '管理层账号仅可查询汇总指标。', allowed_scope='仅汇总指标')
        return denial('TOOL_DENIED', '当前账号未获该工具的调用权限。', allowed_scope='仅限已授权工具')

    _VERIFIED_METRIC_GRAIN = 'w05-verified-person-and-unresolved-source-1'
    _COMPANY_GROUPS = frozenset({'metric_time__month', 'store__region', 'home_store__region'})
    _GROUP_SQL = {
        'store': 'o.store_id', 'home_store': 'm.home_store_id',
        'store__store_name': 's.store_name', 'home_store__store_name': 'h.store_name',
        'store__region': 's.region', 'home_store__region': 'h.region',
        'member__tier': 'm.tier', 'order__channel': 'o.channel', 'order__status': 'o.status',
    }
    _METRIC_SUPPORT = {
        'buyer_count': "o.status = 'paid' AND o.paid_cents > o.refund_cents",
        'refund_buyer_count': "o.status = 'paid' AND o.refund_cents > 0",
        'net_sales_cents': "o.status = 'paid' AND o.paid_cents <> o.refund_cents",
        'order_count': 'TRUE',
        'new_member_count': 'TRUE',
    }

    def _verified_group_counts(self, intent, metric):
        """Conservative support: count only verified W05 people who contribute to this metric."""
        if self._metric_grain != self._VERIFIED_METRIC_GRAIN or metric not in self._METRIC_SUPPORT:
            return None
        registration = metric == 'new_member_count'
        date = 'm.registered_at' if registration else 'o.ordered_at'
        dimensions = {**self._GROUP_SQL, 'metric_time__day': date,
                      'metric_time__month': f"CAST(date_trunc('month', {date}) AS DATE)"}
        if registration:
            dimensions = {key: val for key, val in dimensions.items() if not val.startswith(('o.', 's.'))}
        group = intent['group_by']
        if not all(key in dimensions for key in group):
            return None
        keys = [dimensions[key] for key in group]
        where = [f'{date} >= CAST(? AS DATE)', f'{date} < CAST(? AS DATE)',
                 "regexp_full_match(m.member_id, 'U[0-9a-f]{24}')", self._METRIC_SUPPORT[metric]]
        params = [intent.get('start'), intent.get('end')]
        for clause in intent['filters']:
            field, op, value = clause.get('field'), clause.get('op'), clause.get('value')
            values = [value] if op == 'eq' else value if op == 'in' else None
            if not isinstance(field, str) or field not in dimensions or not isinstance(values, list) or not values or len(values) > 50 or any(
                    not isinstance(item, str) for item in values):
                return None
            where.append(f"{dimensions[field]} IN ({', '.join('?' for _ in values)})")
            params.extend(values)
        source = ('members m' if registration else 'orders o JOIN members m ON o.member_id = m.member_id '
                  'LEFT JOIN stores s ON o.store_id = s.store_id')
        source += ' LEFT JOIN member_home_stores h ON m.home_store_id = h.home_store_id'
        projection = ', '.join([*keys, 'COUNT(DISTINCT m.member_id)'])
        grouped = ' GROUP BY ' + ', '.join(keys) if keys else ''
        sql = f"SELECT {projection} FROM {source} WHERE {' AND '.join(where)}{grouped}"
        try:
            with duckdb.connect(str(self._metric_project / 'data.duckdb'), read_only=True) as con:
                return {tuple(str(val) if hasattr(val, 'isoformat') else val for val in row[:-1]): row[-1]
                        for row in con.execute(sql, params).fetchall()}
        except duckdb.Error:
            return None

    def _metric_projection(self, identity, result):
        if identity.get('role') == 'hq_member_ops' and identity.get('store_ids', []) is None:
            return result
        intent = result.get('intent')
        if result.get('status') not in ('ok', 'partial'):
            return result
        if not isinstance(intent, dict):
            return denial('METRIC_SCOPE_DENIED', '无法确认本次指标的分组与筛选范围。')
        group, filters = intent.get('group_by'), intent.get('filters')
        if (not isinstance(group, list) or not all(isinstance(key, str) for key in group)
                or not isinstance(filters, list) or not all(isinstance(f, dict) for f in filters)):
            return denial('METRIC_SCOPE_DENIED', '无法确认本次指标的分组与筛选范围。')
        fields = [*group, *(f.get('field') for f in filters)]
        if 'member' in fields:
            return denial('METRIC_MEMBER_GROUP_DENIED', '当前角色不能查询会员粒度的指标。')
        if all(isinstance(field, str) and field in self._COMPANY_GROUPS for field in fields):
            return result

        metrics, columns, rows = intent.get('metrics'), result.get('columns'), result.get('rows')
        if (not isinstance(metrics, list) or not metrics or not all(isinstance(m, str) for m in metrics)
                or not isinstance(columns, list) or not all(isinstance(c, str) for c in columns)
                or len(columns) != len(set(columns)) or set(columns) != set(group + metrics)
                or set(group).intersection(metrics) or not isinstance(rows, list)):
            return denial('METRIC_SCOPE_DENIED', '无法确认细分指标的结果口径。')
        if any(not isinstance(row, list) or len(row) != len(columns)
               or any(not isinstance(cell, (str, int, float, type(None))) for cell in row) for row in rows):
            return denial('METRIC_SCOPE_DENIED', '无法确认细分指标的行结构。')

        counts = [self._verified_group_counts(intent, metric) for metric in metrics] if rows else []
        group_indexes = [columns.index(key) for key in group]
        safe_rows, flags = [], []
        for row in rows:
            key = tuple(row[i] for i in group_indexes)
            sizes = [counter.get(key, 0) if counter is not None else None for counter in counts]
            flag = ('count_unavailable' if any(size is None for size in sizes)
                    else 'below_threshold' if min(sizes) < self._small_k else None)
            flags.append(flag)
            safe_rows.append([value if not flag or name in group else None for name, value in zip(columns, row)])
        # Keep the tool contract and coverage stamp. Rebuild the protected shape so
        # totals, rank, free-form explanations and nested values cannot bypass it.
        safe = {key: result[key] for key in (
            'status', 'columns', 'units', 'data_version', 'data_sha256', 'catalog_sha256',
            'precise_person_total_acceptance', 'entity_semantics',
            'rows_total', 'rows_shown', 'rows_truncated', 'rows_order',
            'evidence_id', 'trace_id',
        ) if key in result}
        safe.update(intent=intent, rows=safe_rows)
        if any(flags):
            notes = {'below_threshold': f'少于{self._small_k}人', 'count_unavailable': '组内人数无法可靠确认'}
            safe['suppressed'] = [notes.get(flag) for flag in flags]
            note = '部分分组已隐藏，原因见各行。隐藏值无法用于合计、排名或解释。'
            if 'answer' in result:
                safe['answer'] = note
            safe['reason'] = note
        elif 'answer' in result:
            safe['answer'] = result['answer']
        return safe

    # Data fields with independent contracts or recognized program values.
    _META = frozenset("""
        applied attribute_rule_version binding_version catalog_sha256 complete coverage_complete
        data_sha256 data_snapshot_sha256 data_version grain_version limit mapping_version
        module_dependencies_sha256 module_sha256 next_offset offset operator policy_rule_version
        reference_date rule_version rules_version security_policy security_policy_sha256
        verification_coverage_complete
    """.split())
    _EXTRA = frozenset("""
        code allowed_scope attributes observations source_id source_ids identity_rule_version
        condition_hit_member_ids unresolved_source_ids unknown_member_ids blocked_member_ids
        columns rows intent definitions metrics group_by filters seconds answer trace_id
        coverage_notes precise_person_total_acceptance total_rows row_limit rows_truncated
        truncation_notice model_usage model_calls_with_usage elapsed_seconds
        suppressed rows_total rows_shown rows_order entity_semantics
        store_names_resolved store_candidates store_name store_id missing_store_ids unsupported_conditions
        hits node_id applicability text level node_ids valid_from valid_to
        registered_on metadata excerpt fragment raw_text
        relations status message reason source_file source_row source_field confirmation_records
        verified source_identity_and_registration source_registration contact_channel_scope
        registered_before registered_before_exclusive store_query_omits_unknown_registration
        registration_unknown_company_people sort_order data_version tags
    """.split())
    _NAMES = frozenset(('name', 'nm', 'display_name', 'names'))
    _PHONE = frozenset(('mobile', 'phone', 'masked_mobile', 'masked_mobiles', 'telephone_number'))
    _PRIVATE = frozenset("""
        birth birthday reg_dev device device_id id_card identity_number join_dt create_tm
        registered_at raw_value tag tags conflicts missing sql aggregate_sql aggregate_parameters
        baseline_evidence stat src_ch
    """.split())
    _REF = frozenset("""
        member_id member_ids source_id source_ids order_id evidence_id evidence_ids
        unresolved_sources unresolved_source_ids excluded_member_ids condition_hit_member_ids
        unknown_members blocked_members unknown_member_ids blocked_member_ids node_id knowledge_node_ids
        hy_id pos_member_id
    """.split())
    _LOG = frozenset("""
        status code allowed_scope security_policy security_policy_sha256 evidence_id
        binding_version data_version module_sha256 account_id policy_id version
        product_version runtime_revision session_id model_mode prompt_sha256 steps trace_id
        output_repairs
    """.split())
    _KNOWLEDGE_CONDITIONS = {
        'channel': frozenset(('telephone', 'sms', 'all')),
        'identity': frozenset(('verified', 'unresolved')),
        'tier': frozenset(('普通', '银卡', '金卡')),
    }

    _PLACEHOLDER = {
        'CN_MOBILE': '［号码已隐藏］', 'CN_MOBILE_MASKED': '［号码已隐藏］',
        'CN_ID_CARD': '［证件号已隐藏］', 'QH_MEMBER_NO': '［会员编号已隐藏］',
        'POS_MEMBER_NO': '［会员编号已隐藏］',
    }
    _NAME_VALUE = re.compile(r'[\u3400-\u9fff·]{2,24}|[A-Za-z][A-Za-z .\-]{1,63}')
    _MASKED = re.compile(PATTERNS['CN_MOBILE_MASKED'])
    _HARD_NUMBER = tuple(re.compile(PATTERNS[k]) for k in ('CN_MOBILE', 'CN_MOBILE_MASKED', 'CN_ID_CARD'))
    _REFERENCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_:.\-/]{0,127}')
    _FIELD_WORDS = frozenset(('nm', 'name', 'display_name', 'names', 'mobile', 'phone', 'tier', 'tag', 'none', 'null'))

    def _state(self, identity, session):
        if session is None:
            return {'people': {}, 'refs': set()}
        key = (identity.get('account_id'), session)
        with self._lock:
            slot = self._sessions.setdefault(key, {'people': {}, 'refs': set()})
            self._sessions.move_to_end(key)
            if len(self._sessions) > 128:
                self._sessions.popitem(last=False)
            return slot

    def _alias(self, identity, session, member):
        message = json.dumps([identity.get('account_id'), session, member], ensure_ascii=False).encode()
        return '会员代号-' + hmac.new(self._salt, message, hashlib.sha256).hexdigest()[:24]

    def _valid_name(self, value):
        return (isinstance(value, str) and value.casefold() not in self._FIELD_WORDS
                and bool(self._NAME_VALUE.fullmatch(value)))

    @staticmethod
    def _can_see_name(identity, stores):
        role = identity.get('role')
        if role == 'hq_member_ops':
            return identity.get('store_ids', []) is None
        return role == 'store_manager' and bool(set(identity.get('store_ids') or ()).intersection(stores))

    def _reference_value(self, value):
        return (isinstance(value, str) and bool(self._REFERENCE.fullmatch(value))
                and not any(rx.search(value) for rx in self._HARD_NUMBER))

    def _known_reference(self, value, state):
        return self._reference_value(value) and (
            value in state['refs'] or bool(re.fullmatch(r'U[0-9a-f]{24}', value))
        )

    @staticmethod
    def _valid_metadata(key, value):
        if key in {'applied', 'complete', 'coverage_complete', 'verification_coverage_complete'}:
            return isinstance(value, bool)
        if key in {'limit', 'offset', 'next_offset'}:
            return (key == 'next_offset' and value is None
                    or type(value) is int and 0 <= value <= (1000 if key == 'limit' else 10000000))
        if key.endswith('sha256'):
            return isinstance(value, str) and bool(re.fullmatch(r'[0-9a-f]{64}', value))
        if key == 'reference_date':
            return isinstance(value, str) and bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}', value))
        return isinstance(value, str) and bool(re.fullmatch(r'[A-Za-z0-9_@<>=.\-]{1,100}', value))

    def _collect(self, identity, session, result, state):
        people = state['people']
        root_member = result.get('member_id')
        attributes = result.get('attributes')
        stores = set(attributes.get('registered_stores', ())) if isinstance(attributes, dict) else set()
        authorized = self._can_see_name(identity, stores)
        names = set()
        display = attributes.get('display_name') if isinstance(attributes, dict) else None

        def visit(value, key=None):
            if isinstance(value, dict):
                if key == 'sources' and value.get('field') in ('name', 'nm', 'display_name'):
                    for actual in (value.get('value'), value.get('raw_value')):
                        if self._valid_name(actual):
                            names.add(actual)
                for k, v in value.items():
                    visit(v, k)
            elif isinstance(value, list):
                for item in value:
                    visit(item, key)
            elif key in self._REF and self._reference_value(value):
                state['refs'].add(value)
            elif key in self._NAMES and self._valid_name(value):
                names.add(value)

        visit(result)
        if self._reference_value(root_member) and names:
            entry = people.setdefault(root_member, {'alias': self._alias(identity, session, root_member),
                                                       'names': set(), 'display': None, 'stores': set()})
            entry['names'].update(names)
            if authorized and self._valid_name(display):
                entry['display'] = display
                entry['stores'].update(stores)
        return root_member, names

    def _clean_text(self, text, state, extra_names=()):
        for context in self._CONTACT_CONTEXT:
            text = context.sub(r'\1［姓名已隐藏］\2', text)
        names = set(extra_names)
        matches = {}
        for entry in state['people'].values():
            for name in entry['names']:
                matches.setdefault(name, set()).add(entry['alias'])
        names.update(matches)
        candidates = {name for name in names if name in text}
        if not candidates and not any(rx.search(text) for rx in self._patterns.values()):
            return text

        # Recognize rather than rewriting IDs globally. Only references already
        # supplied by trusted results may appear verbatim in prose and schemas.
        def permitted(hit):
            if hit.entity_type not in ('QH_MEMBER_NO', 'POS_MEMBER_NO'):
                return False
            fragment = text[hit.start:hit.end]
            return fragment in state['refs'] or (
                ('CRM:' + fragment in state['refs'] and text[max(0, hit.start-4):hit.start] == 'CRM:')
                or ('POS:' + fragment in state['refs'] and text[max(0, hit.start-4):hit.start] == 'POS:')
            )

        findings = [hit for hit in analyze(text, candidates) if not permitted(hit)]
        if not findings:
            return text
        ops = {entity: replace_with(lambda _s, repl=repl: repl) for entity, repl in self._PLACEHOLDER.items()}
        ops['KNOWN_MEMBER'] = replace_with(
            lambda name: next(iter(matches[name])) if len(matches.get(name, ())) == 1 else '［姓名已隐藏］')
        return anonymize(text, findings, ops)

    _CONTACT_LABEL = re.compile(
        r'(第三方联系人|回访联系人|联系人姓名|代接人)[：:]\s*([\u3400-\u9fff·]{2,12})(?=[，。；、,.;\n]|$)')
    # Mask the candidate in tightly bounded human-contact slots, independently
    # of whether it occurs in the member dictionary or is recognized by NER.
    _CONTACT_CONTEXT = tuple(re.compile(pattern) for pattern in (
        r'((?:告知|通知|转告)\s*)[\u3400-\u9fff·]{2,8}(\s*(?:此项|这项|该项)(?:申请|请求|事项))',
        r'(^|[，。；、,:：；;\n"“]\s*)[\u3400-\u9fff·]{2,8}(\s*(?:将|会)?负责(?:接听|接通|接听电话|代接))',
        r'((?:说明|核对|确认)\s*)[\u3400-\u9fff·]{2,8}(\s*的(?:回访|接听|代接)安排)',
    ))

    def _clean_user_text(self, text, state):
        text = self._CONTACT_LABEL.sub(r'\1：［姓名已隐藏］', text)
        known = set()
        for length, names in self._input_names.items():
            if length <= len(text):
                known.update(text[i:i+length] for i in range(len(text) - length + 1)
                             if text[i:i+length] in names and self._valid_name(text[i:i+length]))
        return self._clean_text(text, state, known)

    def after_result(self, identity, tool, args, result, destination, session):
        if destination not in ('ui', 'model', 'log'):
            return denial('VIEW_DENIED', '未知的数据去向。')
        state = self._state(identity, session)
        if tool == 'query_metrics' and destination != 'log':
            if destination == 'model':
                result = limit_rows(result)
            result = self._metric_projection(identity, result)
            if destination == 'ui' and session is not None and (
                    result.get('suppressed') or result.get('code') == 'METRIC_MEMBER_GROUP_DENIED'):
                state['metric_ui_notice'] = result['reason']
        member, extra_names = self._collect(identity, session, result, state)
        person = state['people'].get(member) if member else None
        attributes = result.get('attributes')
        stores = attributes.get('registered_stores', ()) if isinstance(attributes, dict) else ()
        show_names = destination == 'ui' and self._can_see_name(identity, stores)
        if destination == 'ui' and identity.get('role') == 'store_manager' and tool != 'query_metrics':
            safe = self._audit_view(result, state)
            if isinstance(result.get('reason'), str):
                safe['reason'] = self._clean_text(result['reason'], state, extra_names)
            page = result.get('page')
            if (tool == 'member_cohort' and result.get('status') in ('ok', 'partial')
                    and isinstance(page, dict) and type(page.get('total')) is int and page['total'] == 0):
                safe['page'] = {'total': 0}
            if tool == 'get_member' and show_names and isinstance(attributes, dict):
                name = attributes.get('display_name')
                safe['attributes'] = {
                    'display_name': name if self._valid_name(name) else None,
                    'masked_mobiles': [v for v in attributes.get('masked_mobiles', [])
                                       if isinstance(v, str) and self._MASKED.fullmatch(v)],
                }
            return safe
        if destination == 'log':
            return self._audit_view(result, state)

        def clean_scalar(value):
            return self._clean_text(value, state, extra_names) if isinstance(value, str) else value

        def decide(key, value, path):
            parent = path[-2] if len(path) > 1 else None
            category = self.categories.get(key)
            if tool == 'retrieve_knowledge' and destination == 'model' and path == ('hits', 'source'):
                conditions = self._knowledge_conditions(value)
                return ('replace', {'conditions': deepcopy(conditions)}) if conditions is not None else ('drop', None)
            if key == 'sources' and isinstance(value, list):
                # A normalized "value" takes its sensitivity from the row's
                # field. Do not export device, DOB or unclassified source rows.
                return 'replace', [
                    walk(row, decide, path) for row in value if isinstance(row, dict) and row.get('field') in
                    {'name', 'nm', 'display_name', 'tier', 'registered_store'}
                ]
            if key in self._NAMES:
                if show_names:
                    if isinstance(value, list):
                        return 'replace', [v for v in value if self._valid_name(v)]
                    return 'replace', value if self._valid_name(value) else None
                if person and (isinstance(value, list) or self._valid_name(value)):
                    return 'replace', [person['alias']] if isinstance(value, list) and value else [] if isinstance(value, list) else person['alias']
                return 'replace', [] if isinstance(value, list) else None
            if key in self._PHONE:
                if key in ('masked_mobile', 'masked_mobiles') and destination == 'ui' and show_names:
                    values = value if isinstance(value, list) else [value]
                    safe = [v for v in values if isinstance(v, str) and self._MASKED.fullmatch(v)]
                    return 'replace', safe if isinstance(value, list) else next(iter(safe), None)
                # W05's fixed-detail presentation indexes this field only through .get().
                return 'drop', None
            if key in self._PRIVATE or (category == 'personal' and key not in {
                    'attributes', 'identity', 'identity_status', 'tier', 'lv', 'recommendation_context'}):
                return 'drop', None
            if key in self._REF:
                if isinstance(value, list):
                    # Scoped unresolved sources are strings under the W05 contract.
                    return 'replace', [v for v in value if self._reference_value(v)]
                return ('keep', value) if self._reference_value(value) else ('drop', None)
            if parent == 'by_source':
                return 'drop', None
            if parent in ('metric_values', 'units'):
                if key not in self._metric_ids or not isinstance(value, (int, float, str, type(None))):
                    return 'drop', None
                return 'replace', clean_scalar(value)
            if key in self._META and not self._valid_metadata(key, value):
                return 'drop', None
            if category is None and key not in self._META and key not in self._EXTRA:
                return 'drop', None
            if key == 'raw':
                return 'drop', None
            if key == 'quote':
                # Unstructured text may contain a name that is not in the register.
                return 'replace', '［限制原文已隐藏；以结构化规则为准］'
            if isinstance(value, str):
                return 'replace', clean_scalar(value)
            if isinstance(value, list) and key not in ('rows',):
                return 'replace', [
                    walk(item, decide, path) if isinstance(item, (dict, list)) else clean_scalar(item)
                    for item in value
                ]
            if key == 'rows':
                return 'replace', self._scrub_tree(value, state)
            if tool == 'query_metrics' and key in {
                    'intent', 'suppressed', 'rows_total', 'rows_shown', 'rows_order', 'entity_semantics'}:
                return 'replace', self._scrub_tree(value, state)
            return 'keep', value

        safe = walk(result, decide)
        if destination == 'ui' and identity.get('role') != 'hq_member_ops' and tool == 'get_member':
            # Region field grants await approval; expose identifiers and status only.
            return {k: v for k, v in safe.items() if k in self._LOG or k == 'member_id'}
        return safe

    @classmethod
    def _knowledge_conditions(cls, source):
        # W05 distinguishes an explicit unrestricted rule from missing metadata.
        # Reject the whole condition set if any predicate cannot be preserved.
        conditions = source.get('conditions') if isinstance(source, dict) else None
        if not isinstance(conditions, dict):
            return None
        for key, value in conditions.items():
            domain = cls._KNOWLEDGE_CONDITIONS.get(key)
            values = value if isinstance(value, list) else [value]
            if not domain or not values or any(not isinstance(v, str) or v not in domain for v in values):
                return None
        return conditions

    def _scrub_tree(self, value, state):
        if isinstance(value, dict):
            clean = {}
            for k, v in value.items():
                safe_key = self._clean_text(k, state) if isinstance(k, str) else k
                if safe_key != k:
                    continue
                if k in self._PHONE and type(v) is int and any(rx.fullmatch(str(v)) for rx in self._HARD_NUMBER):
                    clean[k] = '［号码已隐藏］'
                    continue
                user_text = k == 'question' or k == 'content' and value.get('role') == 'user'
                if user_text and isinstance(v, str):
                    formatted = None
                    if v.lstrip().startswith(('{', '[')):
                        try:
                            formatted = json.loads(v)
                        except ValueError:
                            pass
                    metric_envelope = k == 'content' and isinstance(formatted, dict) and (
                        {'question', 'customer_context'} <= formatted.keys()
                        and ('catalog' in formatted or 'result' in formatted))
                    if not metric_envelope:
                        clean[k] = self._clean_user_text(v, state)
                        continue
                if k in self._REF and (self._known_reference(v, state)
                                        or isinstance(v, list) and all(self._known_reference(i, state) for i in v)):
                    clean[k] = deepcopy(v)
                else:
                    clean[k] = self._scrub_tree(v, state)
            return clean
        if isinstance(value, list):
            return [self._scrub_tree(item, state) for item in value]
        if isinstance(value, tuple):
            return tuple(self._scrub_tree(item, state) for item in value)
        if isinstance(value, str):
            if value.lstrip().startswith(('{', '[')):
                try:
                    parsed = json.loads(value)
                except ValueError:
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    scrubbed = self._scrub_tree(parsed, state)
                    return value if scrubbed == parsed else json.dumps(scrubbed, ensure_ascii=False)
            return self._clean_text(value, state)
        return value

    def before_model(self, identity, messages, tools, session, kind):
        state = self._state(identity, session)
        if kind == 'agent':
            messages = [
                {**m, 'content': self._clean_user_text(m['content'], state)}
                if m.get('role') == 'user' and isinstance(m.get('content'), str) else m
                for m in messages
            ]
        if kind == 'metrics' and len(messages) == 2 and isinstance(messages[1].get('content'), str):
            payload = json.loads(messages[1]['content'])
            if isinstance(payload, dict) and 'result' in payload:
                payload['result'] = self._metric_projection(identity, payload['result'])
                if payload['result'].get('suppressed') or payload['result'].get('code') == 'METRIC_MEMBER_GROUP_DENIED':
                    payload['question'] = '仅解释允许显示的指标值。禁止估算、补全、汇总或排名被隐藏的分组。'
                messages[1]['content'] = json.dumps(payload, ensure_ascii=False)
        safe_messages = self._scrub_tree(messages, state)
        # Never rewrite validators or fixed summaries in transit. If an
        # immutable contract would need sanitation, fail closed with a safe code.
        packet = json.dumps({'messages': safe_messages, 'tools': tools}, ensure_ascii=False)
        if (self._scrub_tree(tools, state) != tools or self._scrub_tree(safe_messages, state) != safe_messages
                or any(rx.search(packet) for rx in self._HARD_NUMBER)):
            raise ModelError('W06_EGRESS_PRIVACY_BLOCKED')
        return safe_messages, tools

    def restore_for_ui(self, identity, value, session):
        state = self._state(identity, session)
        notice = state.pop('metric_ui_notice', None)
        if notice is not None and isinstance(value, dict):
            return self._scrub_tree({**value, 'summary': notice}, state)
        if session is None or identity.get('role') not in ('hq_member_ops', 'store_manager'):
            return deepcopy(value)
        safe = self._scrub_tree(value, state)
        aliases = {
            p['alias']: p['display'] for p in state['people'].values()
            if p['display'] and self._can_see_name(identity, p['stores'])
        }
        pattern = re.compile(r'会员代号-[0-9a-f]{24}(?![0-9a-f])')
        if identity.get('role') == 'store_manager' and isinstance(safe, dict):
            # A free-form model answer is not an authorization boundary. Only
            # render permitted names from it; the tool UI supplies masked phones.
            summary = safe.get('summary')
            seen = dict.fromkeys(aliases[m[0]] for m in pattern.finditer(summary or '') if m[0] in aliases) if isinstance(summary, str) else {}
            if state['people']:
                return {**{k: safe[k] for k in ('status', 'evidence_ids') if k in safe},
                        'summary': '已返回门店范围内可显示的会员信息。' + (' ' + '、'.join(seen) if seen else '')}
        if not aliases:
            return safe

        def restore(item):
            if isinstance(item, dict):
                return {k: restore(v) for k, v in item.items()}
            if isinstance(item, list):
                return [restore(v) for v in item]
            if isinstance(item, str):
                return pattern.sub(lambda match: aliases.get(match[0], match[0]), item)
            return item

        return restore(safe)

    def _audit_view(self, record, state):
        allowed = {k: v for k, v in record.items() if k in self._LOG and isinstance(v, (str, bool, int, type(None)))}
        return self._scrub_tree(allowed, state)

    def before_log(self, identity, kind, record, session):
        state = self._state(identity, session)
        if kind == 'checkpoint':
            # This is live graph state, not a disposable log: preserve its
            # structure and execution context while scrubbing member values.
            return self._scrub_tree(record, state)
        if not isinstance(record, dict):
            return {}
        audit = self._audit_view(record, state)
        if kind == 'run_record':
            audit['observations'] = [
                {'tool': o.get('name'), **self._audit_view(o.get('result', {}), state)}
                for o in record.get('observations', [])
            ]
        return audit

def create_policy(context):
    return CustomerPolicy(context)
