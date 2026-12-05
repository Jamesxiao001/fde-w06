"""Customer row scope inside the shared member service: member_cohort, get_member and member_relations.

identity carries account_id, role, scope_level, region and store_ids (None means the whole company), resolved by
the product from the account table. Filter in the query; never widen or silently narrow what the user asked for.
"""
from fde_product.w06.service import ScopedService
from fde_product.w06.policy import denial
from fde_product.w05.contracts import CohortRequest, Page
from fde_product.w05.semantics import decision_basis, follow_up_requirements

from copy import deepcopy
from datetime import date

import duckdb


def scope_denial(*, cohort=False):
    details = {'member_ids': []} if cohort else {}
    return denial(
        'SCOPE_DENIED',
        '请求超出当前账号的门店管辖范围。',
        allowed_scope='当前账号获准访问的门店',
        **details,
    )


class CustomerScopedService(ScopedService):
    def scoped_cohort(self, args, identity):
        request = CohortRequest.model_validate(args)
        allowed = identity['store_ids']
        asked = set(request.store_ids or ())
        if request.store_id is not None:
            asked.add(request.store_id)
        if request.unsupported_conditions:
            return self.cohort(args, scope=allowed)
        if asked and asked - self.existing_stores():
            return {'status': 'not_found', 'code': 'STORE_NOT_FOUND', 'member_ids': []}
        if allowed is None:
            return self.cohort(args)
        if not allowed or asked - set(allowed):
            return scope_denial(cohort=True)

        result = self.cohort(args, scope=allowed)
        if result.get('status') not in ('ok', 'partial'):
            # W05 can return a failed aggregate payload; expose only its status/code.
            if 'rows' in result or 'aggregate_sql' in result:
                return {'status': result['status'], 'code': result.get('code') or 'MEMBER_AGGREGATE_FAILED',
                        'member_ids': []}
            return result

        # Preserve W05 candidate selection on the company metric, restricted by
        # registration scope. The underlying amounts and dates are not scoped.
        result = deepcopy(result)
        for member in result['members']:
            member.update(metric_values={}, last_effective_purchase=None, dormant_days=None)
            member.pop('comparison', None)
        result['comparison_condition'] = None
        result['aggregate_evidence'] = {
            key: value for key, value in result['aggregate_evidence'].items()
            if key in ('data_sha256', 'catalog_sha256', 'units')
        }
        effective = asked or set(allowed)
        result['unresolved_sources'] = [
            sid for sid in result['unresolved_sources']
            if self.sources.get(sid, {}).get('registered_store') in effective
        ]
        result['range_notice'].pop('registration_unknown_company_people', None)
        result['result_scope']['transaction_values'] = (
            '名单按注册门店限定，筛选沿用 W05 全公司计算口径；结果不提供公司范围内的会员金额、'
            '最近消费或两期统计，不得用名单判断本店交易事实或可联系资格。'
        )
        return result

    def _visible_sources(self, member_id, allowed):
        """Only sources with a known registration inside the account scope."""
        return {
            source_id: self.sources[source_id]
            for source_id in self.members[member_id]['source_ids']
            if self.sources[source_id].get('registered_store') in allowed
        }

    def _scoped_attributes(self, member_id, visible, allowed):
        member = self.members[member_id]
        fields = {'name', 'masked_mobile', 'tier'}
        evidence = [
            deepcopy(item) for item in member.get('sources', [])
            if item.get('source_id') in visible and item.get('field') in fields
        ]
        names = sorted({item['value'] for item in evidence
                        if item.get('field') == 'name' and isinstance(item.get('value'), str) and item['value']})
        phones = sorted({item['value'] for item in evidence
                         if item.get('field') == 'masked_mobile' and isinstance(item.get('value'), str) and item['value']})
        # Retain a W05 display value only when an authorized source supports it.
        return {
            'member_id': member_id,
            'display_name': member['display_name'] if member.get('display_name') in names else None,
            'names': names,
            'masked_mobiles': [phone for phone in phones if phone in member.get('masked_mobiles', [])],
            'tier': member['tier'] if any(row['field'] == 'tier' and row.get('value') == member.get('tier')
                                         for row in evidence) else None,
            'identity_status': member['identity_status'],
            'source_ids': sorted(visible),
            'registered_stores': sorted(set(member['registered_stores']) & allowed),
            'sources': evidence,
            'attribute_rule_version': member.get('attribute_rule_version'),
        }

    def _scoped_policy(self, member_id, visible):
        # Retain the original conservative channel and exclusion decisions. A
        # source outside the account's view can still impose a restriction.
        policy = deepcopy(self.policies[member_id])
        policy['account_exclusions'] = [sid for sid in policy['account_exclusions'] if sid in visible]
        for key in ('restriction_evidence', 'confirmed_exclusions', 'pending_verifications'):
            entries = policy[key]
            visible_entries = [
                {k: v for k, v in entry.items() if k in ('source_id', 'scope', 'rule_version', 'kind')}
                for entry in entries if entry.get('source_id') in visible
            ]
            if len(visible_entries) != len(entries):
                visible_entries.append({'scope': 'unknown', 'reason': '部分限制依据不在可见范围。'})
            policy[key] = visible_entries
        return policy

    def scoped_detail(self, args, identity):
        allowed = identity['store_ids']
        if allowed is None:
            return self.detail(args)
        allowed = set(allowed)
        member_id = args['member_id']
        if not allowed.intersection(self.registered_stores(member_id) or ()):
            return scope_denial()
        reference = args.get('reference_date', self.dataset['reference_date'])
        if reference != self.dataset['reference_date']:
            return {'status': 'unsupported', 'code': 'REPREPARE_POLICY_FOR_REFERENCE_DATE'}

        visible = self._visible_sources(member_id, allowed)
        attributes = self._scoped_attributes(member_id, visible, allowed)
        policy = self._scoped_policy(member_id, visible)
        ref = date.fromisoformat(reference)
        days = args.get('dormant_days', 60)
        with duckdb.connect(str(self.project / 'data.duckdb'), read_only=True) as con:
            latest = con.execute(
                "SELECT max(CAST(ordered_at AS DATE)) FROM raw_orders WHERE member_id = ? "
                "AND store_id IN (SELECT unnest(?)) AND ordered_at < ? "
                "AND status = 'paid' AND paid_cents > refund_cents",
                [member_id, sorted(allowed), ref],
            ).fetchone()[0]
        age = (ref - latest).days if latest is not None else None
        covered = self.covered(ref, days)
        state = self.channel_state(policy, args.get('channel'))
        decision = decision_basis(attributes, policy, covered, latest, state)
        follow_up_policy = {**policy, 'restriction_evidence': [
            entry for entry in policy['restriction_evidence'] if 'source_id' in entry
        ]}
        original_policy = self.policies[member_id]
        uncertain = (attributes['identity_status'] != 'verified' or not covered or latest is None
                     or bool(original_policy['pending_verifications']) or state == 'unknown')
        return {
            'status': 'unknown' if uncertain else 'ok',
            'member_id': member_id,
            'attributes': attributes,
            'policy': policy,
            'last_effective_purchase': str(latest) if latest is not None else None,
            'dormant_days': age,
            'dormancy_condition': {
                'threshold_days': days, 'operator': 'gte', 'matches': age >= days if age is not None and covered else None,
                'scope': 'authorized_store_purchase_only; full_cohort_requires_member_cohort',
            },
            'recommendation_allowed': decision['result'],
            'recommendation_decision': decision,
            'presentation_scope': 'authorized_store_facts',
            'recommendation_context_purpose': 'knowledge_applicability_only; tier does not decide recommendation_allowed',
            'follow_up_owners': {'source_identity_and_registration': '老周', 'contact_channel_scope': '小林'},
            'follow_up_requirements': follow_up_requirements(attributes, list(visible.values()), follow_up_policy, state),
            'recommendation_context': {'channel': args.get('channel'),
                                       'identity': 'verified' if attributes['identity_status'] == 'verified' else 'unresolved',
                                       'tier': attributes['tier']},
            'coverage_complete': covered,
            'reference_date': reference,
            'actual_contact_authorized': False,
        }

    def scoped_relations(self, args, identity):
        allowed = identity['store_ids']
        if allowed is None:
            return self.relations(args)
        allowed = set(allowed)
        member_id = args['member_id']
        registration = allowed.intersection(self.registered_stores(member_id) or ())
        if not registration:
            return scope_denial()
        visible = self._visible_sources(member_id, allowed)
        page = Page.model_validate(args.get('page', {}))
        where = 'FROM raw_orders WHERE member_id = ? AND store_id IN (SELECT unnest(?))'
        params = [member_id, sorted(allowed)]
        with duckdb.connect(str(self.project / 'data.duckdb'), read_only=True) as con:
            total = con.execute('SELECT count(*) ' + where, params).fetchone()[0]
            cursor = con.execute('SELECT * ' + where + ' ORDER BY ordered_at, order_id LIMIT ? OFFSET ?',
                                 [*params, page.limit, page.offset])
            names = [column[0] for column in cursor.description]
            orders = [dict(zip(names, row)) for row in cursor.fetchall()]
        for order in orders:
            source = self.source_orders.get(order['order_id'])
            if source and source.get('source_id') in visible:
                order['provenance'] = dict(source)
        next_offset = page.offset + len(orders)
        return {
            'status': 'ok' if self.members[member_id]['identity_status'] == 'verified' else 'unknown',
            'member_id': member_id,
            'accounts': [{k: v for k, v in source.items() if k != 'raw'} for source in visible.values()],
            'registered_stores': sorted(registration),
            'orders': orders,
            'cards': [],
            'card_scope': '卡记录缺少可核实的门店归属，当前有限范围不展示。',
            'coverage': self.dataset['coverage'],
            'page': {'total': total, 'returned': len(orders), 'offset': page.offset, 'limit': page.limit,
                     'next_offset': next_offset if next_offset < total else None,
                     'complete': page.offset == 0 and len(orders) == total},
        }


def create_service(context):
    return CustomerScopedService(context)
