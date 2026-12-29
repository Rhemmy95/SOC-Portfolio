"""Validate an offline onboarding snapshot before enabling a student. Never grants access."""
import json
import sys

def validate(row, policy):
    groups=set(row['groups'])
    if len(groups)!=1 or not groups.issubset({'G1','G2','G3'}):
        raise ValueError("one student group required")
    group=next(iter(groups))
    expected=policy[group]
    wanted=set(expected['cases'])
    other=set().union(*(set(p['cases']) for g,p in policy.items() if g!=group and g!='demo'))
    if not wanted or wanted & other or policy.get('demo',{}).get('id') in wanted:
        raise ValueError('case mappings overlap or are empty')
    if row['staff'] or row['demo_access'] or set(row['roles'])!=set(expected['roles']):
        raise ValueError('unexpected role or demo access')
    if set(row['customers'])!={expected['customer']} or set(row['alert_customers'])!={expected['customer']}:
        raise ValueError('customer scope mismatch')
    if set(row['effective_cases'])!=wanted or set(row['following'])!=wanted:
        raise ValueError('case or follow mismatch')
    if row['foreign_dashboard_rows']!=0 or row['foreign_record_access']:
        raise ValueError('foreign data visible')
    return group

if __name__=='__main__':
    with open(sys.argv[1]) as f: policy=json.load(f)
    with open(sys.argv[2]) as f: rows=json.load(f)
    verified=[validate(x,policy) for x in rows]
    if set(verified)!={'G1','G2','G3'}:
        raise SystemExit('Include all three groups')
    print('Scope checks passed:',len(verified))
