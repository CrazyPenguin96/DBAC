from common.models import Policy
from host.policy_engine.conflict import may_conflict, conflict_check


def test_may_conflict_simple():
    p1 = Policy(id='a', effect='Permit', target={'op': 'write', 'object': '/p1/*'}, cond={'eq': {'k': 'env.x', 'v': 1}})
    p2 = Policy(id='b', effect='Deny', target={'op': 'write', 'object': '/p1/*'}, cond={'eq': {'k': 'env.x', 'v': 1}})
    assert may_conflict(p1, p2) is True
    cs = conflict_check([p1, p2])
    assert ('a', 'b') in cs or ('b', 'a') in cs


def test_no_conflict_different_op():
    p1 = Policy(id='a', effect='Permit', target={'op': 'read', 'object': '/p1/*'}, cond={'true': True})
    p2 = Policy(id='b', effect='Deny', target={'op': 'write', 'object': '/p1/*'}, cond={'true': True})
    assert may_conflict(p1, p2) is False

