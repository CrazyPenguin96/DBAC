"""tests.test_policy_eval

该单元测试验证论文中使用的 deny-overrides 组合语义：
- 若 Permit 与 Deny 同时命中，应优先返回 Deny。
"""

from common.models import Policy
from host.policy_engine.compiler import compile_policies
from host.policy_engine.evaluator import evaluate_policies


def test_deny_overrides() -> None:
    policies = [
        Policy(
            id='p1',
            effect='Permit',
            target={'op': 'write', 'object': '/p/*'},
            cond={'true': True},
            obligations=['audit'],
        ),
        Policy(
            id='p2',
            effect='Deny',
            target={'op': 'write', 'object': '/p/*'},
            cond={'true': True},
            obligations=[],
        ),
    ]

    # Host 侧编译得到 bundle
    bundle = compile_policies(policies, 1)

    # 扁平化上下文（最小示例）
    flat_ctx = {
        'sub.role': 'engineer',
        'env.alarm_level': 0,
        'sess.token_valid': False,
    }

    decision, obls, reason, matched = evaluate_policies(bundle, 'write', '/p/a', flat_ctx)

    assert decision == 'Deny'
    assert matched == ['p2']
