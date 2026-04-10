from host.policy_engine.bytecode import compile_cond_to_bytecode, exec_bytecode


def test_eq_and_rng():
    cond = {'and': [{'eq': {'k': 'env.a', 'v': 1}}, {'rng': {'k': 'env.t', 'l': 0, 'u': 10}}]}
    code = compile_cond_to_bytecode(cond)
    assert exec_bytecode(code, {'env.a': 1, 'env.t': 5}) is True
    assert exec_bytecode(code, {'env.a': 2, 'env.t': 5}) is False
    assert exec_bytecode(code, {'env.a': 1, 'env.t': 50}) is False

