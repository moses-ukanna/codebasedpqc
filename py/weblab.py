"""
Glue between the web page and mceliece_lab.py.

Two separate Python runtimes use this file:
  * the HOST runtime creates challenges, keeps the secret key, answers the oracle
    and checks answers;
  * the STUDENT runtime runs the student's attack code and only ever sees the
    public challenge.
"""

import json
import random
import time
import traceback
import types

import mceliece_lab as ml

# --------------------------------------------------------------------------
# HOST side
# --------------------------------------------------------------------------
_secret = None
_oracle_queries = 0
_query_limit = 0


def info():
    return json.dumps({
        "version": ml.__version__,
        "levels": {str(k): {**v, "k": v["n"] - v["m"] * v["t"],
                            **{kk: round(vv, 1) for kk, vv in ml.estimate(v["n"], v["n"] - v["m"] * v["t"], v["t"]).items()}}
                   for k, v in ml.LEVELS.items()},
        "scenarios": ml.SCENARIOS,
    })


def new_challenge(level, scenario, seed=None):
    global _secret, _oracle_queries, _query_limit
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    pub, secret = ml.build_challenge(int(level), scenario, rng)
    _secret = secret
    _oracle_queries = 0
    _query_limit = 20 * pub["params"]["n"]
    return json.dumps(pub)


def forget_secret():
    global _secret
    _secret = None


def reset_oracle(limit=None):
    global _oracle_queries, _query_limit
    _oracle_queries = 0
    if limit:
        _query_limit = int(limit)


def oracle(c_hex):
    """1 = decrypts, 0 = fails, -1 = query limit reached / no secret."""
    global _oracle_queries
    if _secret is None:
        return -1
    _oracle_queries += 1
    if _oracle_queries > _query_limit:
        return -1
    return 1 if ml.decrypt(_secret["_sk"], int(c_hex, 16)) is not None else 0


def check(pub_json, msg_hex):
    ch = ml.Challenge(json.loads(pub_json))
    if msg_hex is None:
        return False
    return ml.check_answer(ch, int(msg_hex, 16))


def answer_file():
    if _secret is None:
        return None
    sk = _secret["_sk"]
    s = {k: v for k, v in _secret.items() if k != "_sk"}
    s.update({"goppa_polynomial": sk.g, "support": sk.support, "permutation": sk.perm})
    return json.dumps(s, indent=1)


def reveal(pub_json):
    if _secret is None:
        return None
    ch = ml.Challenge(json.loads(pub_json))
    m = ml.str_to_bits(_secret["message"])
    out = {"message_bits": _secret["message"], "error_bits": _secret["errors"][0]}
    if ch.scenario == "leaky":
        out["message_text"] = ml.bits_to_text(m, ch.k)
    return json.dumps(out)


def run_cli(args_json):
    try:
        ml.main(json.loads(args_json))
    except SystemExit:
        pass


# --------------------------------------------------------------------------
# STUDENT side
# --------------------------------------------------------------------------
def _student_traceback():
    tb = traceback.format_exc().splitlines()
    keep, show = [], False
    for line in tb:
        if 'File "my_attack.py"' in line:
            show = True
        if line.startswith("Traceback"):
            keep.append(line)
        elif show or not line.startswith("  "):
            keep.append(line)
    return "\n".join(keep)


def run_attack(code, pub_json, has_oracle):
    queries = [0]
    oracle_fn = None
    if has_oracle:
        from js import oracle_js  # synchronous bridge to the host runtime

        def oracle_fn(ciphertext):
            queries[0] += 1
            r = oracle_js(format(int(ciphertext), "x"))
            if r == -1:
                raise RuntimeError("oracle query limit reached")
            return bool(r)

    t0 = time.time()
    try:
        mod = types.ModuleType("my_attack")
        mod.__file__ = "my_attack.py"
        exec(compile(code, "my_attack.py", "exec"), mod.__dict__)
        if not hasattr(mod, "attack"):
            raise AttributeError("your code must define a function attack(ch)")
        ch = ml.Challenge(json.loads(pub_json), oracle_fn)
        answer = mod.attack(ch)
        seconds = time.time() - t0
        try:
            msg = ml.normalise_answer(answer, ch)
        except Exception as e:
            return json.dumps({"status": "bad_answer", "error": f"could not read your answer: {e}",
                               "seconds": seconds, "queries": queries[0]})
        return json.dumps({"status": "answered", "message": None if msg is None else format(msg, "x"),
                           "seconds": seconds, "queries": queries[0]})
    except KeyboardInterrupt:
        return json.dumps({"status": "stopped", "seconds": time.time() - t0, "queries": queries[0]})
    except BaseException:
        return json.dumps({"status": "crashed", "error": _student_traceback(),
                           "seconds": time.time() - t0, "queries": queries[0]})


def run_baseline(method, pub_json, max_seconds):
    ch = ml.Challenge(json.loads(pub_json))
    fn = {"brute": ml.brute_force, "prange": ml.prange, "lee-brickell": ml.lee_brickell}[method]
    t0 = time.time()
    try:
        msg, work = fn(ch, float(max_seconds))
    except KeyboardInterrupt:
        return json.dumps({"status": "stopped", "seconds": time.time() - t0})
    return json.dumps({"status": "answered", "message": None if msg is None else format(msg, "x"),
                       "work": work, "seconds": time.time() - t0})
