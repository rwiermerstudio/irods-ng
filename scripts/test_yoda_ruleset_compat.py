#!/usr/bin/env python3
"""Regression test suite for Yoda ruleset compatibility with irods-ng.

Verifies:
1. All .r rules in stock yoda-ruleset parse with 0 skipped rules.
2. Key Yoda .r rules execute accurately (regex validation, tuples, ternary, loops, builtins).
3. Callback MSIs in rods-rule-engine/server.py accept all stock Yoda arities
   (msiSudoObjMetaRemove 6/7-arg, delayExec, msiGetValByKey, applyAllRules, etc.).
4. Zero missing MSIs or arity mismatches across yoda-ruleset/util/msi.py.
"""
from __future__ import annotations

import ast
import glob
import inspect
import os
import re
import sys
from typing import Any, Dict, List, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "crates", "rods-rule-engine"))

import irl  # noqa: E402
import irods_types  # noqa: E402
import server  # noqa: E402

RULESET_DIR = os.environ.get("YODA_RULESET_DIR", "/tmp/yoda-runtime/yoda-ruleset")


class MockREI:
    class _User:
        userName = "technicaladmin"
        rodsZone = "tempZone"

    class _RsComm:
        clientUser = None
        proxyUser = None

    def __init__(self) -> None:
        self.rsComm = self._RsComm()
        self.rsComm.clientUser = self._User()
        self.rsComm.proxyUser = self._User()


class MockCallback(server.Callback):
    def __init__(self, eng: irl.IRLEngine) -> None:
        self._rpc_calls: List[Tuple[str, Dict[str, Any]]] = []
        super().__init__(
            ctrl_url="http://localhost:8080",
            session_token="test-token",
            rei=MockREI(),
            py_rules={},
            irl_engine=eng,
        )

    def _msi_rpc(self, op: str, params: Dict[str, Any], as_admin: bool = False) -> Dict[str, Any]:
        self._rpc_calls.append((op, params))
        if op == "delay_exec":
            return {"status": 0, "rule_exec_id": "42"}
        return {"status": 0}


    def _exec_genquery1(
        self, selects: List[Any], conditions: List[Any], max_rows: int = 256
    ) -> Tuple[List[List[str]], int]:
        self._rpc_calls.append(("genquery1", {"selects": selects, "conditions": conditions}))
        return ([["attr1", "val1"], ["attr2", "val2"]], 0)


def test_irl_builtins_and_constructs() -> None:
    eng = irl.IRLEngine()
    cb = MockCallback(eng)
    rei = MockREI()

    # 1. Double-backtick raw strings must NOT interpolate *var or $svar
    src = r"""
    testRaw(*x, *out) {
        *out = ``foo*x$userNameClient``;
    }
    testRegex(*s, *ok) {
        *ok = *s like regex ``[a-z]+-[0-9]+``;
    }
    testNotRegex(*s, *ok) {
        *ok = *s not like regex ``[a-z]+``;
    }
    testBool(*a, *b) {
        *b = bool(*a);
    }
    testTime(*ts, *out) {
        *out = timestrf(datetime(int(*ts)), "%Y-%m-%d");
    }
    testErrormsg(*code, *msg) {
        *code = errormsg(failmsg(-123, "boom"), *msg);
    }
    testFor(*n, *sum) {
        *sum = 0;
        for (*i = 0; *i < *n; *i = *i + 1) {
            *sum = *sum + *i;
        }
    }
    testTernary(*flag, *out) {
        *out = if *flag then "yes" else "no";
    }
    testTuple(*a, *b) {
        *t = ("hello", "world");
        (*a, *b) = *t;
    }
    _helperAdd(*x, *out) {
        *out = *x + 10;
    }
    testEval(*val, *out) {
        *fn = "_helperAdd";
        eval("{ *fn(\*val, \*out); }");
    }
    testRemote(*out) {
        remote("localhost", "null") {
            *out = "$otherUserZone:$clientAddr";
        }
    }
    testApplyAll(*ok) {
        applyAllRules(uuNonExistentOptionalHook("a"), "0", "0");
        *ok = true;
    }
    testExecArg(*s, *out) {
        *out = execCmdArg(*s);
    }
    testGenQueryLoop(*out) {
        msiMakeGenQuery("META_DATA_ATTR_NAME, META_DATA_ATTR_VALUE", "DATA_ID = '1'", *qIn);
        msiAddConditionToGenQuery("META_DATA_ATTR_NAME", "like", "attr%", *qIn);
        msiExecGenQuery(*qIn, *qOut);
        msiGetContInxFromGenQueryOut(*qOut, *cont);
        *out = "";
        foreach (*row in *qOut) {
            *out = *out ++ *row.META_DATA_ATTR_NAME ++ "=" ++ *row.META_DATA_ATTR_VALUE ++ ";";
        }
        msiGetMoreRows(*qIn, *qOut, *cont);
        msiCloseGenQuery(*qIn, *qOut);
    }
    """
    for r in irl.Parser(irl.tokenize(src)).parse_rulebase():
        eng.rules.setdefault(r.name, []).append(r)

    _, out = eng.call_rule("testRaw", ["BAR", ""], cb, rei)
    assert out[1] == "foo*x$userNameClient", f"raw string interpolated: {out[1]!r}"

    _, out = eng.call_rule("testRegex", ["abc-123", False], cb, rei)
    assert out[1] is True, f"like regex failed: {out}"
    _, out = eng.call_rule("testRegex", ["abc-123-extra", False], cb, rei)
    assert out[1] is False, f"like regex should be fullmatch: {out}"

    _, out = eng.call_rule("testNotRegex", ["123", False], cb, rei)
    assert out[1] is True
    _, out = eng.call_rule("testNotRegex", ["abc", False], cb, rei)
    assert out[1] is False

    _, out = eng.call_rule("testBool", ["false", True], cb, rei)
    assert out[1] is False
    _, out = eng.call_rule("testBool", ["true", False], cb, rei)
    assert out[1] is True

    _, out = eng.call_rule("testTime", [0, ""], cb, rei)
    assert out[1] == "1970-01-01", f"timestrf/datetime failed: {out}"

    _, out = eng.call_rule("testErrormsg", [0, ""], cb, rei)
    assert out[0] == -123 and out[1] == "boom", f"errormsg failed: {out}"

    _, out = eng.call_rule("testFor", [5, 0], cb, rei)
    assert out[1] == 10, f"for loop failed: {out}"

    _, out = eng.call_rule("testTernary", [True, ""], cb, rei)
    assert out[1] == "yes"
    _, out = eng.call_rule("testTernary", [False, ""], cb, rei)
    assert out[1] == "no"

    _, out = eng.call_rule("testTuple", ["", ""], cb, rei)
    assert out == ["hello", "world"], f"tuple unpacking failed: {out}"

    _, out = eng.call_rule("testEval", [7, 0], cb, rei)
    assert out[1] == 17, f"eval with escaped \\*var failed: {out}"

    _, out = eng.call_rule("testRemote", [""], cb, rei)
    assert out[0] == "tempZone:127.0.0.1", f"remote/$otherUserZone/$clientAddr failed: {out}"

    _, out = eng.call_rule("testApplyAll", [False], cb, rei)
    assert out[0] is True, f"applyAllRules failed: {out}"

    _, out = eng.call_rule("testExecArg", ["a b;rm", ""], cb, rei)
    assert out[1] == "'a b;rm'", f"execCmdArg failed: {out}"

    _, out = eng.call_rule("testGenQueryLoop", [""], cb, rei)
    assert out[0] == "attr1=val1;attr2=val2;", f"GenQuery MSI loop failed: {out}"

    print("[PASS] IRL builtins & language constructs")


def test_callback_msis() -> None:
    eng = irl.IRLEngine()
    cb = MockCallback(eng)

    # 6-arg msiSudoObjMetaRemove
    res6 = cb.msiSudoObjMetaRemove("/tempZone/home/research-a", "-u", "manager", "alice", "", "")
    assert res6["status"] is True
    assert cb._rpc_calls[-1] == (
        "mod_avu",
        {
            "action": "rm",
            "obj_type": "-u",
            "target": "/tempZone/home/research-a",
            "attr": "manager",
            "val": "alice",
            "unit": "",
        },
    )

    # 7-arg msiSudoObjMetaRemove (uuGroup.r role change / manager removal)
    res7 = cb.msiSudoObjMetaRemove("/tempZone/home/research-a", "-u", "", "manager", "alice", "", "")
    assert res7["status"] is True
    assert cb._rpc_calls[-1] == (
        "mod_avu",
        {
            "action": "rm",
            "obj_type": "-u",
            "target": "/tempZone/home/research-a",
            "attr": "manager",
            "val": "alice",
            "unit": "",
        },
    )

    # delayExec
    res_delay = cb.delayExec("<PLUSET>10s</PLUSET>", "rule_foo()", "")
    assert res_delay["status"] is True
    assert cb._rpc_calls[-1] == (
        "delay_exec",
        {"delay_spec": "<PLUSET>10s</PLUSET>", "rule_body": "rule_foo()"},
    )

    # msiGetValByKey
    kv = irods_types.KeyValPair({"category": "test-cat"})
    res_kv = cb.msiGetValByKey(kv, "category", "")
    assert res_kv["status"] is True and res_kv["arguments"][2] == "test-cat"

    # applyAllRules
    res_all = cb.applyAllRules("succeed", "0", "0")
    assert res_all["status"] is True

    # msi_json_arrayops
    r1 = cb.msi_json_arrayops("[]", "alice", "add", 0)
    assert r1["arguments"][0] == '["alice"]' and r1["arguments"][3] == 1
    r2 = cb.msi_json_arrayops(r1["arguments"][0], "bob", "add", 0)
    assert r2["arguments"][3] == 2
    r3 = cb.msi_json_arrayops(r2["arguments"][0], "", "get", 1)
    assert r3["arguments"][1] == "bob"
    r4 = cb.msi_json_arrayops(r2["arguments"][0], "alice", "rm", 0)
    assert r4["arguments"][0] == '["bob"]' and r4["arguments"][3] == 1

    # Admin mode (msiSetACL "admin:...", acCreateCollByAdmin) needs a rodsadmin client
    # or a privileged msiSudo* action, as on iRODS.
    n = len(cb._rpc_calls)
    assert cb.msiSetACL("default", "admin:own", "researcher", "/tempZone/home/research-x")["code"] == -830000
    assert cb.acCreateCollByAdmin("/tempZone/home", "research-x")["code"] == -830000
    assert cb.acDeleteCollByAdminIfPresent("/tempZone/home", "research-x")["code"] == -830000
    assert len(cb._rpc_calls) == n, "denied admin-mode calls must not reach rods-ctrl"
    assert cb.msiSetACL("default", "own", "researcher", "/tempZone/home/research-x")["status"]
    cb._elevated += 1  # inside a msiSudo* action
    assert cb.msiSetACL("default", "admin:inherit", "", "/tempZone/home/research-x")["status"]
    cb._elevated -= 1
    cb._rei._is_admin = True

    # acCreateCollByAdmin / acDeleteCollByAdminIfPresent (child becomes the owner)
    cb.acCreateCollByAdmin("/tempZone/home", "research-x")
    assert cb._rpc_calls[-2] == ("coll_create", {"path": "/tempZone/home/research-x", "recursive": True})
    assert cb._rpc_calls[-1] == ("set_acl", {"path": "/tempZone/home/research-x", "principal": "research-x",
                                             "permission": "own", "recursive": False})
    cb.acDeleteCollByAdminIfPresent("/tempZone/home", "research-x")
    assert cb._rpc_calls[-1] == ("rm_coll", {"path": "/tempZone/home/research-x", "recursive": True})

    # msiExecCmd (rejects path traversal, extracts stdout/stderr)
    r_bad = cb.msiExecCmd("../bin/sh", "", "", "", 0, None)
    assert r_bad["status"] is False
    r_err = cb.msiGetStderrInExecCmdOut(r_bad["arguments"][5], "")
    assert "invalid command name" in r_err["arguments"][1]
    r_out = cb.msiGetStdoutInExecCmdOut({"stdout": "hello\n", "stderr": ""}, "")
    assert r_out["arguments"][1] == "hello\n"

    print("[PASS] Callback MSIs (sudo, delayExec, GenQuery, json_arrayops, acCreateCollByAdmin, msiExecCmd)")


def test_stock_yoda_ruleset() -> None:
    if not os.path.isdir(RULESET_DIR):
        print(f"[SKIP] Stock yoda-ruleset not found at {RULESET_DIR}")
        return

    eng = irl.IRLEngine()
    total = eng.load_directory(RULESET_DIR)
    assert total >= 200, f"Expected >= 200 parsed .r rules, got {total}"

    # Verify 0 skipped rules across all .r files
    for path in sorted(glob.glob(os.path.join(RULESET_DIR, "*.r"))):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            src = f.read()
        defs = irl.Parser(irl.tokenize(src)).parse_rulebase()
        parsed_names = {d.name for d in defs}
        expected = set(
            re.findall(
                r"(?m)^([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\([^)]*\))?\s*(?:on\b|ON\b|\{|=)",
                src,
            )
        )
        missing = sorted(expected - parsed_names)
        assert not missing, f"{os.path.basename(path)} skipped rules: {missing}"

    cb = MockCallback(eng)
    rei = MockREI()

    # Execute stock Yoda validation rules via IRL wrapper
    wrapper = """
    _chkGroupName(*n, *ok) { *ok = uuGroupNameIsValid(*n); }
    _chkUserName(*n, *ok) { *ok = uuUserNameIsValid(*n); }
    _chkDm(*n, *ok) { *ok = uuGroupNameIsDatamanager(*n); }
    _chkTrans(*a, *b, *ok) { *ok = iiIsStatusTransitionLegal(*a, *b); }
    """
    for r in irl.Parser(irl.tokenize(wrapper)).parse_rulebase():
        eng.rules.setdefault(r.name, []).append(r)

    _, out = eng.call_rule("_chkGroupName", ["research-testy", False], cb, rei)
    assert out[1] is True, f"uuGroupNameIsValid('research-testy') -> {out}"
    _, out = eng.call_rule("_chkGroupName", ["invalid_group!", False], cb, rei)
    assert out[1] is False, f"uuGroupNameIsValid('invalid_group!') -> {out}"

    _, out = eng.call_rule("_chkUserName", ["alice@uu.nl", False], cb, rei)
    assert out[1] is True, f"uuUserNameIsValid('alice@uu.nl') -> {out}"
    _, out = eng.call_rule("_chkUserName", ["bad user!", False], cb, rei)
    assert out[1] is False, f"uuUserNameIsValid('bad user!') -> {out}"

    _, out = eng.call_rule("_chkDm", ["datamanager-cat1", False], cb, rei)
    assert out[1] is True
    _, out = eng.call_rule("_chkDm", ["research-cat1", False], cb, rei)
    assert out[1] is False

    _, out = eng.call_rule("_chkTrans", ["", "LOCKED", False], cb, rei)
    assert out[2] is True, f"FOLDER -> LOCKED should be legal: {out}"
    _, out = eng.call_rule("_chkTrans", ["ACCEPTED", "REJECTED", False], cb, rei)
    assert out[2] is False, f"ACCEPTED -> REJECTED should be illegal: {out}"

    _, out = eng.call_rule("uuChopPath", ["/tempZone/home/research-foo", "", ""], cb, rei)
    assert out[1] == "/tempZone/home" and out[2] == "research-foo", f"uuChopPath failed: {out}"

    _, out = eng.call_rule("uuListMatches", [["foo", "research-bar"], "research-.*", False], cb, rei)
    assert out[2] is True, f"uuListMatches failed: {out}"

    # Verify util/msi.py has 0 missing MSIs and 0 arity mismatches against server.Callback
    msi_py = os.path.join(RULESET_DIR, "util", "msi.py")
    if os.path.isfile(msi_py):
        tree = ast.parse(open(msi_py, encoding="utf-8").read())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "callback"
            ):
                mname = node.func.attr
                fn = getattr(server.Callback, mname, None)
                assert fn is not None, f"util/msi.py calls missing Callback.{mname}"
                sig = inspect.signature(fn)
                params = list(sig.parameters.values())[1:]  # drop self
                has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
                if not has_varargs:
                    nargs = len(node.args)
                    min_a = sum(1 for p in params if p.default is inspect.Parameter.empty)
                    max_a = len(params)
                    assert min_a <= nargs <= max_a, (
                        f"Arity mismatch for Callback.{mname}: called with {nargs}, accepts {min_a}..{max_a}"
                    )

    print(f"[PASS] Stock yoda-ruleset ({total} .r rules, 0 skipped, 0 MSI arity mismatches)")


def test_quoted_field_access() -> None:
    eng = irl.IRLEngine()
    eng.rules.update({r.name: [r] for r in irl.Parser(irl.tokenize(
        'getc(*g, *c) {\n *c = "";\n foreach(*i in SELECT META_USER_ATTR_VALUE WHERE USER_GROUP_NAME = \'*g\') {\n'
        ' *c = *i."META_USER_ATTR_VALUE";\n }\n}\n')).parse_rulebase()})
    cb = MockCallback(eng)
    cb._exec_genquery1 = lambda selects, conditions, max_rows=256, **k: ([["main"]], 1)
    ok, out = eng.call_rule("getc", ["g", ""], cb, MockREI())
    assert out[1] == "main", out


def test_split_drops_empty_tokens() -> None:
    eng = irl.IRLEngine()
    for r in irl.Parser(irl.tokenize(
            'parts(*p, *n, *e) { *l = split(*p, "/"); *n = size(*l); *e = elem(*l, 2); }\n')).parse_rulebase():
        eng.rules.setdefault(r.name, []).append(r)
    _, out = eng.call_rule("parts", ["/tempZone/home/vault-x/pkg", "", ""], MockCallback(eng), MockREI())
    assert out[1:] == [4, "vault-x"], out


def test_on_alternatives_first_match_wins() -> None:
    eng = irl.IRLEngine()
    for r in irl.Parser(irl.tokenize(
        'canDo(*path, *allowed, *reason) {\n'
        ' on (*path like regex "/[^/]+/home/" ++ "research-" ++ ".*") { *allowed = true; *reason = "research"; }\n'
        ' on (true) { *allowed = false; *reason = "fallback"; }\n'
        '}\n')).parse_rulebase():
        eng.rules.setdefault(r.name, []).append(r)  # `on` alternatives are separate definitions
    cb = MockCallback(eng)
    _, out = eng.call_rule("canDo", ["/tempZone/home/research-x/f", "", ""], cb, MockREI())
    assert out[1:] == [True, "research"], out
    _, out = eng.call_rule("canDo", ["/tempZone/home/vault-x/f", "", ""], cb, MockREI())
    assert out[1:] == [False, "fallback"], out


if __name__ == "__main__":
    test_on_alternatives_first_match_wins()
    test_split_drops_empty_tokens()
    test_quoted_field_access()
    test_irl_builtins_and_constructs()
    test_callback_msis()
    test_stock_yoda_ruleset()
    print("ALL COMPATIBILITY TESTS PASSED")
