"""Unit tests for irl.py (the iRODS Rule Language lexer, parser and evaluator)."""
import os
import tempfile
import unittest

from . import _path  # noqa: F401
import irl
from irl import IRLEngine, IRLFail, Parser, tokenize
from pep_proxies import PepDenied


class FakeCallback:
    """Collects output like server.Callback and offers a few microservices."""

    def __init__(self):
        self.stdout_parts = []
        self.stderr_parts = []
        self.calls = []
        self.gq_rows = []

    def out(self):
        return "".join(self.stdout_parts)

    def writeLine(self, target, text):
        (self.stdout_parts if target == "stdout" else self.stderr_parts).append(f"{text}\n")
        return {"status": True, "code": 0, "arguments": [target, text]}

    def writeString(self, target, text):
        (self.stdout_parts if target == "stdout" else self.stderr_parts).append(str(text))
        return {"status": True, "code": 0, "arguments": [target, text]}

    # A microservice with an output argument, like msiGetObjType.
    def msiDouble(self, val, out=""):
        self.calls.append(("msiDouble", val))
        return {"status": True, "code": 0, "arguments": [val, int(val) * 2]}

    def msiFails(self, code):
        return {"status": False, "code": int(code), "arguments": [code]}

    def msiCtrlDown(self):
        raise RuntimeError("genquery1 failed (502): bad gateway")

    def msiDenied(self):
        raise PepDenied(-130000, "not allowed")

    def msiBuggy(self):
        raise AttributeError("'NoneType' object has no attribute 'get'")

    def _exec_genquery1(self, selects, conditions, max_rows):
        self.calls.append(("genquery1", selects, conditions))
        return self.gq_rows, len(self.gq_rows)


def run(text, cb=None, engine=None, params=None):
    cb = cb or FakeCallback()
    engine = engine or IRLEngine()
    status = engine.exec_text(text, cb, None, params=params)
    return status, cb


class TokenizerTest(unittest.TestCase):
    def test_kinds(self):
        toks = tokenize('*x = "a" ++ $userNameClient; # comment\nf(1.5)')
        self.assertEqual(
            [(t.kind, t.val) for t in toks],
            [("VAR", "*x"), ("OP", "="), ("DSTR", '"a"'), ("OP", "++"), ("SVAR", "$userNameClient"),
             ("OP", ";"), ("IDENT", "f"), ("OP", "("), ("NUM", "1.5"), ("OP", ")"), ("EOF", "")],
        )

    def test_raw_string(self):
        toks = tokenize("``a \"b\" *c``")
        self.assertEqual(toks[0].kind, "RSTR")

    def test_unescape(self):
        self.assertEqual(irl._unescape_str(r'"a\"b\nc"'), 'a"b\nc')
        self.assertEqual(irl._unescape_str(r"'it\'s'"), "it's")

    def test_glob(self):
        self.assertTrue(irl._glob_to_regex("/z/home/*").match("/z/home/research-x/a"))
        self.assertTrue(irl._glob_to_regex("a?c").match("abc"))
        self.assertFalse(irl._glob_to_regex(r"a\*c").match("abc"))
        self.assertTrue(irl._glob_to_regex(r"a\*c").match("a*c"))
        self.assertFalse(irl._glob_to_regex("a.c").match("abc"))


class ParserTest(unittest.TestCase):
    def test_rulebase_with_alternatives_and_conditions(self):
        src = """
        # a comment
        r1(*a) { on (*a == "x") { writeLine("stdout", "x"); } on (true) { writeLine("stdout", "other"); } }
        r2(*a, *b) = *a ++ *b
        r3 on (1 == 1) { succeed; }
        """
        defs = Parser(tokenize(src)).parse_rulebase()
        self.assertEqual([(d.name, d.params) for d in defs],
                         [("r1", ["*a"]), ("r1", ["*a"]), ("r2", ["*a", "*b"]), ("r3", [])])
        self.assertIsNotNone(defs[0].cond_expr)
        self.assertEqual(defs[2].body[0], "return_expr")

    def test_rulebase_skips_garbage(self):
        defs = Parser(tokenize("@external ;;; good { writeLine('stdout', 1); }")).parse_rulebase()
        self.assertEqual([d.name for d in defs], ["good"])

    def test_exec_rule_forms(self):
        for text in ('writeLine("stdout", "hi")', 'rule { writeLine("stdout", "hi"); }',
                     '@external rule { writeLine("stdout", "hi"); }',
                     'main { writeLine("stdout", "hi"); }\nINPUT null\nOUTPUT ruleExecOut'):
            with self.subTest(text=text):
                self.assertEqual(run(text)[1].out(), "hi\n")


class EvalTest(unittest.TestCase):
    def test_assignment_interpolation_and_concat(self):
        _, cb = run('*n = "world"; *s = "hello *n" ++ "!"; writeLine("stdout", *s); '
                    'writeLine("stdout", "\\*n stays")')
        self.assertEqual(cb.out(), "hello world!\n*n stays\n")

    def test_params(self):
        _, cb = run('writeLine("stdout", *who)', params={"*who": "rods"})
        self.assertEqual(cb.out(), "rods\n")

    def test_if_else_and_loops(self):
        _, cb = run("""
            *i = 0; *acc = "";
            while (*i < 5) { *i = *i + 1; if (*i == 4) { break; } *acc = *acc ++ str(*i); }
            for (*j = 0; *j < 3; *j = *j + 1) { *acc = *acc ++ "-"; }
            foreach (*x in list("a", "b")) { *acc = *acc ++ *x; }
            if (*acc == "123---ab") { writeLine("stdout", "yes"); } else { writeLine("stdout", *acc); }
        """)
        self.assertEqual(cb.out(), "yes\n")

    def test_comparisons_are_numeric_when_possible(self):
        _, cb = run('writeLine("stdout", str(10 > 9)); writeLine("stdout", str("10" < "9")); '
                    'writeLine("stdout", str("b" > "a")); writeLine("stdout", str("abc" <= "abd"))')
        self.assertEqual(cb.out(), "true\nfalse\ntrue\ntrue\n")

    def test_arithmetic(self):
        _, cb = run('writeLine("stdout", str(7 / 2)); writeLine("stdout", str(7 % 0)); '
                    'writeLine("stdout", str("x" + 1)); writeLine("stdout", str(-(3 * 2)))')
        self.assertEqual(cb.out(), "3\n0\n0\n-6\n")

    def test_like_and_regex(self):
        _, cb = run('writeLine("stdout", str("/z/home/a" like "/z/home/*")); '
                    'writeLine("stdout", str("abc" not like "a?")); '
                    'writeLine("stdout", str("research-x" like regex "research-.*"))')
        self.assertEqual(cb.out(), "true\ntrue\ntrue\n")

    def test_builtins(self):
        _, cb = run("""
            *l = split("/z/home//g", "/");
            writeLine("stdout", str(size(*l)) ++ " " ++ hd(*l) ++ " " ++ elem(*l, 2));
            writeLine("stdout", triml("a/b/c", "/") ++ " " ++ trimr("a/b/c", "/") ++ " " ++ substr("hello", 1, 3));
            writeLine("stdout", str(strlen("abc")) ++ " " ++ str(int("42") + 1) ++ " " ++ execCmdArg("a b"));
            writeLine("stdout", timestrf(0, "%Y"));
            writeLine("stdout", if 1 > 0 then "t" else "f");
        """)
        self.assertEqual(cb.out(), "3 z g\nb/c a/b el\n3 43 'a b'\n1970\nt\n")

    def test_microservice_output_arguments(self):
        _, cb = run('msiDouble(21, *out); writeLine("stdout", str(*out))')
        self.assertEqual(cb.out(), "42\n")

    def test_failing_microservice_fails_the_rule(self):
        status, cb = run('msiFails(-808000); writeLine("stdout", "not reached")')
        self.assertEqual(status, -808000)
        self.assertEqual(cb.out(), "")

    def test_fail_reports_message_on_stderr(self):
        status, cb = run('failmsg(-1089000, "group name is invalid")')
        self.assertEqual(status, -1089000)
        self.assertEqual(cb.stderr_parts, ["group name is invalid\n"])

    def test_succeed_ends_the_rule(self):
        status, cb = run('writeLine("stdout", "a"); succeed; writeLine("stdout", "b")')
        self.assertEqual((status, cb.out()), (0, "a\n"))

    def test_unknown_microservice(self):
        status, _ = run("noSuchThing()")
        self.assertEqual(status, -1)

    def test_query_foreach(self):
        cb = FakeCallback()
        cb.gq_rows = [["/z/home/a"], ["/z/home/b"]]
        run('foreach (*r in SELECT COLL_NAME WHERE COLL_PARENT_NAME = *p) { writeLine("stdout", *r.COLL_NAME); }',
            cb=cb, params={"*p": "/z/o'home"})
        self.assertEqual(cb.out(), "/z/home/a\n/z/home/b\n")
        self.assertEqual(cb.calls[0], ("genquery1", [["COLL_NAME", 0]], [["COLL_PARENT_NAME", "= '/z/o''home'"]]))


class ErrorHandlingTest(unittest.TestCase):
    """errorcode(), errormsg() and applyAllRules catch rule failures, and only those."""

    def test_errorcode_of_fail(self):
        _, cb = run('*e = errorcode(failmsg(-123, "no")); writeLine("stdout", str(*e))')
        self.assertEqual(cb.out(), "-123\n")

    def test_errorcode_of_success(self):
        _, cb = run('*e = errorcode(msiDouble(1, *o)); writeLine("stdout", str(*e))')
        self.assertEqual(cb.out(), "0\n")

    def test_errorcode_of_bad_conversion(self):
        _, cb = run('*e = errorcode(int("abc")); writeLine("stdout", str(*e))')
        self.assertEqual(cb.out(), "-1\n")

    def test_errorcode_of_bad_index(self):
        _, cb = run('*e = errorcode(elem(list("a"), 5)); writeLine("stdout", str(*e))')
        self.assertEqual(cb.out(), "-1\n")

    def test_errorcode_of_ctrl_failure(self):
        _, cb = run('*e = errorcode(msiCtrlDown()); writeLine("stdout", str(*e))')
        self.assertEqual(cb.out(), "-1\n")

    def test_errorcode_of_policy_denial_keeps_its_code(self):
        _, cb = run('*e = errorcode(msiDenied()); writeLine("stdout", str(*e))')
        self.assertEqual(cb.out(), "-130000\n")

    def test_errorcode_of_unparsable_eval(self):
        _, cb = run('*e = errorcode(eval("*x = (")); writeLine("stdout", str(*e))')
        self.assertEqual(cb.out(), "-1\n")

    def test_errorcode_does_not_hide_engine_bugs(self):
        with self.assertRaises(AttributeError):
            run('*e = errorcode(msiBuggy())')

    def test_errormsg(self):
        _, cb = run('*e = errormsg(failmsg(-5, "boom"), *msg); writeLine("stdout", str(*e) ++ " " ++ *msg); '
                    '*e = errormsg(msiCtrlDown(), *msg); writeLine("stdout", str(*e) ++ " " ++ *msg); '
                    '*e = errormsg(msiDouble(1, *o), *msg); writeLine("stdout", str(*e) ++ " [" ++ *msg ++ "]")')
        self.assertEqual(cb.out(), "-5 boom\n-1 genquery1 failed (502): bad gateway\n0 []\n")

    def test_errormsg_does_not_hide_engine_bugs(self):
        with self.assertRaises(AttributeError):
            run('errormsg(msiBuggy(), *msg)')

    def test_apply_all_rules_ignores_rule_failures(self):
        _, cb = run('applyAllRules("msiCtrlDown()"); applyAllRules("fail(-3)"); writeLine("stdout", "after")')
        self.assertEqual(cb.out(), "after\n")

    def test_apply_all_rules_does_not_hide_engine_bugs(self):
        with self.assertRaises(AttributeError):
            run('applyAllRules("msiBuggy()")')


class RuleCallTest(unittest.TestCase):
    def engine(self, src):
        e = IRLEngine()
        for d in Parser(tokenize(src)).parse_rulebase():
            e.rules.setdefault(d.name, []).append(d)
        return e

    def test_expression_rule_returns_its_value(self):
        e = self.engine('join(*a, *b) = *a ++ "/" ++ *b')
        _, cb = run('writeLine("stdout", join("x", "y"))', engine=e)
        self.assertEqual(cb.out(), "x/y\n")

    def test_output_parameters(self):
        e = self.engine('setIt(*out) { *out = "set"; }')
        _, cb = run('setIt(*v); writeLine("stdout", *v)', engine=e)
        self.assertEqual(cb.out(), "set\n")

    def test_failed_definition_falls_through_to_the_next(self):
        e = self.engine('pick(*x) { fail; }\npick(*x) { *x = "second"; }')
        _, cb = run('pick(*v); writeLine("stdout", *v)', engine=e)
        self.assertEqual(cb.out(), "second\n")

    def test_cut_stops_fall_through(self):
        e = self.engine('pick(*x) { cut; fail(-7); }\npick(*x) { *x = "second"; }')
        status, _ = run('pick(*v)', engine=e)
        self.assertEqual(status, -7)

    def test_condition_selects_the_definition(self):
        e = self.engine('kind(*n, *k) on (*n like "research-*") { *k = "research"; }\n'
                        'kind(*n, *k) { *k = "other"; }')
        _, cb = run('kind("research-a", *a); kind("vault-a", *b); writeLine("stdout", *a ++ " " ++ *b)', engine=e)
        self.assertEqual(cb.out(), "research other\n")

    def test_on_alternatives_run_only_the_first_match(self):
        e = self.engine('r(*a) { on (*a == "x") { writeLine("stdout", "x"); } '
                        'on (true) { writeLine("stdout", "fallback"); } }')
        _, cb = run('r("x"); r("y")', engine=e)
        self.assertEqual(cb.out(), "x\nfallback\n")

    def test_all_branches_failing(self):
        e = self.engine("r { fail(-2); }")
        with self.assertRaises(IRLFail):
            e.call_rule("r", [], FakeCallback(), None)

    def test_constant_rule_as_identifier(self):
        e = self.engine('PREFIX = "research-"')
        _, cb = run('writeLine("stdout", PREFIX ++ "a")', engine=e)
        self.assertEqual(cb.out(), "research-a\n")

    def test_rule_file_helpers_are_scoped_to_the_run(self):
        e = self.engine('helper { writeLine("stdout", "global"); }')
        text = 'main { helper(); }\nhelper { writeLine("stdout", "local"); }\nINPUT null\nOUTPUT ruleExecOut'
        _, cb = run(text, engine=e)
        self.assertEqual(cb.out(), "local\n")
        _, cb = run("helper()", engine=e)
        self.assertEqual(cb.out(), "global\n")

    def test_load_directory(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.r"), "w") as f:
                f.write('one { writeLine("stdout", 1); }\ntwo = 2\n')
            with open(os.path.join(d, "b.r"), "w") as f:
                f.write("one { succeed; }\n")
            with open(os.path.join(d, "ignored.txt"), "w") as f:
                f.write("three { }\n")
            e = IRLEngine()
            self.assertEqual(e.load_directory(d), 3)
            self.assertEqual(len(e.rules["one"]), 2)
            self.assertFalse(e.has_rule("three"))

    def test_session_variables(self):
        from types import SimpleNamespace
        rei = SimpleNamespace(rsComm=SimpleNamespace(
            clientUser=SimpleNamespace(userName="alice", rodsZone="z"),
            proxyUser=SimpleNamespace(userName="rods", rodsZone="z")))
        cb = FakeCallback()
        IRLEngine().exec_text('writeLine("stdout", "$userNameClient#$rodsZoneClient via $userNameProxy")', cb, rei)
        self.assertEqual(cb.out(), "alice#z via rods\n")


if __name__ == "__main__":
    unittest.main()
