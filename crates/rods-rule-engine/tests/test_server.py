"""Unit tests for server.py: the Callback microservices, policy handling, ruleset loading
and the HTTP handler. Calls to rods-ctrl are replaced by fakes."""
import base64
import contextlib
import http.server
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

import requests

from . import _path  # noqa: F401
import irods_types
import server
from irl import IRLEngine, IRLFail, Parser, tokenize
from pep_proxies import PepDenied


def engine_with(src=""):
    e = IRLEngine()
    for d in Parser(tokenize(src)).parse_rulebase():
        e.rules.setdefault(d.name, []).append(d)
    return e


def make_callback(py_rules=None, irl_src="", is_admin=False):
    rei = server._make_rei("alice", "tempZone", "alice", "tempZone", is_admin)
    return server.Callback("http://ctrl", "tok", rei, py_rules or {}, engine_with(irl_src))


class FakeCtrl:
    """Stands in for rods-ctrl's /v1/internal/msi and genquery endpoints."""

    def __init__(self):
        self.calls = []
        self.responses = {}
        self.objects = {}
        self.gq_rows = []
        self.gq_error = None

    def msi_rpc(self, op, params, as_admin=False, timeout=30):
        self.calls.append((op, params, as_admin))
        if op in self.responses:
            r = self.responses[op]
            return r(params) if callable(r) else r
        if op == "read_object":
            content = self.objects.get(params["path"])
            if content is None:
                return {"status": -310000, "data": {}}
            off, length = params.get("offset", 0), params.get("length")
            piece = content[off:off + length] if length else content
            return {"status": 0, "data": {"size": len(content), "content_b64": base64.b64encode(piece).decode()}}
        if op == "write_object":
            self.objects[params["path"]] = base64.b64decode(params["content_b64"])
        return {"status": 0, "data": {}}

    def genquery1(self, selects, conditions, max_rows=10000, row_offset=0, options=0, as_admin=False):
        self.calls.append(("genquery1", selects, conditions, as_admin))
        if self.gq_error:
            raise self.gq_error
        return self.gq_rows, len(self.gq_rows)

    def attach(self, cb):
        cb._msi_rpc = self.msi_rpc
        cb._exec_genquery1 = self.genquery1
        return cb

    def ops(self):
        return [c[0] for c in self.calls]


@contextlib.contextmanager
def quiet_stderr():
    with contextlib.redirect_stderr(io.StringIO()) as err:
        yield err


class OutputTest(unittest.TestCase):
    def test_write_targets(self):
        cb = make_callback()
        cb.writeLine("stdout", "a")
        cb.writeString("ruleExecOut", "b")
        cb.writeLine("stderr", "c")
        with quiet_stderr() as err:
            cb.writeLine("serverLog", "logged")
        self.assertEqual(cb.stdout_parts, ["a\n", "b"])
        self.assertEqual(cb.stderr_parts, ["c\n"])
        self.assertIn("logged", err.getvalue())
        self.assertEqual(cb._last_log, "logged")

    def test_disallowed_uses_the_last_log_line(self):
        cb = make_callback()
        with quiet_stderr():
            cb.msiWriteRodsLog("folder is locked")
        with self.assertRaises(PepDenied) as ctx:
            cb.msiOprDisallowed()
        self.assertEqual((ctx.exception.code, ctx.exception.reason), (-130000, "folder is locked"))

    def test_msi_exit(self):
        with self.assertRaises(IRLFail) as ctx:
            make_callback().msiExit("-818000", "stop")
        self.assertEqual(ctx.exception.code, -818000)
        with self.assertRaises(IRLFail) as ctx:
            make_callback().msiExit("x")
        self.assertEqual(ctx.exception.code, -1)


class SimpleMicroserviceTest(unittest.TestCase):
    def test_key_value_pairs(self):
        cb = make_callback()
        kvp = cb.msiString2KeyValPair("a=1++++b = x=y++++junk", None)["arguments"][1]
        self.assertEqual(kvp.as_dict(), {"a": "1", "b": "x=y"})
        cb.msiAddKeyVal(kvp, "c", 3)
        self.assertEqual(cb.msiGetValByKey(kvp, "c")["arguments"][2], "3")
        self.assertEqual(cb.msiGetValByKey({"d": 4}, "d")["arguments"][2], "4")
        self.assertEqual(cb.msiGetValByKey(None, "d")["arguments"][2], "")

    def test_chop_path(self):
        cb = make_callback()
        self.assertEqual(cb.uuChopPath("/z/home/g/")["arguments"], ["/z/home/g/", "/z/home", "g"])
        self.assertEqual(cb.uuChopPath("/z")["arguments"], ["/z", "/", "z"])
        self.assertEqual(cb.uuChopPath("name")["arguments"], ["name", "/", "name"])

    def test_bytes_buf_to_str(self):
        cb = make_callback()
        self.assertEqual(cb.msiBytesBufToStr(irods_types.BytesBuf(b"hi"))["arguments"][1], "hi")
        self.assertEqual(cb.msiBytesBufToStr(b"\xff")["arguments"][1], "�")

    def test_json_arrayops(self):
        cb = make_callback()
        self.assertEqual(cb.msi_json_arrayops('["a"]', "b", "add")["arguments"], ['["a", "b"]', "b", "add", 2])
        self.assertEqual(cb.msi_json_arrayops('["a", "b"]', "a", "rm")["arguments"][0], '["b"]')
        self.assertEqual(cb.msi_json_arrayops('["a", "b"]', "", "get", 1)["arguments"][1], "b")
        self.assertEqual(cb.msi_json_arrayops('["a", "b"]', "", "get", 9)["arguments"][1], "")
        self.assertEqual(cb.msi_json_arrayops('["a", "b"]', "b", "find")["arguments"][3], 1)
        self.assertEqual(cb.msi_json_arrayops('"one"', "", "size")["arguments"][3], 1)

    def test_json_arrayops_treats_invalid_json_as_empty(self):
        self.assertEqual(make_callback().msi_json_arrayops("{not json", "x", "add")["arguments"][0], '["x"]')
        self.assertEqual(make_callback().msi_json_arrayops("", "x", "size")["arguments"][3], 0)

    def test_genquery_msis(self):
        cb = make_callback()
        spec = cb.msiMakeGenQuery("COLL_NAME, DATA_NAME", "COLL_NAME = '/z' and DATA_NAME like 'a%'")["arguments"][2]
        self.assertEqual(spec["conditions"], [["COLL_NAME", "= '/z'"], ["DATA_NAME", "like 'a%'"]])
        spec = cb.msiAddSelectFieldToGenQuery("DATA_SIZE", "sum", spec)["arguments"][2]
        spec = cb.msiAddConditionToGenQuery("DATA_OWNER_NAME", "=", "o'b", spec)["arguments"][3]
        self.assertEqual(spec["selects"][-1], ["DATA_SIZE", 4])
        self.assertEqual(spec["conditions"][-1], ["DATA_OWNER_NAME", "= 'o''b'"])
        fake = FakeCtrl()
        fake.attach(cb)
        fake.gq_rows = [["/z", "a", "1"]]
        out = cb.msiExecGenQuery(spec)["arguments"][1]
        self.assertEqual(out["rows"], [["/z", "a", "1"]])
        self.assertEqual(out["cols"], ["COLL_NAME", "DATA_NAME", "DATA_SIZE"])


class AclAndAdminTest(unittest.TestCase):
    def test_admin_acl_needs_privilege(self):
        fake = FakeCtrl()
        cb = fake.attach(make_callback())
        r = cb.msiSetACL("default", "admin:own", "bob", "/z/home/x")
        self.assertEqual(r["code"], server.CAT_INSUFFICIENT_PRIVILEGE_LEVEL)
        self.assertEqual(fake.calls, [])

    def test_admin_acl_for_rodsadmin(self):
        fake = FakeCtrl()
        cb = fake.attach(make_callback(is_admin=True))
        self.assertTrue(cb.msiSetACL("recursive", "admin:own", "bob", "/z/home/x")["status"])
        self.assertEqual(fake.calls, [("set_acl", {"path": "/z/home/x", "principal": "bob", "permission": "own",
                                                   "recursive": True}, True)])

    def test_acl_error_is_returned(self):
        fake = FakeCtrl()
        fake.responses["set_acl"] = {"status": -818000, "data": {}}
        cb = fake.attach(make_callback())
        self.assertEqual(cb.msiSetACL("default", "read", "bob", "/z/x")["code"], -818000)

    def test_create_coll_by_admin(self):
        fake = FakeCtrl()
        cb = fake.attach(make_callback())
        self.assertFalse(cb.acCreateCollByAdmin("/z/home", "g")["status"])
        cb._elevated = 1
        self.assertTrue(cb.acCreateCollByAdmin("/z/home/", "/g")["status"])
        self.assertEqual(fake.ops(), ["coll_create", "set_acl"])
        self.assertEqual(fake.calls[1][1]["principal"], "/g")


class DataObjectIoTest(unittest.TestCase):
    def test_write_then_close_stores_the_object(self):
        fake = FakeCtrl()
        cb = fake.attach(make_callback())
        fd = cb.msiDataObjOpen("objPath=/z/a.json++++openFlags=O_WRONLY")["arguments"][1]
        cb.msiDataObjWrite(fd, '{"a": 1}')
        self.assertTrue(cb.msiDataObjClose(fd)["status"])
        self.assertEqual(fake.objects["/z/a.json"], b'{"a": 1}')

    def test_create_and_write_bytes_buf(self):
        fake = FakeCtrl()
        cb = fake.attach(make_callback())
        fd = cb.msiDataObjCreate("/z/b")["arguments"][2]
        cb.msiDataObjWrite(fd, irods_types.BytesBuf(b"xyz"))
        cb.msiDataObjClose(fd)
        self.assertEqual(fake.objects["/z/b"], b"xyz")

    def test_read_only_open_reads_ranges(self):
        fake = FakeCtrl()
        fake.objects["/z/c"] = b"0123456789"
        cb = fake.attach(make_callback())
        fd = cb.msiDataObjOpen("/z/c")["arguments"][1]
        first = cb.msiDataObjRead(fd, 4)["arguments"][2].get_bytes()
        rest = cb.msiDataObjRead(fd, 100)["arguments"][2].get_bytes()
        self.assertEqual((first, rest), (b"0123", b"456789"))
        self.assertEqual(cb.msiDataObjRead(fd, 5)["arguments"][2].get_bytes(), b"")
        cb.msiDataObjClose(fd)
        self.assertNotIn("write_object", fake.ops())

    def test_read_only_open_of_missing_object(self):
        cb = FakeCtrl().attach(make_callback())
        self.assertEqual(cb.msiDataObjOpen("/z/none")["code"], -310000)

    def test_bad_descriptors(self):
        cb = FakeCtrl().attach(make_callback())
        self.assertEqual(cb.msiDataObjRead(99, 1)["code"], -154000)
        self.assertEqual(cb.msiDataObjWrite(99, "x")["code"], -154000)
        self.assertTrue(cb.msiDataObjClose(99)["status"])


class FolderLockTest(unittest.TestCase):
    def test_lock_sets_avus_on_ancestors_descendants_and_objects(self):
        fake = FakeCtrl()
        cb = fake.attach(make_callback())
        fake.gq_rows = [["/z/home/g/f/sub", "x"]]
        r = cb.iiFolderLockChange("/z/home/g/f", "lock")
        self.assertEqual(r["arguments"][2], "0")
        targets = [c[1]["target"] for c in fake.calls if c[0] == "mod_avu"]
        self.assertEqual(targets[:2], ["/z/home/g/f", "/z/home/g"])
        self.assertIn("/z/home/g/f/sub/x", targets)
        self.assertTrue(all(c[1]["action"] == "add" for c in fake.calls if c[0] == "mod_avu"))

    def test_ctrl_failure_is_reported_in_the_status(self):
        for error in (RuntimeError("genquery1 failed (500)"), requests.ConnectionError("refused"),
                      ValueError("not JSON")):
            with self.subTest(error=error):
                fake = FakeCtrl()
                fake.gq_error = error
                cb = fake.attach(make_callback())
                with quiet_stderr():
                    self.assertEqual(cb.iiFolderLockChange("/z/home/g/f", "unlock")["arguments"][2], "1")

    def test_engine_bugs_are_not_hidden(self):
        fake = FakeCtrl()
        fake.gq_error = AttributeError("bug")
        cb = fake.attach(make_callback())
        with self.assertRaises(AttributeError):
            cb.iiFolderLockChange("/z/home/g/f", "lock")


class AvuPepTest(unittest.TestCase):
    def callback_with_pre_pep(self, behaviour):
        def pep(rule_args, callback, rei):
            behaviour(rule_args, callback)

        fake = FakeCtrl()
        return fake, fake.attach(make_callback({"py_acPreProcForModifyAVUMetadata": pep}))

    def test_allowed(self):
        seen = []
        fake, cb = self.callback_with_pre_pep(lambda a, c: seen.append(a))
        self.assertTrue(cb.msiModAVUMetadata("-d", "/z/x", "set", "k", "v")["status"])
        self.assertEqual(seen, [["set", "-d", "/z/x", "k", "v", ""]])
        self.assertEqual(fake.ops(), ["mod_avu"])

    def denied_code(self, behaviour):
        fake, cb = self.callback_with_pre_pep(behaviour)
        with quiet_stderr():
            r = cb.msiModAVUMetadata("-d", "/z/x", "set", "k", "v")
        self.assertEqual(fake.ops(), [])
        self.assertEqual(cb._pep_depth, 0)
        return r["code"]

    def test_denied_by_policy(self):
        def deny(a, c):
            c.msiOprDisallowed()

        def fail(a, c):
            raise IRLFail(-1089000, "no")

        def assertion(a, c):
            assert False, "no"

        def bug(a, c):
            {}["missing"]

        self.assertEqual(self.denied_code(deny), -130000)
        self.assertEqual(self.denied_code(fail), -1089000)
        self.assertEqual(self.denied_code(assertion), -130000)
        self.assertEqual(self.denied_code(bug), server.RULE_ENGINE_ERROR)

    def test_post_pep_failure_does_not_undo_the_change(self):
        def post(rule_args, callback, rei):
            raise RuntimeError("post failed")

        fake = FakeCtrl()
        cb = fake.attach(make_callback({"py_acPostProcForModifyAVUMetadata": post}))
        with quiet_stderr():
            self.assertTrue(cb.msiModAVUMetadata("-d", "/z/x", "add", "k", "v")["status"])

    def test_pep_recursion_is_bounded(self):
        calls = []
        fake = FakeCtrl()
        cb = fake.attach(make_callback({"py_acPreProcForModifyAVUMetadata": lambda a, c, r: calls.append(a)}))
        cb._pep_depth = 4
        cb.msiModAVUMetadata("-d", "/z/x", "set", "k", "v")
        self.assertEqual(calls, [])


class RunPolicyTest(unittest.TestCase):
    def run_policy(self, fn):
        cb = make_callback()
        with quiet_stderr():
            return server.run_policy("pep_x", fn, [], cb, cb._rei)

    def test_outcomes(self):
        def raise_(e):
            def fn(*_):
                raise e
            return fn

        self.assertIsNone(self.run_policy(lambda *a: None))
        self.assertEqual(self.run_policy(raise_(PepDenied(-818000, "locked"))), (-818000, "locked"))
        self.assertEqual(self.run_policy(raise_(IRLFail(-5, "why"))), (-5, "why"))
        self.assertEqual(self.run_policy(raise_(AssertionError())), (-130000, "pep_x denied operation"))
        self.assertEqual(self.run_policy(raise_(KeyError("k"))), (server.RULE_ENGINE_ERROR, "'k'"))


class SudoTest(unittest.TestCase):
    POLICIES = """
        acPreSudoObjAclSet(*recursive, *access, *user, *path, *policyKv) {
            if (*user == "mallory") { fail; }
            if (*user == "eve") { cut; failmsg(-818000, "eve"); }
            if (*user == "bug") { msiBuggy(); }
        }
        acPostSudoObjAclSet(*recursive, *access, *user, *path, *policyKv) {
            if (*user == "carol") { fail(-1); }
            writeLine("stdout", "post *user");
        }
    """

    def setUp(self):
        self.fake = FakeCtrl()
        self.cb = self.fake.attach(make_callback(irl_src=self.POLICIES))

    def test_allowed_action_runs_as_admin_and_runs_post(self):
        self.assertTrue(self.cb.msiSudoObjAclSet("default", "read", "bob#tempZone", "/z/x")["status"])
        self.assertEqual(self.fake.calls, [("set_acl", {"path": "/z/x", "principal": "bob", "permission": "read",
                                                        "recursive": False}, True)])
        self.assertEqual(self.cb.stdout_parts, ["post bob#tempZone\n"])

    def test_pre_policy_denies(self):
        with quiet_stderr():
            self.assertEqual(self.cb.msiSudoObjAclSet("default", "read", "mallory", "/z/x")["code"],
                             server.Callback._SUDO_DENIED)
            self.assertEqual(self.cb.msiSudoObjAclSet("default", "read", "eve", "/z/x")["code"], -818000)
        self.assertEqual(self.fake.calls, [])

    def test_pre_policy_error_denies(self):
        self.cb.msiBuggy = lambda: (_ for _ in ()).throw(AttributeError("bug"))
        with quiet_stderr():
            self.assertEqual(self.cb.msiSudoObjAclSet("default", "read", "bug", "/z/x")["code"],
                             server.Callback._SUDO_DENIED)
        self.assertEqual(self.fake.calls, [])

    def test_post_policy_failure_is_ignored(self):
        with quiet_stderr():
            self.assertTrue(self.cb.msiSudoObjAclSet("default", "read", "carol", "/z/x")["status"])

    def test_failed_action(self):
        self.fake.responses["set_acl"] = {"status": -808000}
        self.assertEqual(self.cb.msiSudoObjAclSet("default", "read", "bob", "/z/x")["code"], -808000)
        self.assertEqual(self.cb.stdout_parts, [])

    def test_elevated_only_during_the_action(self):
        seen = []
        self.fake.responses["set_acl"] = lambda p: seen.append(self.cb._privileged()) or {"status": 0}
        self.cb.msiSudoObjAclSet("default", "read", "bob", "/z/x")
        self.assertEqual(seen, [True])
        self.assertFalse(self.cb._privileged())

    def test_group_add_runs_the_zone_collection_policy(self):
        cb = self.fake.attach(make_callback(irl_src="""
            acCreateUserZoneCollections { writeLine("stdout", "colls for $otherUserName"); }
        """))
        self.assertTrue(cb.msiSudoGroupAdd("research-a", "category", "x")["status"])
        self.assertEqual(cb.stdout_parts, ["colls for research-a\n"])
        self.assertEqual(self.fake.ops(), ["sudo_group_add", "set_acl", "mod_avu"])
        self.assertIsNone(cb._rei.other_user_name)

    def test_failing_zone_collection_policy_does_not_undo_the_group(self):
        cb = self.fake.attach(make_callback(irl_src="acCreateUserZoneCollections { fail(-3); }"))
        with quiet_stderr():
            self.assertTrue(cb.msiSudoGroupAdd("research-a")["status"])

    def test_group_remove_cleans_up_empty_collections(self):
        cb = self.fake.attach(make_callback())
        self.assertTrue(cb.msiSudoGroupRemove("research-a")["status"])
        self.assertEqual(self.fake.ops(), ["sudo_group_remove", "obj_stat", "genquery1", "genquery1", "rm_coll",
                                           "obj_stat", "genquery1", "genquery1", "rm_coll"])

    def test_group_remove_survives_a_failed_cleanup(self):
        self.fake.gq_error = RuntimeError("genquery1 failed (500)")
        cb = self.fake.attach(make_callback())
        with quiet_stderr():
            self.assertTrue(cb.msiSudoGroupRemove("research-a")["status"])
        self.assertNotIn("rm_coll", self.fake.ops())


class ApplyAllRulesTest(unittest.TestCase):
    def test_ignores_rule_failures(self):
        cb = make_callback()
        cb.msiCtrlDown = lambda: (_ for _ in ()).throw(requests.ConnectionError("refused"))
        with quiet_stderr():
            self.assertTrue(cb.applyAllRules("fail(-2)")["status"])
            self.assertTrue(cb.applyAllRules("msiCtrlDown()")["status"])

    def test_does_not_hide_engine_bugs(self):
        cb = make_callback()
        cb.msiBuggy = lambda: (_ for _ in ()).throw(AttributeError("bug"))
        with self.assertRaises(AttributeError):
            cb.applyAllRules("msiBuggy()")


class ExecCmdTest(unittest.TestCase):
    def setUp(self):
        self.bindir = tempfile.TemporaryDirectory()
        self.addCleanup(self.bindir.cleanup)
        patcher = mock.patch.dict(os.environ, {"RODS_EXEC_CMD_BIN": self.bindir.name})
        patcher.start()
        self.addCleanup(patcher.stop)

    def script(self, name, body, mode=0o755):
        path = os.path.join(self.bindir.name, name)
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, mode)

    def test_runs_a_script_from_the_bin_directory(self):
        self.script("echo.sh", '#!/bin/sh\necho "args: $*"\n')
        r = make_callback().msiExecCmd("echo.sh", "'a b' c")
        self.assertTrue(r["status"])
        self.assertEqual(make_callback().msiGetStdoutInExecCmdOut(r["arguments"][5])["arguments"][1], "args: a b c\n")

    def test_nonzero_exit(self):
        self.script("fail.sh", "#!/bin/sh\necho oops >&2\nexit 3\n")
        r = make_callback().msiExecCmd("fail.sh")
        self.assertEqual(r["code"], 3)
        self.assertEqual(r["arguments"][5]["stderr"], "oops\n")

    def test_paths_are_refused(self):
        self.assertEqual(make_callback().msiExecCmd("../../bin/sh")["arguments"][5]["stderr"], "invalid command name")

    def test_missing_script(self):
        self.assertEqual(make_callback().msiExecCmd("nope.sh")["arguments"][5]["returncode"], 127)

    def test_script_that_cannot_start(self):
        self.script("noexec.sh", "#!/bin/sh\n", mode=0o644)
        r = make_callback().msiExecCmd("noexec.sh")
        self.assertEqual((r["code"], r["arguments"][5]["returncode"]), (-1, -1))

    def test_hint_path_object_is_passed_as_a_local_copy(self):
        self.script("cat.sh", '#!/bin/sh\ncat "$1"\n')
        fake = FakeCtrl()
        fake.objects["/z/obj"] = b"payload"
        cb = fake.attach(make_callback())
        r = cb.msiExecCmd("cat.sh", "", "", "/z/obj", 1)
        self.assertEqual(r["arguments"][5]["stdout"], "payload")


class RuleInputTest(unittest.TestCase):
    def test_rule_input_params(self):
        self.assertEqual(
            server._rule_input_params([["*a", '"x"'], ["*b", "'y'"], ["*c", "z"], ["bad"], "junk"]),
            {"*a": "x", "*b": "y", "*c": "z"},
        )

    def test_discover_peps(self):
        names, digest = server._discover_peps(
            {"pep_api_data_obj_put_pre": 1, "py_acPostProcForPut": 1, "acPreSudoUserAdd": 1, "api_browse": 1,
             "access": 1},
            engine_with("acCreateUserZoneCollections { succeed; }\nuuHelper { succeed; }"),
        )
        self.assertEqual(names, ["acCreateUserZoneCollections", "acPreSudoUserAdd", "pep_api_data_obj_put_pre",
                                 "py_acPostProcForPut"])
        self.assertEqual(len(digest), 16)


class SecretTest(unittest.TestCase):
    def test_secret_file_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s")
            with open(path, "w") as f:
                f.write("sekrit\n")
            os.chmod(path, 0o600)
            self.assertEqual(server._load_secret_file(path), "sekrit")
            os.chmod(path, 0o644)
            with self.assertRaises(RuntimeError):
                server._load_secret_file(path)

    def test_secret_from_environment_is_refused(self):
        with mock.patch.dict(os.environ, {"RODS_INTERNAL_SECRET": "x", "CREDENTIALS_DIRECTORY": ""}), \
                mock.patch("os.path.isfile", return_value=False):
            with self.assertRaises(RuntimeError):
                server._resolve_internal_secret(None)
            self.assertNotIn("RODS_INTERNAL_SECRET", os.environ)

    def test_credentials_directory(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "internal_secret")
            with open(path, "w") as f:
                f.write("from-systemd")
            os.chmod(path, stat.S_IRUSR)
            with mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": d}):
                self.assertEqual(server._resolve_internal_secret(None), "from-systemd")


class RulesetLoadingTest(unittest.TestCase):
    def test_loads_rules_and_skips_broken_modules(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "util"))
            with open(os.path.join(d, "rules.r"), "w") as f:
                f.write("acPreSudoUserAdd(*a, *b, *c, *d, *e) { succeed; }\n")
            with open(os.path.join(d, "__init__.py"), "w") as f:
                f.write("from ut_good_rules import *\nfrom ut_broken_rules import *\n")
            with open(os.path.join(d, "ut_good_rules.py"), "w") as f:
                f.write("def pep_api_ut_pre(rule_args, callback, rei):\n    pass\n_private = 1\nCONST = 2\n")
            with open(os.path.join(d, "ut_broken_rules.py"), "w") as f:
                f.write("raise KeyError('missing setting')\n")
            with open(os.path.join(d, "util", "api.py"), "w") as f:
                f.write("def api_ut_ping(ctx):\n    return 'pong'\n_api_functions = {'api_ut_ping': api_ut_ping}\n")
            saved_path = list(sys.path)
            try:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    py_rules, engine = server.load_stock_yoda_ruleset(d)
            finally:
                sys.path[:] = saved_path
                for m in ("ut_good_rules", "ut_broken_rules", "api"):
                    sys.modules.pop(m, None)
        self.assertIn("pep_api_ut_pre", py_rules)
        self.assertIn("api_ut_ping", py_rules)
        self.assertNotIn("_private", py_rules)
        self.assertNotIn("CONST", py_rules)
        self.assertTrue(engine.has_rule("acPreSudoUserAdd"))
        self.assertIn("module 'ut_broken_rules' skipped ('missing setting')", out.getvalue())


class HandlerTest(unittest.TestCase):
    """The HTTP front of the engine, as rods-ctrl talks to it."""

    @classmethod
    def setUpClass(cls):
        def pep_allow(rule_args, callback, rei):
            pass

        def pep_deny(rule_args, callback, rei):
            callback.msiWriteRodsLog("locked")
            callback.msiOprDisallowed()

        def pep_crash(rule_args, callback, rei):
            raise TypeError("policy bug")

        py_rules = {"pep_api_ut_allow": pep_allow, "pep_api_ut_deny": pep_deny, "pep_api_ut_crash": pep_crash}
        engine = engine_with('greet(*who) { writeLine("stdout", "hello *who"); }')
        handler = server.make_handler("http://127.0.0.1:1", py_rules, engine, ["pep_api_ut_allow"], "rev")
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def post(self, path, body):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_healthz_and_peps(self):
        self.assertEqual(self.get("/healthz"), (200, {"status": "ok", "py_rules": 3, "irl_rules": 1, "peps": 1}))
        self.assertEqual(self.get("/v1/peps"), (200, {"peps": ["pep_api_ut_allow"], "version": "rev"}))
        self.assertEqual(self.get("/nope")[0], 404)
        self.assertEqual(self.post("/nope", {})[0], 404)

    def test_exec_rule(self):
        status, body = self.post("/v1/exec_rule", {"rule_text": "greet(*w)", "params": [["*w", '"rods"']]})
        self.assertEqual((status, body), (200, {"status": 0, "stdout": "hello rods\n", "stderr": ""}))

    def test_exec_rule_failure(self):
        with quiet_stderr():
            _, body = self.post("/v1/exec_rule", {"rule_text": 'failmsg(-818000, "denied")'})
        self.assertEqual(body, {"status": -818000, "stdout": "", "stderr": "denied\n"})

    def test_bad_request_still_gets_an_answer(self):
        with quiet_stderr():
            status, body = self.post("/v1/exec_rule", b"{not json")
        self.assertEqual((status, body["status"]), (200, server.RULE_ENGINE_ERROR))

    def test_exec_pep(self):
        self.assertEqual(self.post("/v1/exec_pep", {"pep": "pep_api_ut_allow"})[1],
                         {"allowed": True, "code": 0, "reason": ""})
        self.assertEqual(self.post("/v1/exec_pep", {"pep": "pep_api_not_registered"})[1]["allowed"], True)
        with quiet_stderr():
            self.assertEqual(self.post("/v1/exec_pep", {"pep": "pep_api_ut_deny"})[1],
                             {"allowed": False, "code": -130000, "reason": "locked"})
            self.assertEqual(self.post("/v1/exec_pep", {"pep": "pep_api_ut_crash"})[1],
                             {"allowed": False, "code": server.RULE_ENGINE_ERROR, "reason": "policy bug"})


if __name__ == "__main__":
    unittest.main()
