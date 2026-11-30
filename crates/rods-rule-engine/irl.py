"""Clean-room iRODS Rule Language (.r) lexer, parser, and evaluator.

Loads and executes stock Yoda .r rulebase files (uuGroup.r, uuGroupPolicies.r,
uuGroupPolicyChecks.r, uuSudoPolicies.r, iiFolderStatusTransitions.r, etc.)
unmodified, as well as incoming EXEC_MY_RULE_AN rule bodies from yoda-portal.
"""
from __future__ import annotations

import glob
import operator
import os
import re
import shlex
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from pep_proxies import PepDenied


class IRLFail(Exception):
    def __init__(self, code: int = -1, msg: str = "") -> None:
        super().__init__(msg or f"IRL fail ({code})")
        self.code = code
        self.msg = msg


class IRLBreak(Exception):
    pass


class IRLSucceed(Exception):
    pass


# Failures a rule can observe and handle with errorcode(), errormsg() or applyAllRules,
# as an iRODS rule can: an explicit `fail` (IRLFail), rule text that does not parse
# (SyntaxError, from eval() or applyAllRules), a bad conversion or index in a
# built-in such as int(), elem() or a malformed regex (ValueError, TypeError, LookupError,
# re.error, ZeroDivisionError), and a microservice whose call to rods-ctrl failed
# (RuntimeError for an error response, OSError, which includes requests' exceptions, for
# a network error), and a policy denial (PepDenied, from msiOprDisallowed). Anything
# else, such as an AttributeError, is a bug in the engine and propagates.
RULE_ERRORS: Tuple[type, ...] = (
    IRLFail,
    SyntaxError,
    ValueError,
    TypeError,
    LookupError,
    re.error,
    ZeroDivisionError,
    RuntimeError,
    OSError,
    PepDenied,
)


def rule_error_code(exc: BaseException) -> int:
    """The iRODS error code of a rule failure: its own code if it has one, else -1."""
    code = getattr(exc, "code", -1)
    return code if isinstance(code, int) else -1


_COMPARE = {"<": operator.lt, ">": operator.gt, "<=": operator.le, ">=": operator.ge}


@dataclass
class Token:
    kind: str
    val: str
    pos: int


_TOKEN_RE = re.compile(
    r"""
    (?P<WS>[ \t\r\n]+)
    |(?P<COMMENT>\#[^\n]*)
    |(?P<RSTR>``(?:[^`]|`(?!`))*``)
    |(?P<DSTR>"(?:\\.|[^"\\])*")
    |(?P<SSTR>'(?:\\.|[^'\\])*')
    |(?P<VAR>\*[A-Za-z_][A-Za-z0-9_]*)
    |(?P<SVAR>\$[A-Za-z_][A-Za-z0-9_]*)
    |(?P<AT>@[A-Za-z_][A-Za-z0-9_]*)
    |(?P<OP>==|!=|<=|>=|&&|\|\||\+\+|->|::|\+=|-=|[=<>!+\-*/%()\[\]{},;:.])
    |(?P<NUM>\d+(?:\.\d+)?)
    |(?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)
    """,
    re.VERBOSE,
)


def tokenize(src: str) -> List[Token]:
    tokens: List[Token] = []
    pos = 0
    n = len(src)
    while pos < n:
        m = _TOKEN_RE.match(src, pos)
        if not m:
            pos += 1
            continue
        kind = m.lastgroup
        val = m.group(0)
        pos = m.end()
        if kind in ("WS", "COMMENT"):
            continue
        tokens.append(Token(kind, val, m.start()))
    tokens.append(Token("EOF", "", n))
    return tokens


def _unescape_str(tok_val: str) -> str:
    quote = tok_val[0]
    inner = tok_val[1:-1]
    if quote == '"':
        return (
            inner.replace(r"\"", '"')
            .replace(r"\n", "\n")
            .replace(r"\t", "\t")
            .replace(r"\r", "\r")
            .replace(r"\\", "\\")
        )
    return inner.replace(r"\'", "'").replace(r"\\", "\\")


def _glob_to_regex(pat: str) -> re.Pattern:
    # iRODS `like` uses `*` and `?` (and `\*` / `\?`)
    out = ["^"]
    i = 0
    while i < len(pat):
        ch = pat[i]
        if ch == "\\" and i + 1 < len(pat):
            out.append(re.escape(pat[i + 1]))
            i += 2
        elif ch == "*":
            out.append(".*")
            i += 1
        elif ch == "?":
            out.append(".")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out), re.DOTALL)


@dataclass
class RuleDef:
    name: str
    params: List[str]
    cond_expr: Any
    body: Any


class Parser:
    def __init__(self, tokens: List[Token]) -> None:
        self.toks = tokens
        self.i = 0

    def peek(self, offset: int = 0) -> Token:
        idx = min(self.i + offset, len(self.toks) - 1)
        return self.toks[idx]

    def next(self) -> Token:
        t = self.peek()
        if self.i < len(self.toks) - 1:
            self.i += 1
        return t

    def match(self, kind: str, val: Optional[str] = None) -> bool:
        t = self.peek()
        if t.kind == kind and (val is None or t.val == val):
            self.next()
            return True
        return False

    def expect(self, kind: str, val: Optional[str] = None) -> Token:
        t = self.peek()
        if t.kind == kind and (val is None or t.val == val):
            return self.next()
        raise SyntaxError(f"Expected {kind} {val or ''} at {t.pos}, got {t.kind}({t.val!r})")

    def parse_rulebase(self) -> List[RuleDef]:
        rules: List[RuleDef] = []
        while self.peek().kind != "EOF":
            if self.peek().kind == "AT":
                # @external or similar annotation
                self.next()
                continue
            if self.peek().kind == "IDENT":
                saved = self.i
                try:
                    rules.extend(self._split_on_alternatives(self.parse_rule_def()))
                    continue
                except SyntaxError:
                    self.i = saved
            # Skip unexpected token
            self.next()
        return rules

    @staticmethod
    def _split_on_alternatives(rdef: RuleDef) -> List[RuleDef]:
        """`r(*a) { on (c1) { .. } on (c2) { .. } }`: each `on` is an alternative definition
        of the rule. Only the first one whose condition holds runs; if none holds (or the
        one that ran fails) the next definition of the rule is tried, as on iRODS."""
        body = rdef.body
        if (
            rdef.cond_expr is None
            and isinstance(body, tuple)
            and body[0] == "block"
            and body[1]
            and all(st[0] == "on" for st in body[1])
        ):
            return [RuleDef(name=rdef.name, params=rdef.params, cond_expr=st[1], body=st[2]) for st in body[1]]
        return [rdef]

    def parse_rule_def(self) -> RuleDef:
        name = self.expect("IDENT").val
        params: List[str] = []
        if self.match("OP", "("):
            if not self.match("OP", ")"):
                while True:
                    t = self.next()
                    params.append(t.val)
                    if self.match("OP", ")"):
                        break
                    self.expect("OP", ",")
        cond_expr = None
        if self.peek().kind == "IDENT" and self.peek().val.lower() == "on":
            self.next()
            self.expect("OP", "(")
            cond_expr = self.parse_expr()
            self.expect("OP", ")")
        if self.peek().kind == "OP" and self.peek().val == "{":
            body = self.parse_block()
        elif self.match("OP", "="):
            expr = self.parse_expr()
            self.match("OP", ";")
            body = ("return_expr", expr)
        else:
            raise SyntaxError(f"Expected rule body for {name}")
        return RuleDef(name=name, params=params, cond_expr=cond_expr, body=body)

    def parse_exec_rule(self) -> Any:
        # Handles `@external rule { ... }`, `rule { ... }`, or bare statements
        while self.peek().kind == "AT":
            self.next()
        if self.peek().kind == "IDENT" and self.peek().val == "rule":
            self.next()
        if self.peek().kind == "OP" and self.peek().val == "{":
            # python-irodsclient sends a rule file's text as `@external rule { <text> }`.
            # When <text> holds rule definitions, it is a rule file: run the first one.
            saved = self.i
            self.next()
            if self._at_rule_def():
                defs: List[RuleDef] = []
                while not (self.peek().kind == "OP" and self.peek().val == "}") and self.peek().kind != "EOF":
                    if self._at_rule_def():
                        defs.extend(self._split_on_alternatives(self.parse_rule_def()))
                    else:
                        self.next()  # `input null`, `output ruleExecOut`
                defs = [d for d in defs if d.name.lower() not in ("input", "output")]
                if defs:
                    return ("rule_file", defs)
            self.i = saved
            return self.parse_block()
        if self._at_rule_def():
            # A rule file (`irule -F file.r`): one or more rule definitions. Like stock
            # iRODS, the first one is the rule that runs; the others are helpers it may call.
            defs = [d for d in self.parse_rulebase() if d.name.lower() not in ("input", "output")]
            if defs:
                return ("rule_file", defs)
        stmts = []
        while self.peek().kind != "EOF":
            if self.peek().kind == "IDENT" and self.peek().val in ("INPUT", "OUTPUT"):
                break
            stmts.append(self.parse_stmt())
            self.match("OP", ";")
        return ("block", stmts)

    def _at_rule_def(self) -> bool:
        """True if the tokens at the cursor start `name { ...` or `name(args) {` / `name(args) on`."""
        t = self.peek()
        if t.kind != "IDENT" or t.val in ("if", "while", "for", "foreach", "else"):
            return False
        nxt = self.peek(1)
        if nxt.kind == "OP" and nxt.val == "{":
            return True
        if not (nxt.kind == "OP" and nxt.val == "("):
            return False
        depth = 0
        k = 1
        while True:
            tok = self.peek(k)
            if tok.kind == "EOF":
                return False
            if tok.kind == "OP" and tok.val == "(":
                depth += 1
            elif tok.kind == "OP" and tok.val == ")":
                depth -= 1
                if depth == 0:
                    after = self.peek(k + 1)
                    return (after.kind == "OP" and after.val == "{") or (
                        after.kind == "IDENT" and after.val.lower() == "on")
            k += 1

    def parse_block(self) -> Any:
        self.expect("OP", "{")
        stmts = []
        while not self.match("OP", "}"):
            if self.peek().kind == "EOF":
                break
            if self.match("OP", ";"):
                continue
            stmts.append(self.parse_stmt())
            self.match("OP", ";")
        return ("block", stmts)

    def parse_stmt(self) -> Any:
        t = self.peek()
        if t.kind == "OP" and t.val == "{":
            return self.parse_block()
        if t.kind == "IDENT" and t.val == "if":
            self.next()
            self.expect("OP", "(")
            cond = self.parse_expr()
            self.expect("OP", ")")
            then_b = self.parse_stmt()
            else_b = None
            if self.peek().kind == "IDENT" and self.peek().val == "else":
                self.next()
                else_b = self.parse_stmt()
            return ("if", cond, then_b, else_b)
        if t.kind == "IDENT" and t.val == "while":
            self.next()
            self.expect("OP", "(")
            cond = self.parse_expr()
            self.expect("OP", ")")
            body = self.parse_stmt()
            return ("while", cond, body)
        if t.kind == "IDENT" and t.val == "for":
            self.next()
            self.expect("OP", "(")
            init = self.parse_stmt()
            self.expect("OP", ";")
            cond = self.parse_expr()
            self.expect("OP", ";")
            step = self.parse_stmt()
            self.expect("OP", ")")
            body = self.parse_stmt()
            return ("for", init, cond, step, body)
        if t.kind == "IDENT" and t.val == "foreach":
            self.next()
            self.expect("OP", "(")
            var_tok = self.next()
            if self.peek().kind == "IDENT" and self.peek().val == "in":
                self.next()
                if self.peek().kind == "IDENT" and self.peek().val.upper() == "SELECT":
                    q_node = self.parse_inline_select()
                    self.expect("OP", ")")
                    body = self.parse_stmt()
                    return ("foreach_query", var_tok.val, q_node, body)
                iterable = self.parse_expr()
                self.expect("OP", ")")
                body = self.parse_stmt()
                return ("foreach_iter", var_tok.val, iterable, body)
            # foreach (*x)
            self.expect("OP", ")")
            body = self.parse_stmt()
            return ("foreach_iter", var_tok.val, ("var", var_tok.val), body)
        if t.kind == "IDENT" and t.val == "break":
            self.next()
            return ("break",)
        if t.kind == "IDENT" and t.val == "succeed":
            self.next()
            return ("succeed",)
        if t.kind == "IDENT" and t.val == "cut":
            self.next()
            return ("cut",)
        if t.kind == "IDENT" and t.val == "fail":
            self.next()
            if self.match("OP", "("):
                arg = self.parse_expr() if self.peek().val != ")" else ("lit", -1)
                self.expect("OP", ")")
                return ("fail", arg)
            return ("fail", ("lit", -1))
        if t.kind == "IDENT" and t.val.lower() == "on":
            self.next()
            self.expect("OP", "(")
            cond = self.parse_expr()
            self.expect("OP", ")")
            body = self.parse_stmt()
            return ("on", cond, body)
        if t.kind == "IDENT" and t.val == "remote":
            self.next()
            self.expect("OP", "(")
            host = self.parse_expr()
            self.expect("OP", ",")
            hint = self.parse_expr()
            self.expect("OP", ")")
            body = self.parse_stmt()
            return ("remote", host, hint, body)

        # Tuple unpacking assignment: (*a, *b, ...) = expr
        if t.kind == "OP" and t.val == "(" and self.peek(1).kind == "VAR":
            saved = self.i
            self.next()  # (
            vars_list: List[str] = []
            ok_tuple = True
            while True:
                if self.peek().kind != "VAR":
                    ok_tuple = False
                    break
                vars_list.append(self.next().val)
                if self.match("OP", ")"):
                    break
                if not self.match("OP", ","):
                    ok_tuple = False
                    break
            if ok_tuple and len(vars_list) >= 2 and self.match("OP", "="):
                val = self.parse_expr()
                return ("assign_tuple", vars_list, val)
            self.i = saved

        # Assignment: *x = expr  or  *x.*k = expr
        if t.kind == "VAR":
            if self.peek(1).kind == "OP" and self.peek(1).val in ("=", "+=", "-="):
                var = self.next().val
                op = self.next().val
                val = self.parse_expr()
                return ("assign", var, op, val)
            if self.peek(1).kind == "OP" and self.peek(1).val == "." and self.peek(3).val == "=":
                var = self.next().val
                self.next()  # .
                key_tok = self.next()
                key = _unescape_str(key_tok.val) if key_tok.kind in ("DSTR", "SSTR") else key_tok.val
                self.next()  # =
                val = self.parse_expr()
                return ("assign_field", var, key, val)

        expr = self.parse_expr()
        return ("expr", expr)

    def parse_inline_select(self) -> Tuple[List[str], List[Tuple[str, str, Any]]]:
        # SELECT col1, col2 WHERE col3 = *var AND col4 like '...'
        self.expect("IDENT")  # SELECT
        cols: List[str] = []
        while self.peek().kind != "EOF":
            if self.peek().kind == "IDENT" and self.peek().val.upper() == "WHERE":
                self.next()
                break
            if self.peek().kind == "OP" and self.peek().val == ")":
                return (cols, [])
            tok = self.next()
            col_name = tok.val
            if self.match("OP", "("):
                inner = self.next().val
                self.expect("OP", ")")
                col_name = f"{col_name}({inner})"
            cols.append(col_name)
            self.match("OP", ",")

        conds: List[Tuple[str, str, Any]] = []
        while self.peek().kind != "EOF" and not (self.peek().kind == "OP" and self.peek().val == ")"):
            if self.peek().kind == "IDENT" and self.peek().val.upper() == "AND":
                self.next()
                continue
            col = self.next().val
            op_tok = self.next()
            op = op_tok.val
            if op.lower() == "not" and self.peek().val.lower() in ("like", "in"):
                op = "not " + self.next().val.lower()
            if op == "==":
                op = "="
            val_expr = self.parse_primary()
            conds.append((col, op, val_expr))
        return (cols, conds)

    def parse_expr(self) -> Any:
        return self.parse_or()

    def parse_or(self) -> Any:
        left = self.parse_and()
        while (self.peek().kind == "OP" and self.peek().val == "||") or (
            self.peek().kind == "IDENT" and self.peek().val.lower() == "or"
        ):
            self.next()
            right = self.parse_and()
            left = ("binop", "||", left, right)
        return left

    def parse_and(self) -> Any:
        left = self.parse_cmp()
        while (self.peek().kind == "OP" and self.peek().val == "&&") or (
            self.peek().kind == "IDENT" and self.peek().val.lower() == "and"
        ):
            self.next()
            right = self.parse_cmp()
            left = ("binop", "&&", left, right)
        return left

    def parse_cmp(self) -> Any:
        left = self.parse_concat()
        while True:
            t = self.peek()
            if t.kind == "OP" and t.val in ("==", "!=", "<", ">", "<=", ">="):
                op = self.next().val
                right = self.parse_concat()
                left = ("binop", op, left, right)
            elif t.kind == "IDENT" and t.val.lower() == "like":
                self.next()
                if self.peek().kind == "IDENT" and self.peek().val.lower() == "regex":
                    self.next()
                    right = self.parse_concat()
                    left = ("binop", "like_regex", left, right)
                else:
                    right = self.parse_concat()
                    left = ("binop", "like", left, right)
            elif t.kind == "IDENT" and t.val.lower() == "not" and self.peek(1).val.lower() == "like":
                self.next()
                self.next()
                if self.peek().kind == "IDENT" and self.peek().val.lower() == "regex":
                    self.next()
                    right = self.parse_concat()
                    left = ("binop", "not_like_regex", left, right)
                else:
                    right = self.parse_concat()
                    left = ("binop", "not_like", left, right)
            else:
                break
        return left

    def parse_concat(self) -> Any:
        left = self.parse_add()
        while self.peek().kind == "OP" and self.peek().val == "++":
            self.next()
            right = self.parse_add()
            left = ("binop", "++", left, right)
        return left

    def parse_add(self) -> Any:
        left = self.parse_mul()
        while self.peek().kind == "OP" and self.peek().val in ("+", "-"):
            op = self.next().val
            right = self.parse_mul()
            left = ("binop", op, left, right)
        return left

    def parse_mul(self) -> Any:
        left = self.parse_unary()
        while self.peek().kind == "OP" and self.peek().val in ("*", "/", "%"):
            op = self.next().val
            right = self.parse_unary()
            left = ("binop", op, left, right)
        return left

    def parse_unary(self) -> Any:
        t = self.peek()
        if (t.kind == "OP" and t.val in ("!", "-")) or (t.kind == "IDENT" and t.val.lower() == "not"):
            op = self.next().val
            return ("unop", "!" if op.lower() == "not" else op, self.parse_unary())
        return self.parse_postfix()

    def parse_postfix(self) -> Any:
        node = self.parse_primary()
        while self.peek().kind == "OP" and self.peek().val == ".":
            self.next()
            field = self.next().val
            if len(field) >= 2 and field[0] == field[-1] and field[0] in "\"'":
                field = field[1:-1]  # *row."COL_NAME" quoted column access
            node = ("field", node, field)
        return node

    def parse_primary(self) -> Any:
        t = self.peek()
        if t.kind == "RSTR":
            self.next()
            return ("raw_lit", t.val[2:-2])
        if t.kind in ("DSTR", "SSTR"):
            self.next()
            return ("lit", _unescape_str(t.val))
        if t.kind == "NUM":
            self.next()
            return ("lit", float(t.val) if "." in t.val else int(t.val))
        if t.kind == "VAR":
            self.next()
            return ("var", t.val)
        if t.kind == "SVAR":
            self.next()
            return ("svar", t.val)
        if t.kind == "OP" and t.val == "(":
            self.next()
            first = self.parse_expr()
            if self.match("OP", ","):
                items = [first]
                while True:
                    items.append(self.parse_expr())
                    if self.match("OP", ")"):
                        break
                    self.expect("OP", ",")
                return ("tuple", items)
            self.expect("OP", ")")
            return first
        if t.kind == "IDENT":
            name = self.next().val
            if name == "true":
                return ("lit", True)
            if name == "false":
                return ("lit", False)
            if name == "if":
                cond = self.parse_expr()
                self.expect("IDENT", "then")
                then_e = self.parse_expr()
                self.expect("IDENT", "else")
                else_e = self.parse_expr()
                return ("ternary", cond, then_e, else_e)
            if self.match("OP", "("):
                args = []
                if not self.match("OP", ")"):
                    while True:
                        args.append(self.parse_expr())
                        if self.match("OP", ")"):
                            break
                        self.expect("OP", ",")
                return ("call", name, args)
            return ("ident", name)
        self.next()
        return ("lit", "")


class IRLEngine:
    """Holds all parsed .r rules from stock yoda-ruleset and evaluates them."""

    def __init__(self) -> None:
        self.rules: Dict[str, List[RuleDef]] = {}

    def load_directory(self, ruleset_dir: str) -> int:
        count = 0
        for path in sorted(glob.glob(os.path.join(ruleset_dir, "*.r"))):
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                src = f.read()
            toks = tokenize(src)
            defs = Parser(toks).parse_rulebase()
            for r in defs:
                self.rules.setdefault(r.name, []).append(r)
                count += 1
        return count

    def has_rule(self, name: str) -> bool:
        return name in self.rules

    def exec_text(
        self, rule_text: str, callback: Any, rei: Any, params: Optional[Dict[str, Any]] = None
    ) -> int:
        toks = tokenize(rule_text)
        ast = Parser(toks).parse_exec_rule()
        env: Dict[str, Any] = dict(params or {})
        helpers: Dict[str, List[RuleDef]] = {}
        if isinstance(ast, tuple) and ast and ast[0] == "rule_file":
            main, rest = ast[1][0], ast[1][1:]
            for d in rest:
                helpers.setdefault(d.name, []).append(d)
            ast = main.body
        saved = {name: self.rules.get(name) for name in helpers}
        self.rules.update(helpers)
        try:
            self._eval_stmt(ast, env, callback, rei)
            return 0
        except IRLSucceed:
            return 0
        except IRLFail as f:
            # Surface the reason (stock iRODS puts it in the rError stack); without this the
            # client only sees a bare error code.
            msg = f.msg or str(f)
            try:
                callback.stderr_parts.append(msg + "\n")
            except AttributeError:
                pass
            sys.stderr.write(f"[rods-rule-engine] rule failed ({f.code}): {msg}\n")
            return f.code
        finally:
            for name, prev in saved.items():
                if prev is None:
                    self.rules.pop(name, None)
                else:
                    self.rules[name] = prev

    def _call_rule_internal(
        self, name: str, args: List[Any], callback: Any, rei: Any
    ) -> Tuple[bool, List[Any], Any]:
        defs = self.rules.get(name)
        if not defs:
            return (False, args, None)
        exact = [d for d in defs if len(d.params) == len(args)]
        candidates = exact if exact else defs
        for rdef in candidates:
            env: Dict[str, Any] = {}
            for pname, val in zip(rdef.params, args):
                env[pname] = val
            if rdef.cond_expr is not None:
                if not self._truthy(self._eval_expr(rdef.cond_expr, env, callback, rei)):
                    continue
            try:
                if isinstance(rdef.body, tuple) and rdef.body[0] == "return_expr":
                    val = self._eval_expr(rdef.body[1], env, callback, rei)
                    out = [env.get(p, a) for p, a in zip(rdef.params, args)]
                    return (True, [val] if not out else out, val)
                val = self._eval_stmt(rdef.body, env, callback, rei)
                out = [env.get(p, a) for p, a in zip(rdef.params, args)]
                return (True, out, val)
            except IRLSucceed:
                out = [env.get(p, a) for p, a in zip(rdef.params, args)]
                return (True, out, None)
            except IRLFail:
                if env.get("__cut__"):
                    raise
                continue
        raise IRLFail(-1, f"All rule branches failed for {name}")

    def call_rule(self, name: str, args: List[Any], callback: Any, rei: Any) -> Tuple[bool, List[Any]]:
        ok, out, _ = self._call_rule_internal(name, args, callback, rei)
        return (ok, out)

    def _truthy(self, v: Any) -> bool:
        if isinstance(v, bool):
            return v
        if isinstance(v, (int, float)):
            return v != 0
        if isinstance(v, str):
            return v != "" and v != "0" and v.lower() != "false"
        return bool(v)

    def _get_svar(self, name: str, rei: Any) -> str:
        rs = getattr(rei, "rsComm", None)
        cu = getattr(rs, "clientUser", None)
        pu = getattr(rs, "proxyUser", None)
        m = {
            "$userNameClient": getattr(cu, "userName", "rods"),
            "$rodsZoneClient": getattr(cu, "rodsZone", "tempZone"),
            "$userNameProxy": getattr(pu, "userName", "rods"),
            "$rodsZoneProxy": getattr(pu, "rodsZone", "tempZone"),
            # Set while a policy such as acCreateUserZoneCollections runs for another user.
            "$otherUserName": getattr(rei, "other_user_name", None) or getattr(cu, "userName", "rods"),
            "$otherUserZone": getattr(cu, "rodsZone", "tempZone"),
            "$clientAddr": getattr(rs, "clientAddr", "127.0.0.1"),
        }
        return m.get(name, "")

    def _eval_stmt(self, node: Any, env: Dict[str, Any], callback: Any, rei: Any) -> Any:
        kind = node[0]
        if kind == "block":
            res = None
            for st in node[1]:
                res = self._eval_stmt(st, env, callback, rei)
            return res
        if kind == "noop":
            return None
        if kind == "cut":
            # Once a rule has cut, a later failure does not fall through to
            # the next definition of the same rule.
            env["__cut__"] = True
            return None
        if kind == "succeed":
            raise IRLSucceed()
        if kind == "break":
            raise IRLBreak()
        if kind == "fail":
            code = self._eval_expr(node[1], env, callback, rei)
            raise IRLFail(int(code) if str(code).lstrip("-").isdigit() else -1)
        if kind == "assign":
            _, var, op, val_node = node
            val = self._eval_expr(val_node, env, callback, rei)
            if op == "=":
                env[var] = val
            elif op == "+=":
                env[var] = (env.get(var, 0) or 0) + val
            elif op == "-=":
                env[var] = (env.get(var, 0) or 0) - val
            return val
        if kind == "assign_tuple":
            _, vars_list, val_node = node
            val = self._eval_expr(val_node, env, callback, rei)
            seq = list(val) if isinstance(val, (tuple, list)) else [val]
            for idx, vname in enumerate(vars_list):
                env[vname] = seq[idx] if idx < len(seq) else ""
            return val
        if kind == "assign_field":
            _, var, key, val_node = node
            val = self._eval_expr(val_node, env, callback, rei)
            d = env.setdefault(var, {})
            if isinstance(d, dict):
                d[key] = val
            return val
        if kind == "if":
            _, cond, then_b, else_b = node
            if self._truthy(self._eval_expr(cond, env, callback, rei)):
                return self._eval_stmt(then_b, env, callback, rei)
            elif else_b is not None:
                return self._eval_stmt(else_b, env, callback, rei)
            return None
        if kind == "on":
            # `rule { on (c1) {..} on (c2) {..} }` declares alternative rule bodies: like stock
            # iRODS, only the first alternative whose condition holds is executed, so later
            # alternatives (typically a fallback `on (true)`) must not run after a match.
            _, cond, body = node
            if self._truthy(self._eval_expr(cond, env, callback, rei)):
                self._eval_stmt(body, env, callback, rei)
                raise IRLSucceed()
            return None
        if kind == "remote":
            _, _host, _hint, body = node
            return self._eval_stmt(body, env, callback, rei)
        if kind == "while":
            _, cond, body = node
            guard = 0
            while self._truthy(self._eval_expr(cond, env, callback, rei)) and guard < 100000:
                guard += 1
                try:
                    self._eval_stmt(body, env, callback, rei)
                except IRLBreak:
                    break
            return None
        if kind == "for":
            _, init, cond, step, body = node
            self._eval_stmt(init, env, callback, rei)
            guard = 0
            while self._truthy(self._eval_expr(cond, env, callback, rei)) and guard < 100000:
                guard += 1
                try:
                    self._eval_stmt(body, env, callback, rei)
                except IRLBreak:
                    break
                self._eval_stmt(step, env, callback, rei)
            return None
        if kind == "foreach_iter":
            _, var, iter_node, body = node
            items = self._eval_expr(iter_node, env, callback, rei)
            if isinstance(items, dict) and "rows" in items and "cols" in items:
                cols = items["cols"]
                items = [dict(zip(cols, row)) for row in items["rows"]]
            if isinstance(items, (list, tuple)):
                for item in items:
                    env[var] = item
                    try:
                        self._eval_stmt(body, env, callback, rei)
                    except IRLBreak:
                        break
            return None
        if kind == "foreach_query":
            _, var, (cols, conds), body = node
            cond_pairs = []
            for c, op, vnode in conds:
                v = str(self._eval_expr(vnode, env, callback, rei))
                v_esc = v.replace("'", "''")
                cond_pairs.append([c, f"{op} '{v_esc}'"])
            selects = [[c, 0] for c in cols]
            rows, _ = callback._exec_genquery1(selects=selects, conditions=cond_pairs, max_rows=10000)
            for row in rows:
                env[var] = dict(zip(cols, row))
                try:
                    self._eval_stmt(body, env, callback, rei)
                except IRLBreak:
                    break
                except IRLSucceed:
                    # `succeed` in the body of a query foreach ends the loop, and the
                    # rule continues after it. Stock Yoda relies on this, e.g.
                    # uuGroupSchemaIdIsValid sets its result after `foreach {..; succeed;}`.
                    break
            return None
        if kind == "expr":
            return self._eval_expr(node[1], env, callback, rei)
        return None

    def _interpolate_str(self, s: str, env: Dict[str, Any], rei: Any) -> str:
        if "*" not in s and "$" not in s:
            return s

        def _repl_var(m: re.Match[str]) -> str:
            if m.group(1):
                return "*" + m.group(2)
            key = "*" + m.group(2)
            if key in env:
                v = env[key]
                if isinstance(v, bool):
                    return "true" if v else "false"
                return str(v)
            return m.group(0)

        def _repl_svar(m: re.Match[str]) -> str:
            if m.group(1):
                return "$" + m.group(2)
            key = "$" + m.group(2)
            val = self._get_svar(key, rei)
            return val if val != "" else m.group(0)

        out = re.sub(r"(\\)?\*([A-Za-z_][A-Za-z0-9_]*)", _repl_var, s)
        out = re.sub(r"(\\)?\$([A-Za-z_][A-Za-z0-9_]*)", _repl_svar, out)
        return out

    def _eval_expr(self, node: Any, env: Dict[str, Any], callback: Any, rei: Any) -> Any:
        kind = node[0]
        if kind == "raw_lit":
            return node[1]
        if kind == "lit":
            v = node[1]
            if isinstance(v, str):
                return self._interpolate_str(v, env, rei)
            return v
        if kind == "tuple":
            return tuple(self._eval_expr(x, env, callback, rei) for x in node[1])
        if kind == "ternary":
            if self._truthy(self._eval_expr(node[1], env, callback, rei)):
                return self._eval_expr(node[2], env, callback, rei)
            return self._eval_expr(node[3], env, callback, rei)
        if kind == "var":
            return env.get(node[1], "")
        if kind == "svar":
            return self._get_svar(node[1], rei)
        if kind == "ident":
            # Bare constant rule like `uuConstants` (e.g. `IIGROUPPREFIX`)
            if self.has_rule(node[1]):
                _, out = self.call_rule(node[1], [], callback, rei)
                return out[0] if out else ""
            return node[1]
        if kind == "field":
            base = self._eval_expr(node[1], env, callback, rei)
            key = node[2]
            if isinstance(base, dict):
                return base.get(key, "")
            return getattr(base, key, "")
        if kind == "unop":
            v = self._eval_expr(node[2], env, callback, rei)
            if node[1] == "!":
                return not self._truthy(v)
            if node[1] == "-":
                return -int(v)
        if kind == "binop":
            op = node[1]
            if op == "&&":
                return self._truthy(self._eval_expr(node[2], env, callback, rei)) and self._truthy(
                    self._eval_expr(node[3], env, callback, rei)
                )
            if op == "||":
                return self._truthy(self._eval_expr(node[2], env, callback, rei)) or self._truthy(
                    self._eval_expr(node[3], env, callback, rei)
                )
            l = self._eval_expr(node[2], env, callback, rei)
            r = self._eval_expr(node[3], env, callback, rei)
            if op == "++":
                return f"{l}{r}"
            if op == "==":
                return str(l) == str(r)
            if op == "!=":
                return str(l) != str(r)
            if op == "like":
                return bool(_glob_to_regex(str(r)).match(str(l)))
            if op == "not_like":
                return not bool(_glob_to_regex(str(r)).match(str(l)))
            if op == "like_regex":
                return bool(re.fullmatch(str(r), str(l)))
            if op == "not_like_regex":
                return not bool(re.fullmatch(str(r), str(l)))
            if op in _COMPARE:
                # Numbers compare as numbers, anything else as strings.
                try:
                    return _COMPARE[op](float(l), float(r))
                except (TypeError, ValueError):
                    return _COMPARE[op](str(l), str(r))
            if op in ("+", "-", "*", "/", "%"):
                try:
                    li, ri = int(l), int(r)
                except (TypeError, ValueError):
                    return 0
                if op == "+": return li + ri
                if op == "-": return li - ri
                if op == "*": return li * ri
                if op == "/": return li // ri if ri else 0
                return li % ri if ri else 0
        if kind == "call":
            return self._eval_call(node[1], node[2], env, callback, rei)
        return ""

    def _eval_call(self, name: str, arg_nodes: List[Any], env: Dict[str, Any], callback: Any, rei: Any) -> Any:
        # Built-in IRL functions
        if name == "errorcode":
            try:
                self._eval_expr(arg_nodes[0], env, callback, rei)
                return 0
            except RULE_ERRORS as exc:
                return rule_error_code(exc)
        if name == "errormsg":
            try:
                self._eval_expr(arg_nodes[0], env, callback, rei)
                if len(arg_nodes) > 1 and isinstance(arg_nodes[1], tuple) and arg_nodes[1][0] == "var":
                    env[arg_nodes[1][1]] = ""
                return 0
            except RULE_ERRORS as exc:
                if len(arg_nodes) > 1 and isinstance(arg_nodes[1], tuple) and arg_nodes[1][0] == "var":
                    env[arg_nodes[1][1]] = (exc.msg if isinstance(exc, IRLFail) else "") or str(exc)
                return rule_error_code(exc)
        if name == "failmsg":
            code = int(self._eval_expr(arg_nodes[0], env, callback, rei))
            msg = str(self._eval_expr(arg_nodes[1], env, callback, rei)) if len(arg_nodes) > 1 else ""
            raise IRLFail(code, msg)
        if name == "applyAllRules":
            # Evaluate the rule expression (or rule text) ignoring failures from optional hooks
            if arg_nodes:
                try:
                    res = self._eval_expr(arg_nodes[0], env, callback, rei)
                    if isinstance(res, str) and res.strip():
                        self.exec_text(res, callback, rei)
                except RULE_ERRORS:
                    pass
            return 0
        if name == "eval":
            rule_str = str(self._eval_expr(arg_nodes[0], env, callback, rei)) if arg_nodes else ""
            if rule_str.strip():
                ast_node = Parser(tokenize(rule_str)).parse_exec_rule()
                try:
                    return self._eval_stmt(ast_node, env, callback, rei)
                except IRLSucceed:
                    return 0
            return 0

        vals = [self._eval_expr(a, env, callback, rei) for a in arg_nodes]

        if name == "list":
            return list(vals)
        if name == "cons":
            return [vals[0]] + (list(vals[1]) if isinstance(vals[1], list) else [])
        if name == "hd":
            return vals[0][0] if vals and vals[0] else ""
        if name == "tl":
            return vals[0][1:] if vals and vals[0] else []
        if name == "elem":
            return vals[0][int(vals[1])] if vals and isinstance(vals[0], list) else ""
        if name == "size":
            return len(vals[0]) if vals else 0
        if name == "strlen":
            return len(str(vals[0])) if vals else 0
        if name == "substr":
            return str(vals[0])[int(vals[1]) : int(vals[2])]
        if name == "triml":
            s, d = str(vals[0]), str(vals[1])
            idx = s.find(d)
            return s[idx + len(d) :] if idx >= 0 else s
        if name == "trimr":
            s, d = str(vals[0]), str(vals[1])
            idx = s.rfind(d)
            return s[:idx] if idx >= 0 else s
        if name == "split":
            # iRODS split() has strtok semantics: every character of the second argument is a
            # separator and empty tokens are dropped, so split("/z/home/g", "/") is [z, home, g].
            seps = str(vals[1])
            if not seps:
                return [str(vals[0])]
            return [t for t in re.split("[" + re.escape(seps) + "]", str(vals[0])) if t]
        if name == "str":
            v = vals[0]
            if isinstance(v, bool):
                return "true" if v else "false"
            return str(v)
        if name == "bool":
            return self._truthy(vals[0]) if vals else False
        if name == "int":
            return int(vals[0])
        if name == "double":
            return float(vals[0])
        if name == "datetime":
            return int(float(vals[0])) if vals else 0
        if name == "timestrf":
            ts = int(float(vals[0])) if vals else 0
            fmt = str(vals[1]) if len(vals) > 1 else "%Y-%m-%d.%H:%M:%S"
            return time.strftime(fmt, time.gmtime(ts))
        if name == "execCmdArg":
            return shlex.quote(str(vals[0])) if vals else ""
        if name == "writeLine":
            callback.writeLine(str(vals[0]), str(vals[1]) if len(vals) > 1 else "")
            return 0
        if name == "writeString":
            callback.writeString(str(vals[0]), str(vals[1]) if len(vals) > 1 else "")
            return 0

        # Direct IRL-to-IRL call (preserves return value for expression/block rules like uuGroupNameIsValid)
        if (
            self.has_rule(name)
            and name not in getattr(callback, "_py_rules", {})
            and not hasattr(type(callback), name)
        ):
            _, out_args, ret_val = self._call_rule_internal(name, list(vals), callback, rei)
            for a_node, new_val in zip(arg_nodes, out_args):
                if isinstance(a_node, tuple) and a_node[0] == "var":
                    env[a_node[1]] = new_val
            return ret_val if ret_val is not None else (out_args[0] if out_args else "")

        # Dispatch to callback (handles Python rules and microservices!)
        fn = getattr(callback, name, None)
        if fn is None:
            raise IRLFail(-1, f"unknown rule or microservice: {name}")
        ret = fn(*vals)
        if isinstance(ret, dict) and "arguments" in ret:
            out_args = ret["arguments"]
            for a_node, new_val in zip(arg_nodes, out_args):
                if isinstance(a_node, tuple) and a_node[0] == "var":
                    env[a_node[1]] = new_val
            if not ret.get("status", True):
                raise IRLFail(ret.get("code", -1))
            return out_args[0] if out_args else ""
        return ret
