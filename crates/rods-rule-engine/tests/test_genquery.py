"""Unit tests for genquery.py (the PREP genquery module backed by rods-ctrl)."""
import unittest

from . import _path  # noqa: F401
import genquery
from genquery import AS_DICT, AS_LIST, AS_TUPLE, Option, Parser, Query


class FakeCallback:
    """Records genquery calls and answers with canned rows."""

    def __init__(self, rows=None, total=None):
        self.rows = rows if rows is not None else []
        self.total = len(self.rows) if total is None else total
        self.gq1_calls = []
        self.gq2_calls = []

    def _exec_genquery1(self, **kwargs):
        self.gq1_calls.append(kwargs)
        return [list(r) for r in self.rows], self.total

    def _exec_genquery2(self, query, limit=None):
        self.gq2_calls.append((query, limit))
        return [list(r) for r in self.rows]


class SelectColumnTest(unittest.TestCase):
    def test_plain_column(self):
        self.assertEqual(genquery._parse_select_col(" COLL_NAME "), ("COLL_NAME", 0))

    def test_aggregates(self):
        cases = {"COUNT(DATA_ID)": 6, "SUM(DATA_SIZE)": 4, "MIN(DATA_SIZE)": 2, "MAX(DATA_SIZE)": 3,
                 "AVG(DATA_SIZE)": 5}
        for spec, flag in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(genquery._parse_select_col(spec), (spec[spec.index("(") + 1:-1], flag))

    def test_order_wrappers(self):
        self.assertEqual(genquery._parse_select_col("ORDER(COLL_NAME)"), ("COLL_NAME", 0x400))
        self.assertEqual(genquery._parse_select_col("order_asc(COLL_NAME)"), ("COLL_NAME", 0x400))
        self.assertEqual(genquery._parse_select_col("ORDER_DESC(DATA_SIZE)"), ("DATA_SIZE", 0x800))

    def test_nested_functions_combine(self):
        self.assertEqual(genquery._parse_select_col("ORDER_DESC(COUNT(DATA_ID))"), ("DATA_ID", 0x800 | 6))

    def test_unknown_function_is_left_alone(self):
        self.assertEqual(genquery._parse_select_col("LOWER(COLL_NAME)"), ("LOWER(COLL_NAME)", 0))


class ConditionTest(unittest.TestCase):
    def test_split_on_top_level_and(self):
        self.assertEqual(
            genquery._split_top_level_and("COLL_NAME = '/z/home' AND DATA_NAME like 'a%'"),
            ["COLL_NAME = '/z/home'", "DATA_NAME like 'a%'"],
        )

    def test_and_inside_quotes_is_not_a_separator(self):
        self.assertEqual(
            genquery._split_top_level_and("META_DATA_ATTR_VALUE = 'salt AND pepper' AND DATA_NAME = 'x'"),
            ["META_DATA_ATTR_VALUE = 'salt AND pepper'", "DATA_NAME = 'x'"],
        )

    def test_and_inside_parentheses_is_not_a_separator(self):
        self.assertEqual(
            genquery._split_top_level_and("COLL_NAME in ('a' , (b AND c)) and DATA_NAME = 'x'"),
            ["COLL_NAME in ('a' , (b AND c))", "DATA_NAME = 'x'"],
        )

    def test_parse_conditions(self):
        self.assertEqual(
            genquery._parse_conditions("COLL_NAME = '/z' AND (DATA_NAME like '%.txt')"),
            [("COLL_NAME", "= '/z'"), ("DATA_NAME", "like '%.txt'")],
        )

    def test_empty_conditions(self):
        self.assertEqual(genquery._parse_conditions(""), [])
        self.assertEqual(genquery._parse_conditions("   "), [])

    def test_render_plain_and_none(self):
        self.assertEqual(genquery._render_conditions(None), "")
        self.assertEqual(genquery._render_conditions("A = 'b'"), "A = 'b'")

    def test_render_template_escapes_quotes(self):
        class Interp:
            def __init__(self, value):
                self.value = value

        class Template:
            strings = ("COLL_NAME = '", "' AND DATA_NAME = '", "'")
            interpolations = (Interp("/z/home/o'brien"), Interp("x"))

        self.assertEqual(
            genquery._render_conditions(Template()),
            "COLL_NAME = '/z/home/o''brien' AND DATA_NAME = 'x'",
        )


class QueryTest(unittest.TestCase):
    def test_genquery1_request(self):
        cb = FakeCallback(rows=[["/z/a", "1"]])
        q = Query(cb, "COLL_NAME, COUNT(DATA_ID)", "COLL_NAME like '/z/%'", offset=5, limit=20)
        list(q)
        self.assertEqual(cb.gq1_calls, [{
            "selects": [["COLL_NAME", 0], ["DATA_ID", 6]],
            "conditions": [["COLL_NAME", "like '/z/%'"]],
            "max_rows": 20,
            "row_offset": 5,
            "options": 0,
        }])

    def test_default_row_limit(self):
        cb = FakeCallback()
        list(Query(cb, ["DATA_NAME"]))
        self.assertEqual(cb.gq1_calls[0]["max_rows"], 10000)

    def test_case_insensitive_sets_option(self):
        cb = FakeCallback()
        list(Query(cb, "DATA_NAME", "DATA_NAME = 'X'", case_sensitive=False))
        self.assertTrue(cb.gq1_calls[0]["options"] & Option.UPPER_CASE_WHERE)

    def test_output_formats(self):
        rows = [["/z/a", "f1"], ["/z/b", "f2"]]
        self.assertEqual(list(Query(FakeCallback(rows), "COLL_NAME, DATA_NAME")), [("/z/a", "f1"), ("/z/b", "f2")])
        self.assertEqual(list(Query(FakeCallback(rows), "COLL_NAME, DATA_NAME", output=AS_LIST)),
                         [["/z/a", "f1"], ["/z/b", "f2"]])
        self.assertEqual(list(Query(FakeCallback(rows), "COLL_NAME, ORDER(DATA_NAME)", output=AS_DICT)),
                         [{"COLL_NAME": "/z/a", "DATA_NAME": "f1"}, {"COLL_NAME": "/z/b", "DATA_NAME": "f2"}])

    def test_single_column_tuple_is_a_scalar(self):
        self.assertEqual(list(Query(FakeCallback([["a"], ["b"]]), "DATA_NAME", output=AS_TUPLE)), ["a", "b"])

    def test_rows_are_fetched_once(self):
        cb = FakeCallback([["a"]])
        q = Query(cb, "DATA_NAME")
        list(q)
        list(q)
        self.assertEqual(len(cb.gq1_calls), 1)

    def test_first_limits_to_one_row_and_restores_limit(self):
        cb = FakeCallback([["a"], ["b"]])
        q = Query(cb, "DATA_NAME")
        self.assertEqual(q.first(), "a")
        self.assertEqual(cb.gq1_calls[0]["max_rows"], 1)
        self.assertIsNone(q._limit)

    def test_first_of_empty_result(self):
        self.assertIsNone(Query(FakeCallback([]), "DATA_NAME").first())

    def test_total_rows_asks_for_the_count(self):
        cb = FakeCallback([["a"]], total=42)
        self.assertEqual(Query(cb, "DATA_NAME").total_rows(), 42)
        self.assertTrue(cb.gq1_calls[-1]["options"] & Option.RETURN_TOTAL_ROW_COUNT)

    def test_context_object_is_unwrapped(self):
        cb = FakeCallback([["a"]])

        class Context:
            callback = cb

        self.assertEqual(list(Query(Context(), "DATA_NAME")), ["a"])

    def test_genquery2_sql(self):
        cb = FakeCallback([["a", "b"]])
        q = Query(cb, ["COLL_NAME", "DATA_NAME"], "DATA_NAME like '%x'", parser=Parser.GENQUERY2,
                  order_by="DATA_NAME", limit=10, offset=3)
        self.assertEqual(list(q), [("a", "b")])
        self.assertEqual(cb.gq2_calls, [(
            "SELECT COLL_NAME, DATA_NAME WHERE DATA_NAME like '%x' ORDER BY DATA_NAME LIMIT 10 OFFSET 3", 10)])

    def test_genquery2_without_conditions(self):
        cb = FakeCallback([])
        list(Query(cb, "COLL_NAME", parser=Parser.GENQUERY2))
        self.assertEqual(cb.gq2_calls, [("SELECT COLL_NAME", None)])

    def test_row_iterator(self):
        cb = FakeCallback([["a", "b"]])
        self.assertEqual(list(genquery.row_iterator("X, Y", "X = '1'", AS_LIST, cb)), [["a", "b"]])


if __name__ == "__main__":
    unittest.main()
