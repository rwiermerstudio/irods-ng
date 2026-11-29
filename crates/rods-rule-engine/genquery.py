"""Clean-room genquery module for iRODS PREP backed by rods-ctrl /v1/internal/genquery1 and /v1/query."""
from __future__ import annotations

import re
from enum import Enum
from typing import Any, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

AS_DICT = 0
AS_LIST = 1
AS_TUPLE = 2


class Option:
    NO_DISTINCT = 0x1
    RETURN_TOTAL_ROW_COUNT = 0x20
    AUTO_CLOSE = 0x10
    UPPER_CASE_WHERE = 0x200


class Parser(Enum):
    GENQUERY1 = 1
    GENQUERY2 = 2


# Select flag bitmasks matching crates/rods-ctrl/src/genquery1.rs
_SELECT_MIN = 2
_SELECT_MAX = 3
_SELECT_SUM = 4
_SELECT_AVG = 5
_SELECT_COUNT = 6
_ORDER_BY = 0x400
_ORDER_BY_DESC = 0x800


def _parse_select_col(spec: str) -> Tuple[str, int]:
    s = spec.strip()
    flags = 0
    # Unwrap nested functions like ORDER(COLL_NAME), ORDER_DESC(DATA_SIZE), COUNT(DATA_ID), SUM(DATA_SIZE)
    while True:
        m = re.match(r"^([A-Za-z_]+)\s*\((.+)\)$", s)
        if not m:
            break
        fn = m.group(1).upper()
        inner = m.group(2).strip()
        if fn in ("ORDER", "ORDER_ASC"):
            flags |= _ORDER_BY
        elif fn == "ORDER_DESC":
            flags |= _ORDER_BY_DESC
        elif fn == "COUNT":
            flags |= _SELECT_COUNT
        elif fn == "SUM":
            flags |= _SELECT_SUM
        elif fn == "MIN":
            flags |= _SELECT_MIN
        elif fn == "MAX":
            flags |= _SELECT_MAX
        elif fn == "AVG":
            flags |= _SELECT_AVG
        else:
            break
        s = inner
    return (s, flags)


def _split_top_level_and(cond_str: str) -> List[str]:
    """Split a GenQuery1 condition string on top-level AND (ignoring quoted strings)."""
    parts: List[str] = []
    buf: List[str] = []
    in_sq = False
    depth = 0
    i = 0
    n = len(cond_str)
    while i < n:
        ch = cond_str[i]
        if ch == "'":
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if not in_sq:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif depth == 0 and cond_str[i : i + 5].upper() in (" AND ", "\tAND ", " AND\t", "\nAND ", " AND\n"):
                parts.append("".join(buf).strip())
                buf = []
                i += 5
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_conditions(conditions: str) -> List[Tuple[str, str]]:
    if not conditions or not conditions.strip():
        return []
    out: List[Tuple[str, str]] = []
    for clause in _split_top_level_and(conditions.strip()):
        c = clause.strip()
        if not c:
            continue
        # Strip outer parens if wrapping a single predicate
        if c.startswith("(") and c.endswith(")"):
            inner = c[1:-1].strip()
            if "'" not in inner[:1]:
                c = inner
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$", c, re.DOTALL)
        if m:
            out.append((m.group(1), m.group(2).strip()))
    return out


def _render_conditions(conditions: Any) -> str:
    if conditions is None:
        return ""
    if isinstance(conditions, str):
        return conditions
    # PEP 750 tstrings_backport.Template support (used by stock Yoda 2.1+)
    if hasattr(conditions, "strings") and hasattr(conditions, "interpolations"):
        parts: List[str] = []
        strings = conditions.strings
        interps = conditions.interpolations
        for i, s in enumerate(strings):
            parts.append(s)
            if i < len(interps):
                val = str(interps[i].value).replace("'", "''")
                parts.append(val)
        return "".join(parts)
    return str(conditions)


class Query:
    def __init__(
        self,
        callback: Any,
        columns: Union[str, Sequence[str]],
        conditions: Any = "",
        output: int = AS_TUPLE,
        offset: int = 0,
        limit: Optional[int] = None,
        case_sensitive: bool = True,
        options: int = 0,
        parser: Parser = Parser.GENQUERY1,
        order_by: Optional[str] = None,
    ) -> None:
        self._callback = callback
        # GenQuery2 only (iRODS genquery.py): appended as ORDER BY.
        self._order_by = order_by
        if isinstance(columns, str):
            raw_cols = [c.strip() for c in columns.split(",") if c.strip()]
        else:
            raw_cols = [str(c).strip() for c in columns if str(c).strip()]
        self._raw_cols = raw_cols
        self._selects = [_parse_select_col(c) for c in raw_cols]
        self._col_names = [name for name, _ in self._selects]
        self._conditions_str = _render_conditions(conditions)
        self._output = output
        self._offset = offset or 0
        self._limit = limit
        self._case_sensitive = case_sensitive
        self._options = options
        if not case_sensitive:
            self._options |= Option.UPPER_CASE_WHERE
        self._parser = parser
        self._rows_cache: Optional[List[List[str]]] = None
        self._total_rows_cache: Optional[int] = None

    def _get_cb(self) -> Any:
        # Unwrap util.rule.Context if passed instead of raw callback
        return getattr(self._callback, "callback", self._callback)

    def _execute(self, extra_options: int = 0) -> Tuple[List[List[str]], int]:
        cb = self._get_cb()
        if self._parser == Parser.GENQUERY2:
            cols_sql = ", ".join(self._raw_cols)
            q = f"SELECT {cols_sql}"
            if self._conditions_str.strip():
                q += f" WHERE {self._conditions_str}"
            if self._order_by:
                q += f" ORDER BY {self._order_by}"
            if self._limit is not None:
                q += f" LIMIT {int(self._limit)}"
            if self._offset:
                q += f" OFFSET {int(self._offset)}"
            rows = cb._exec_genquery2(q, limit=self._limit)
            return rows, len(rows)

        conds = _parse_conditions(self._conditions_str)
        max_rows = self._limit if self._limit is not None else 10000
        rows, total = cb._exec_genquery1(
            selects=[[name, flags] for name, flags in self._selects],
            conditions=[[col, expr] for col, expr in conds],
            max_rows=max_rows,
            row_offset=self._offset,
            options=self._options | extra_options,
        )
        return rows, total

    def _format_row(self, row: List[str]) -> Any:
        if self._output == AS_DICT:
            return dict(zip(self._col_names, row))
        if self._output == AS_LIST:
            return list(row)
        # AS_TUPLE (default in iRODS genquery.py): single column returns scalar string, multi returns tuple
        if len(row) == 1:
            return row[0]
        return tuple(row)

    def __iter__(self) -> Iterator[Any]:
        if self._rows_cache is None:
            rows, total = self._execute()
            self._rows_cache = rows
            self._total_rows_cache = total
        for r in self._rows_cache:
            yield self._format_row(r)

    def first(self) -> Any:
        old_limit = self._limit
        if self._limit is None:
            self._limit = 1
        try:
            for item in self:
                return item
            return None
        finally:
            self._limit = old_limit

    def total_rows(self) -> int:
        if self._total_rows_cache is None or not (self._options & Option.RETURN_TOTAL_ROW_COUNT):
            _, total = self._execute(extra_options=Option.RETURN_TOTAL_ROW_COUNT)
            self._total_rows_cache = total
        return self._total_rows_cache


def row_iterator(
    columns: Union[str, Sequence[str]],
    conditions: str,
    output: int,
    callback: Any,
    case_sensitive: bool = True,
) -> Iterator[Any]:
    return iter(
        Query(
            callback=callback,
            columns=columns,
            conditions=conditions,
            output=output,
            case_sensitive=case_sensitive,
        )
    )
