"""Mojo identifier mapping (spec/52 §5.3, spec/23).

Two different problems, two functions:

- **A clash with a generated member.** A field `copy` beside `Copyable.copy()`, a field `pos` beside
  the accessor's own `pos`, a union variant `tag` beside `tag()`. No quoting helps, so the name gets a
  trailing underscore EVERYWHERE it is used (`copy_()`, `set_copy_`): `member` for fields and enum
  cases, `variant` / `labelled` for union variants.
- **A keyword.** Mojo takes any word after `def` and after a dot (`def match(self)`, `x.match()`), so
  only a BARE position needs backticks: a `var` / `comptime` declaration, a parameter, a call
  keyword, a read of a parameter. That is `ident`. Composed names (`set_match`) need nothing.

An argument-convention word (`mut`, `out`, …) is still read as the convention inside backticks, so a
parameter of that name must have its convention written out: `param`.
"""
from __future__ import annotations

from dagr.codegen.shared import _snake

#: Words Mojo 1.3 refuses as a bare identifier (probed one by one, 2026-12-22), and the convention
#: words. A schema field reaches this in snake_case; a union label keeps its own spelling.
MOJO_KEYWORDS = frozenset("""
and as assert async await break case class comptime continue def del elif else enum except finally fn
for from global if import in is lambda match nonlocal not or origin_of pass raise ref return self Self
struct trait try type_of union var while with yield True False None
""".split())
MOJO_CONVENTIONS = frozenset({"mut", "out", "imm", "read", "deinit"})

#: Members of a generated struct that a field getter or an enum case would redefine: the accessor's
#: own fields (`buf`, `pos`) and type parameter (`o`), the synthesized `Copyable.copy`, `write_to`, `equals`, and `self`.
FIELD_MEMBERS = frozenset({"buf", "pos", "o", "copy", "write_to", "equals", "self"})
#: The enum wrapper's own members beside those it shares with `FIELD_MEMBERS`.
CASE_MEMBERS = frozenset({"raw", "from_raw", "copy", "write_to"})
#: Members of the union views, of their array elements, of the arena union handle and value.
VARIANT_MEMBERS = frozenset({"tag", "value", "buf", "o", "vp", "sp", "es", "base", "copy", "write_to", "equals", "self"})


def member(name: str) -> str:
    """A schema field's Mojo name."""
    s = _snake(name)
    return s + "_" if s in FIELD_MEMBERS else s


def case(name: str) -> str:
    """An enum case's constant."""
    s = _snake(name)
    return s + "_" if s in CASE_MEMBERS else s


def overlay_member(name: str) -> str:
    """A field's accessor on a SharedBuffer overlay, whose own members are the region pointer, the
    node's offset in it and the `wrap` constructor."""
    m = member(name)
    return m + "_" if m in ("ptr", "base", "wrap") else m


def variant(label: str) -> str:
    """A union variant's accessor: the label as spelled in the schema."""
    return label + "_" if label in VARIANT_MEMBERS else label


def cursor_member(name: str) -> str:
    """A field's getter on a path-query cursor, which also owns `ok` (the path so far exists)."""
    m = member(name)
    return m + "_" if m == "ok" else m


def cursor_labelled(union) -> list:
    """`labelled`, for the path-query union views."""
    return [(l + "_" if l == "ok" else l, vt) for l, vt in labelled(union)]


def labelled(union) -> list:
    """`union.types` with every label as Mojo spells it."""
    return [(variant(label), vt) for label, vt in union.types]


def ident(mapped: str) -> str:
    """An already mapped name in a bare position."""
    return f"`{mapped}`" if mapped in MOJO_KEYWORDS or mapped in MOJO_CONVENTIONS else mapped


def param(mapped: str) -> str:
    """An already mapped name as a parameter that has no convention written before it."""
    return f"imm `{mapped}`" if mapped in MOJO_CONVENTIONS else ident(mapped)
