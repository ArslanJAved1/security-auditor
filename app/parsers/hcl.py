"""python-hcl2's parser, extended to accept "=>" at the start of a line."""

import sys
from functools import lru_cache
from pathlib import Path

import hcl2.parser
from hcl2.postlexer import PostLexer
from lark import Lark, Tree

from app.config import ROOT

CACHE = ROOT / "data" / f"hcl-grammar-{sys.version_info[0]}.{sys.version_info[1]}.cache"


class _PostLexer(PostLexer):
    def process(self, stream):
        yield from super().process(self._drop_newlines_before_arrow(stream))

    @staticmethod
    def _drop_newlines_before_arrow(stream):
        # Working on tokens leaves strings and heredocs alone, and every token
        # keeps the line number it was read at.
        waiting = []
        for token in stream:
            if token.type == "NL_OR_COMMENT":
                waiting.append(token)
                continue
            if token.type != "FOR_OBJECT_ARROW":
                yield from waiting
            waiting = []
            yield token
        yield from waiting


@lru_cache
def _parser() -> Lark:
    return Lark.open(
        str(Path(hcl2.parser.__file__).parent / "hcl2.lark"),
        parser="lalr",
        propagate_positions=True,
        postlex=_PostLexer(),
        # Building the grammar takes most of a second, and each scan is a new
        # process. Holds only the grammar; rebuilt if missing or out of date.
        cache=str(CACHE) if CACHE.parent.is_dir() else False,
    )


def parse_hcl(text: str) -> Tree:
    return _parser().parse(text + "\n")  # the grammar needs a final newline
