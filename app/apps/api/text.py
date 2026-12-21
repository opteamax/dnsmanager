"""Text the database cannot hold, refused before anything acts on it.

A request is checked once, as a whole: some fields hold free-form objects,
which no schema looks into.
"""

from __future__ import annotations

from ninja.parser import Parser

from apps.records.fields import refuse_unstorable


def _checked(data):
    """``data`` as parsed from a request, unless some text in it cannot be stored."""
    waiting = [data]
    while waiting:
        value = waiting.pop()
        if isinstance(value, dict):
            waiting += value.keys()
            waiting += value.values()
        elif isinstance(value, list):
            waiting += value
        elif isinstance(value, str):
            refuse_unstorable(value)
    return data


class StorableParser(Parser):
    def parse_body(self, request):
        return _checked(super().parse_body(request))

    def parse_querydict(self, data, list_fields, request):
        return _checked(super().parse_querydict(data, list_fields, request))
