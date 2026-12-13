"""Bound exact input numbers and encode Decimal as a JSON number."""

import json
from decimal import Decimal

MAX_DIGITS = 100
MAX_EXPONENT = 512
SCALAR = json.JSONEncoder(ensure_ascii=False, allow_nan=False)


def integer(text):
    if len(text.lstrip("-")) > MAX_DIGITS:
        raise ValueError("JSON integer precision limit exceeded")
    return int(text)


def decimal(text):
    # json.loads has already checked the grammar. Bound work before conversion.
    if len(text) > 128:
        raise ValueError("JSON number length limit exceeded")
    exponent = text.lower().partition("e")[2]
    if exponent and abs(int(exponent)) > MAX_EXPONENT:
        raise ValueError("JSON exponent limit exceeded")
    value = Decimal(text)
    if len(value.as_tuple().digits) > MAX_DIGITS:
        raise ValueError("JSON decimal precision limit exceeded")
    if abs(value.adjusted()) > MAX_EXPONENT:
        raise ValueError("JSON magnitude limit exceeded")
    return value


def encode(value):
    """Stream compact sorted JSON without converting exact numbers to float."""
    if value is None:
        yield "null"
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("non-finite JSON number")
        yield str(value)
    elif isinstance(value, dict):
        yield "{"
        for index, key in enumerate(sorted(value)):
            if index:
                yield ","
            yield SCALAR.encode(key)
            yield ":"
            yield from encode(value[key])
        yield "}"
    elif isinstance(value, (list, tuple)):
        yield "["
        for index, item in enumerate(value):
            if index:
                yield ","
            yield from encode(item)
        yield "]"
    else:
        yield SCALAR.encode(value)
