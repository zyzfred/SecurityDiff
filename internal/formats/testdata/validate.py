"""Offline checks for exported examples. No report or schema is uploaded."""

import hashlib
import json
from pathlib import Path
import sys

from jsonschema import FormatChecker, validators


def validator(name, expected):
    data = (Path(sys.argv[1]) / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"unexpected official schema checksum for {name}")
    schema = json.loads(data)
    cls = validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema, format_checker=FormatChecker())


if len(sys.argv) < 2:
    raise SystemExit("validate.py SCHEMA_DIR [REPORT ...]")
if not {"uri-reference", "uri", "date-time"} <= FormatChecker().checkers.keys():
    raise SystemExit("install the date-time and URI validators described in docs/formats.md")

sarif = validator(
    "sarif-schema-2.1.0.json",
    "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e",
)
spdx = validator(
    "spdx-schema-2.3.json",
    "4126dc29f15e92feec92e9622f4939131ad58b125d6f578aa93e980a6e6f3212",
)

docs = (json.loads(Path(p).read_bytes()) for p in sys.argv[2:]) if sys.argv[2:] else json.load(sys.stdin)
for i, doc in enumerate(docs, 1):
    if doc.get("version") == "2.1.0":
        checker = sarif
    elif doc.get("spdxVersion") == "SPDX-2.3":
        checker = spdx
    else:
        raise SystemExit(f"unrecognized format for report {i}")
    for e in checker.iter_errors(doc):
        # Never echo data from the report, even on validation failure.
        raise SystemExit(f"report {i} failed schema path {list(e.schema_path)}")
    print(f"report {i} · {type(checker).__name__} OK")
