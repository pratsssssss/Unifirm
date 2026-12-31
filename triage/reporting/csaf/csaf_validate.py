"""Offline CSAF 2.0 schema validation (stdlib only).

Validates a generated advisory against the *official* OASIS CSAF 2.0 JSON
schema, vendored under ``csaf_schema/`` together with the three FIRST CVSS
schemas it references (v2.0/v3.0/v3.1). No network access and no third-party
package: a small JSON Schema evaluator implements exactly the keyword subset
these four schemas use.

Scope (verified against the vendored files with ``_SUPPORTED_KEYWORDS``):
  applicators : properties, items, oneOf, $ref ($defs / definitions)
  assertions  : type, enum, required, pattern, minimum, maximum, minItems,
                minLength, minProperties, maxProperties, uniqueItems,
                format (date-time, uri)
Keywords outside this set are treated as annotations (ignored). If a future
schema edit introduces an unsupported *assertion* keyword, :func:`load_registry`
raises so we never silently under-validate.

This is an independent re-implementation of JSON Schema evaluation, not the
official validator; for a real disclosure also run an established CSAF validator.
The CSAF 2.0 schema is Draft 2020-12; the CVSS schemas are Draft-07. Only the
shared keyword subset above is needed, so one evaluator covers both.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

_HERE = os.path.dirname(os.path.abspath(__file__))
_SCHEMA_DIR = os.path.join(_HERE, "csaf_schema")

# Referenced URI (as it appears in a $ref, without query/fragment) -> filename.
_FILES = {
    "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json": "csaf_json_schema.json",
    "https://www.first.org/cvss/cvss-v2.0.json": "cvss-v2.0.json",
    "https://www.first.org/cvss/cvss-v3.0.json": "cvss-v3.0.json",
    "https://www.first.org/cvss/cvss-v3.1.json": "cvss-v3.1.json",
}
CSAF_SCHEMA_URI = "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json"

# Keywords the evaluator understands. Anything else that is an assertion (could
# reject a document) must be added here deliberately; annotations are ignored.
_SUPPORTED_KEYWORDS = {
    # applicators / structure
    "properties", "items", "oneOf", "$ref", "$defs", "definitions",
    # assertions
    "type", "enum", "required", "pattern", "minimum", "maximum",
    "minItems", "minLength", "minProperties", "maxProperties", "uniqueItems",
    "format",
}
# Known annotation / identifier / dialect keywords that carry no assertion.
_ANNOTATIONS = {
    "$schema", "$id", "$anchor", "$comment", "id", "title", "description",
    "examples", "default", "deprecated", "readOnly", "writeOnly", "license",
}


class SchemaError(Exception):
    """The vendored schema uses a keyword this evaluator does not implement."""


def _norm(uri: str) -> str:
    return uri.split("#", 1)[0].split("?", 1)[0]


def load_registry() -> dict[str, Any]:
    """Load the vendored schemas and verify every keyword is supported."""
    registry: dict[str, Any] = {}
    for uri, fn in _FILES.items():
        with open(os.path.join(_SCHEMA_DIR, fn), "r", encoding="utf-8") as fh:
            registry[_norm(uri)] = json.load(fh)
    unknown = _collect_keywords(registry) - _SUPPORTED_KEYWORDS - _ANNOTATIONS
    if unknown:
        raise SchemaError(
            "vendored schema uses unsupported keyword(s): "
            + ", ".join(sorted(unknown))
            + " -- extend csaf_validate before trusting its result"
        )
    return registry


def _collect_keywords(registry: dict[str, Any]) -> set[str]:
    """Every object key used in a schema position across all vendored docs."""
    found: set[str] = set()

    def walk(node: Any, in_subschema_map: bool = False) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if in_subschema_map:
                    walk(v)  # keys here are names, values are schemas
                    continue
                found.add(k)
                if k in ("properties", "$defs", "definitions"):
                    if isinstance(v, dict):
                        walk(v, in_subschema_map=True)
                elif k == "required":
                    pass  # list of names, not schemas
                else:
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for doc in registry.values():
        walk(doc)
    return found


def _pointer(doc: Any, fragment: str) -> Any:
    """Resolve a JSON pointer fragment (``/a/b/0``) within ``doc``."""
    node = doc
    for raw in fragment.split("/"):
        if raw == "":
            continue
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, list):
            node = node[int(token)]
        else:
            node = node[token]
    return node


def _is_type(value: Any, t: str) -> bool:
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if t == "string":
        return isinstance(value, str)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "null":
        return value is None
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "integer":
        if isinstance(value, bool):
            return False
        if isinstance(value, int):
            return True
        return isinstance(value, float) and value.is_integer()
    return False


_DATE_TIME = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")


def _check_format(value: Any, fmt: str) -> str | None:
    if not isinstance(value, str):
        return None
    if fmt == "date-time" and not _DATE_TIME.match(value):
        return "is not a valid RFC 3339 date-time"
    if fmt == "uri" and not _URI.match(value):
        return "is not a valid URI (no scheme)"
    return None


class _Validator:
    def __init__(self, registry: dict[str, Any]) -> None:
        self.registry = registry

    def validate(self, instance: Any, schema: Any, base: Any,
                 path: str, errors: list[str]) -> None:
        if schema is True or schema == {}:
            return
        if schema is False:
            errors.append(f"{path}: no value is allowed here")
            return

        # $ref: follow it (sibling keywords, if any, are also applied).
        if "$ref" in schema:
            target, new_base = self._resolve(schema["$ref"], base)
            self.validate(instance, target, new_base, path, errors)

        t = schema.get("type")
        if t is not None:
            types = t if isinstance(t, list) else [t]
            if not any(_is_type(instance, tt) for tt in types):
                errors.append(f"{path}: expected type {'/'.join(types)}, "
                              f"got {_typename(instance)}")
                return  # further keywords assume the right type

        if "enum" in schema and not _in_enum(instance, schema["enum"]):
            errors.append(f"{path}: {instance!r} is not one of the allowed values")

        if "format" in schema:
            msg = _check_format(instance, schema["format"])
            if msg:
                errors.append(f"{path}: {instance!r} {msg}")

        if isinstance(instance, str):
            self._string(instance, schema, path, errors)
        if isinstance(instance, (int, float)) and not isinstance(instance, bool):
            self._number(instance, schema, path, errors)
        if isinstance(instance, list):
            self._array(instance, schema, base, path, errors)
        if isinstance(instance, dict):
            self._object(instance, schema, base, path, errors)

        if "oneOf" in schema:
            branch_errors: list[list[str]] = []
            for sub in schema["oneOf"]:
                trial: list[str] = []
                self.validate(instance, sub, base, path, trial)
                branch_errors.append(trial)
            matches = sum(1 for e in branch_errors if not e)
            if matches != 1:
                detail = ""
                if matches == 0:
                    closest = min(branch_errors, key=len)
                    if closest:
                        detail = " (closest branch: " + "; ".join(closest) + ")"
                errors.append(f"{path}: must match exactly one schema "
                              f"(matched {matches}){detail}")

    def _string(self, s: str, schema: dict, path: str, errors: list[str]) -> None:
        if "minLength" in schema and len(s) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength "
                          f"{schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], s) is None:
            errors.append(f"{path}: {s!r} does not match required pattern")

    def _number(self, n: float, schema: dict, path: str, errors: list[str]) -> None:
        if "minimum" in schema and n < schema["minimum"]:
            errors.append(f"{path}: {n} is less than minimum {schema['minimum']}")
        if "maximum" in schema and n > schema["maximum"]:
            errors.append(f"{path}: {n} is greater than maximum {schema['maximum']}")

    def _array(self, arr: list, schema: dict, base: Any,
               path: str, errors: list[str]) -> None:
        if "minItems" in schema and len(arr) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems {schema['minItems']}")
        if schema.get("uniqueItems") is True:
            seen: list[Any] = []
            for item in arr:
                if any(_equal(item, s) for s in seen):
                    errors.append(f"{path}: array items are not unique")
                    break
                seen.append(item)
        if "items" in schema:
            sub = schema["items"]
            for i, item in enumerate(arr):
                self.validate(item, sub, base, f"{path}/{i}", errors)

    def _object(self, obj: dict, schema: dict, base: Any,
                path: str, errors: list[str]) -> None:
        if "minProperties" in schema and len(obj) < schema["minProperties"]:
            errors.append(f"{path}: fewer than minProperties "
                          f"{schema['minProperties']}")
        if "maxProperties" in schema and len(obj) > schema["maxProperties"]:
            errors.append(f"{path}: more than maxProperties "
                          f"{schema['maxProperties']}")
        for name in schema.get("required", []):
            if name not in obj:
                errors.append(f"{path}: missing required property '{name}'")
        props = schema.get("properties", {})
        for name, sub in props.items():
            if name in obj:
                child = f"{path}/{name}" if path != "#" else f"#/{name}"
                self.validate(obj[name], sub, base, child, errors)
        # No additionalProperties:false anywhere in CSAF 2.0 -> extra keys allowed.

    def _resolve(self, ref: str, base: Any) -> tuple[Any, Any]:
        if ref.startswith("#"):
            return _pointer(base, ref[1:]), base
        url, _, frag = ref.partition("#")
        doc = self.registry.get(_norm(url))
        if doc is None:
            raise SchemaError(f"unresolved external $ref: {url}")
        target = _pointer(doc, frag) if frag else doc
        return target, doc


def _typename(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, str):
        return "string"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return type(v).__name__


def _equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return a == b


def _in_enum(value: Any, choices: list) -> bool:
    return any(_equal(value, c) for c in choices)


def validate_csaf(document: Any) -> list[str]:
    """Return a list of human-readable violations ([] means schema-valid)."""
    registry = load_registry()
    schema = registry[_norm(CSAF_SCHEMA_URI)]
    errors: list[str] = []
    _Validator(registry).validate(document, schema, schema, "#", errors)
    return errors


def is_valid(document: Any) -> bool:
    return not validate_csaf(document)
