"""A small JSON Schema validator for the subset mi's tool schemas use.

The model is decoded against a grammar built from the same schema, so in the normal case
validation passes. This is the second check: Ollama's structured output, a truncated
generation or a backend bug must not reach a tool. Keywords outside the subset are
rejected when a schema is registered (`check_schema`), not silently ignored.
"""

from __future__ import annotations

import re
from typing import Any

SUPPORTED = {
    "type", "properties", "required", "additionalProperties", "enum", "const", "anyOf",
    "items", "minItems", "maxItems", "minLength", "maxLength", "pattern", "minimum",
    "maximum", "description", "title", "default",
}  # fmt: skip

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


class SchemaError(ValueError):
    pass


def check_schema(schema: dict[str, Any], path: str = "$") -> None:
    if not isinstance(schema, dict):
        raise SchemaError(f"{path}: schema must be an object")
    unknown = set(schema) - SUPPORTED
    if unknown:
        raise SchemaError(f"{path}: unsupported keyword(s) {sorted(unknown)}")
    for name, sub in schema.get("properties", {}).items():
        check_schema(sub, f"{path}.{name}")
    if isinstance(schema.get("additionalProperties"), dict):
        check_schema(schema["additionalProperties"], f"{path}.*")
    if "items" in schema:
        check_schema(schema["items"], f"{path}[]")
    for i, sub in enumerate(schema.get("anyOf", [])):
        check_schema(sub, f"{path}|{i}")


def _is_type(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, int | float) and not isinstance(value, bool)
    return isinstance(value, _TYPES[name]) and not (name != "boolean" and isinstance(value, bool))


def validate(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Return a list of human-readable errors; empty means valid."""
    errors: list[str] = []
    if "anyOf" in schema:
        branch_errors = [validate(value, sub, path) for sub in schema["anyOf"]]
        if not any(not e for e in branch_errors):
            errors.extend(_best_branch(value, schema["anyOf"], branch_errors, path))
            return errors
    if "const" in schema and value != schema["const"]:
        return [f"{path}: must be {schema['const']!r}"]
    if "enum" in schema and value not in schema["enum"]:
        return [f"{path}: must be one of {schema['enum']}"]
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(value, t) for t in types):
            return [f"{path}: expected {'/'.join(types)}"]
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: does not match {schema['pattern']}")
    if isinstance(value, int | float) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: above {schema['maximum']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, item in enumerate(value):
                errors.extend(validate(item, schema["items"], f"{path}[{i}]"))
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                errors.append(f"{path}: missing required field {name!r}")
        extra = schema.get("additionalProperties", True)
        for name, item in value.items():
            if name in props:
                errors.extend(validate(item, props[name], f"{path}.{name}"))
            elif extra is False:
                errors.append(f"{path}: unexpected field {name!r}")
            elif isinstance(extra, dict):
                errors.extend(validate(item, extra, f"{path}.{name}"))
    return errors


def _best_branch(value, branches, branch_errors, path) -> list[str]:
    """For tool-call unions, report errors from the branch whose `action` matched."""
    if isinstance(value, dict) and "action" in value:
        for sub, errs in zip(branches, branch_errors, strict=True):
            const = sub.get("properties", {}).get("action", {}).get("const")
            if const == value["action"]:
                return errs
        actions = [b.get("properties", {}).get("action", {}).get("const") for b in branches]
        return [f"{path}.action: must be one of {[a for a in actions if a]}"]
    return [f"{path}: does not match any allowed shape"]
