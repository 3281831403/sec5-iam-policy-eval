"""Evaluation of IAM style policy documents.

A policy is a version tag plus a list of statements.  Every statement carries an
effect, an action selector, a resource selector and an optional condition block.
The evaluator is fail closed: anything it cannot decide becomes a denial.
"""

from __future__ import annotations

import operator
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_VERSION_VALUES = ("2012-10-17", "2008-10-17")
_TOP_FIELDS = frozenset({"Version", "Statement", "Id"})
_STATEMENT_FIELDS = frozenset(
    {
        "Sid",
        "Effect",
        "Action",
        "NotAction",
        "Resource",
        "NotResource",
        "Condition",
        "Principal",
    }
)
_EFFECTS = ("Allow", "Deny")
_OPERATORS = frozenset(
    {
        "StringEquals",
        "StringNotEquals",
        "StringLike",
        "StringNotLike",
        "Bool",
        "NumericEquals",
        "NumericLessThan",
        "NumericLessThanEquals",
        "NumericGreaterThan",
        "NumericGreaterThanEquals",
        "Null",
    }
)
_NUMERIC = {
    "NumericEquals": operator.eq,
    "NumericLessThan": operator.lt,
    "NumericLessThanEquals": operator.le,
    "NumericGreaterThan": operator.gt,
    "NumericGreaterThanEquals": operator.ge,
}
_VARIABLE_RE = re.compile(r"\$\{([^}]+)\}")
_BOOL_VALUES = frozenset({"true", "false"})


def _reject(reason: str) -> Dict[str, Any]:
    return {"ok": False, "reason": reason}


def _deny(reason: str) -> Dict[str, Any]:
    """A denial carries only the decision and a reason code, never policy data."""
    return {"decision": "deny", "reason": reason}


def _paths(value: Any) -> Optional[List[str]]:
    """Normalise an action or resource selector into a list of patterns."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        items = []
        for entry in value:
            if not isinstance(entry, str):
                return None
            items.append(entry)
        return items
    return None


def _is_str_set(value: Any) -> bool:
    """A condition value must be a string or a non-empty list of strings."""
    if isinstance(value, str):
        return True
    return (
        isinstance(value, (list, tuple))
        and len(value) > 0
        and all(isinstance(entry, str) for entry in value)
    )


def parse_policy(doc: Any) -> Dict[str, Any]:
    """Validate a policy document and normalise its statements."""
    if not isinstance(doc, Mapping):
        return _reject("policy-type")
    for key in doc:
        if key not in _TOP_FIELDS:
            return _reject("unknown-field")
    version = doc.get("Version")
    if version not in _VERSION_VALUES:
        return _reject("version")
    statements = doc.get("Statement")
    if not isinstance(statements, (list, tuple)) or not statements:
        return _reject("statement-missing")
    normalised: List[Dict[str, Any]] = []
    seen_sids = set()
    for statement in statements:
        if not isinstance(statement, Mapping):
            return _reject("statement-type")
        for key in statement:
            if key not in _STATEMENT_FIELDS:
                return _reject("unknown-field")
        effect = statement.get("Effect")
        if effect not in _EFFECTS:
            return _reject("effect")
        sid = statement.get("Sid")
        if sid is not None:
            if not isinstance(sid, str) or not sid:
                return _reject("sid-type")
            if sid in seen_sids:
                return _reject("sid-duplicate")
            seen_sids.add(sid)
        actions = statement.get("Action")
        not_actions = statement.get("NotAction")
        if (actions is None) == (not_actions is None):
            return _reject("action-missing")
        resources = statement.get("Resource")
        not_resources = statement.get("NotResource")
        if (resources is None) == (not_resources is None):
            return _reject("resource-missing")
        parsed_actions = _paths(actions if actions is not None else not_actions)
        if parsed_actions is None or not parsed_actions:
            return _reject("action-type")
        parsed_resources = _paths(resources if resources is not None else not_resources)
        if parsed_resources is None or not parsed_resources:
            return _reject("resource-type")
        condition = statement.get("Condition", {})
        if condition is None:
            condition = {}
        if not isinstance(condition, Mapping):
            return _reject("condition-type")
        for operator_name, block in condition.items():
            # Operator names are case sensitive and must be supported verbatim.
            if not isinstance(operator_name, str) or operator_name not in _OPERATORS:
                return _reject("invalid-operator")
            if not isinstance(block, Mapping):
                return _reject("condition-type")
            for expected in block.values():
                if not _is_str_set(expected):
                    return _reject("condition-type")
        normalised.append(
            {
                "sid": sid,
                "effect": effect,
                "actions": parsed_actions if actions is not None else None,
                "not_actions": parsed_actions if not_actions is not None else None,
                "resources": parsed_resources if resources is not None else None,
                "not_resources": parsed_resources if not_resources is not None else None,
                "condition": dict(condition),
            }
        )
    return {"ok": True, "reason": "ok", "version": version, "statements": normalised}


def _glob_match(pattern: str, text: str) -> bool:
    """Match a whole string with ``*`` and ``?`` wildcards (case sensitive)."""
    pieces = []
    for character in pattern:
        if character == "*":
            pieces.append(".*")
        elif character == "?":
            pieces.append(".")
        else:
            pieces.append(re.escape(character))
    return re.match("^" + "".join(pieces) + "$", text) is not None


def _expand_variables(text: str, context: Mapping[str, Any]) -> Optional[str]:
    """Replace ``${key}`` references with context values.

    Returns ``None`` when a referenced key is absent from the context so the
    caller can fail the whole evaluation closed.
    """

    def replace(match: "re.Match[str]") -> str:
        key = match.group(1)
        if key not in context:
            raise KeyError(key)
        return str(context[key])

    try:
        return _VARIABLE_RE.sub(replace, text)
    except KeyError:
        return None


def _context_values(context: Mapping[str, Any], key: str) -> Optional[List[str]]:
    if key not in context:
        return None
    value = context[key]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]


def _check_operator(name: str, key: str, expected: Any, context: Mapping[str, Any]) -> str:
    if not _is_str_set(expected):
        return "condition-type"
    wanted: List[str] = []
    raw_items = expected if isinstance(expected, (list, tuple)) else [expected]
    for item in raw_items:
        expanded = _expand_variables(item, context)
        if expanded is None:
            return "missing-variable"
        wanted.append(expanded)
    present = _context_values(context, key)
    if name == "Null":
        # Only the Null operator reasons about key presence.
        if any(value.lower() not in _BOOL_VALUES for value in wanted):
            return "invalid-condition"
        want_absent = wanted[0].lower() == "true"
        if want_absent:
            return "ok" if present is None else "condition-failed"
        return "ok" if present is not None else "condition-failed"
    if present is None:
        # A missing ordinary condition key makes the condition unsatisfied.
        return "condition-failed"
    if name in ("StringEquals", "StringNotEquals"):
        hit = any(value == candidate for value in present for candidate in wanted)
        return "ok" if (hit if name == "StringEquals" else not hit) else "condition-failed"
    if name in ("StringLike", "StringNotLike"):
        hit = any(
            _glob_match(candidate, value) for value in present for candidate in wanted
        )
        return "ok" if (hit if name == "StringLike" else not hit) else "condition-failed"
    if name == "Bool":
        got = [value.lower() for value in present]
        accept = [value.lower() for value in wanted]
        return "ok" if any(value in accept for value in got) else "condition-failed"
    if name.startswith("Numeric"):
        try:
            actual = [float(value) for value in present]
            bounds = [float(value) for value in wanted]
        except (TypeError, ValueError):
            return "invalid-condition"
        compare = _NUMERIC[name]
        if any(compare(value, bound) for value in actual for bound in bounds):
            return "ok"
        return "condition-failed"
    return "invalid-operator"


def check_condition(cond: Any, ctx: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Evaluate a condition block; ``ok`` means the condition is satisfied."""
    context = dict(ctx or {})
    if not isinstance(cond, Mapping):
        return {"ok": False, "reason": "condition-type"}
    for name, block in cond.items():
        # Exact, case-sensitive operator spelling; unknown names fail closed.
        if not isinstance(name, str) or name not in _OPERATORS:
            return {"ok": False, "reason": "invalid-operator"}
        if not isinstance(block, Mapping):
            return {"ok": False, "reason": "condition-type"}
        for key, expected in block.items():
            verdict = _check_operator(name, str(key), expected, context)
            if verdict != "ok":
                return {"ok": False, "reason": verdict}
    return {"ok": True, "reason": "ok"}


def expand_action(action: Any) -> Dict[str, Any]:
    """Split an action into lowercased service and verb."""
    text = str(action).strip()
    if not text:
        raise ValueError("action must not be empty")
    lowered = text.lower()
    if ":" in lowered:
        service, _, verb = lowered.partition(":")
    else:
        service, verb = "*", lowered
    return {"service": service, "action": verb, "wildcard": "*" in verb or "?" in verb}


def _split_action(text: str) -> Tuple[Optional[str], str]:
    if ":" in text:
        service, _, verb = text.partition(":")
        return service, verb
    return None, text


def _action_matches(pattern: str, action: str) -> bool:
    """Match an action selector against a request action.

    Both sides are case insensitive.  A bare ``*`` matches any action; otherwise
    the service segment and verb segment are matched separately so wildcards can
    never cross the service boundary.
    """
    pat = str(pattern).strip().lower()
    act = str(action).strip().lower()
    if pat == "*":
        return True
    pat_service, pat_verb = _split_action(pat)
    act_service, act_verb = _split_action(act)
    if pat_service is not None:
        if act_service is None or not _glob_match(pat_service, act_service):
            return False
    return _glob_match(pat_verb, act_verb)


def _resource_matches(pattern: str, resource: str) -> bool:
    """Match the full ARN string (case sensitive); ``*`` spans any segment."""
    return _glob_match(pattern, resource)


def _statement_applies(
    statement: Mapping[str, Any],
    action: str,
    resource: str,
    context: Mapping[str, Any],
) -> Tuple[bool, Optional[str]]:
    if statement["actions"] is not None:
        if not any(_action_matches(pattern, action) for pattern in statement["actions"]):
            return False, None
    else:
        # NotAction: the statement applies to every action not listed.
        if any(_action_matches(pattern, action) for pattern in statement["not_actions"]):
            return False, None
    if statement["resources"] is not None:
        matched = False
        for pattern in statement["resources"]:
            expanded = _expand_variables(pattern, context)
            if expanded is None:
                return False, "missing-variable"
            if _resource_matches(expanded, resource):
                matched = True
                break
        if not matched:
            return False, None
    else:
        # NotResource: the statement applies to every resource not listed.
        for pattern in statement["not_resources"]:
            expanded = _expand_variables(pattern, context)
            if expanded is None:
                return False, "missing-variable"
            if _resource_matches(expanded, resource):
                return False, None
    condition = statement["condition"]
    if condition:
        verdict = check_condition(condition, context)
        if not verdict["ok"]:
            if verdict["reason"] == "condition-failed":
                return False, None
            return False, verdict["reason"]
    return True, None


def evaluate(
    request: Any,
    policies: Sequence[Any],
    ctx: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Decide one request against a list of policy documents."""
    context = dict(ctx or {})
    if not isinstance(request, Mapping):
        return _deny("invalid-request")
    action = request.get("action")
    resource = request.get("resource")
    if not isinstance(action, str) or not action:
        return _deny("invalid-request")
    if not isinstance(resource, str) or not resource:
        return _deny("invalid-request")
    any_allow = False
    for document in policies or ():
        policy = parse_policy(document)
        if not policy["ok"]:
            return _deny(policy["reason"])
        for statement in policy["statements"]:
            applies, problem = _statement_applies(statement, action, resource, context)
            if problem is not None:
                # Unresolvable policy data always fails closed.
                return _deny(problem)
            if not applies:
                continue
            if statement["effect"] == "Deny":
                # Any matching deny decides immediately, ahead of every allow.
                return _deny("explicit-deny")
            any_allow = True
    if any_allow:
        return {"decision": "allow", "reason": "explicit-allow"}
    return _deny("implicit-deny")


def batch_evaluate(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Evaluate several requests, each with its own policies and context."""
    results: List[Dict[str, Any]] = []
    for item in items or ():
        if not isinstance(item, Mapping):
            results.append(_deny("invalid-request"))
            continue
        results.append(
            evaluate(
                item.get("request"),
                item.get("policies") or (),
                item.get("ctx"),
            )
        )
    return results
