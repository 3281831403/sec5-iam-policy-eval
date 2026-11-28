"""Public smoke tests for IAM policy evaluation."""

from __future__ import annotations

from iameval import batch_evaluate, evaluate

OBJECT = "arn:aws:s3:::reports/q1.csv"


def _policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _statement(effect, action="s3:GetObject", resource=OBJECT, **extra):
    statement = {"Effect": effect, "Action": action, "Resource": resource}
    statement.update(extra)
    return statement


def test_explicit_deny_wins_over_allow():
    policy = _policy(_statement("Allow"), _statement("Deny"))
    assert evaluate({"action": "s3:GetObject", "resource": OBJECT}, [policy]) == {
        "decision": "deny",
        "reason": "explicit-deny",
    }


def test_action_wildcards_stay_inside_their_service():
    policy = _policy(_statement("Allow", action="s3:Get*", resource="*"))
    assert evaluate({"action": "iam:CreateUser", "resource": OBJECT}, [policy]) == {
        "decision": "deny",
        "reason": "implicit-deny",
    }
    assert evaluate({"action": "s3:GetObject", "resource": OBJECT}, [policy]) == {
        "decision": "allow",
        "reason": "explicit-allow",
    }


def test_not_action_excludes_only_the_listed_actions():
    policy = _policy({"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"})
    assert evaluate({"action": "s3:GetObject", "resource": OBJECT}, [policy]) == {
        "decision": "deny",
        "reason": "implicit-deny",
    }
    assert evaluate({"action": "iam:CreateUser", "resource": OBJECT}, [policy]) == {
        "decision": "deny",
        "reason": "explicit-deny",
    }


def test_condition_operator_names_are_exact():
    policy = _policy(
        _statement("Allow", **{"Condition": {"stringequals": {"s3:prefix": "q1/"}}})
    )
    assert evaluate(
        {"action": "s3:GetObject", "resource": OBJECT}, [policy], {"s3:prefix": "q1/"}
    ) == {"decision": "deny", "reason": "invalid-operator"}


def test_batch_items_keep_their_own_context():
    policy = _policy(
        _statement("Allow", **{"Condition": {"StringEquals": {"s3:prefix": "q1/"}}})
    )
    request = {"action": "s3:GetObject", "resource": OBJECT}
    items = [
        {"request": request, "policies": [policy], "ctx": {"s3:prefix": "q1/"}},
        {"request": request, "policies": [policy], "ctx": {"s3:prefix": "q2/"}},
    ]
    assert batch_evaluate(items) == [
        {"decision": "allow", "reason": "explicit-allow"},
        {"decision": "deny", "reason": "implicit-deny"},
    ]