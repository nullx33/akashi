"""
Whose session is it? (v0.15.0) Recorded sessions are compared by their
session check answers before the actor's request is sent: two recordings
of one account, or a swapped label, stop the check as inconclusive with
reason "wrong_account", never a false "confirmed". No network: a fake
sender stands in, every name is .test.
"""

import json

from akashi.app import case as case_mod
from akashi.app import graphql as gql
from akashi.proofs import access
from akashi.verdict import CONFIRMED, INCONCLUSIVE

F = access.Fetched
A, B = "x41ok+a@wearehackerone.test", "x41ok+b@wearehackerone.test"
NOTE = '{"id": 2, "owner": "%s", "text": "secret"}' % A


class Scope:
    def match(self, host):
        return type("M", (), {"allowed": True, "rule": "*.test"})()


def item(owner=A, actor=B, graphql_check=None):
    login = case_mod.Login(None, session="recorded", check="/api/account")
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      "/api/notes/2", owner, actor, login)
    if graphql_check is not None:
        import dataclasses
        c = dataclasses.replace(c, graphql_check=graphql_check)
    return {"id": "A1", "targets": {"case": c, "passwords": {
        owner: {"Authorization": "Bearer OWNER"}, actor: {"Cookie": "sid=ACTOR"}}}}


def run(responses, **kw):
    calls, queue = [], list(responses)

    def send(method, url, headers, body):
        calls.append(url.split(".test")[1])
        return queue.pop(0)
    return access.prove(item(**kw), scope=Scope(), send=send, sleep=lambda s: None), calls


def acct(email):
    return F(200, json.dumps({"data": {"email": email, "plan": "free"}}))


# --- the Corporate Tools mix-up: one account recorded under both labels ---

def test_one_account_recorded_twice_stops_before_the_actor_reads():
    v, calls = run([acct(A), F(200, NOTE), F(401, ""), acct(A)])
    assert v.status == INCONCLUSIVE and v.reason == access.WRONG_ACCOUNT
    assert f"saved as {B} is {A}'s" in v.headline and "nothing was proven" in v.headline
    assert calls == ["/api/account", "/api/notes/2", "/api/notes/2", "/api/account"]   # B never asked for the note


def test_swapped_labels_are_caught_from_the_owners_answer_too():
    v, _ = run([acct(B), F(200, NOTE), F(401, ""), acct(A)])
    assert v.status == INCONCLUSIVE and v.reason == access.WRONG_ACCOUNT


def test_identical_answers_naming_a_third_email_are_one_account():
    # Neither label's email shows (say the app shows a contact address), but
    # both sessions see the same profile: still one account
    same = acct("someone-else@corp.test")
    v, _ = run([same, F(200, NOTE), F(401, ""), same])
    assert v.status == INCONCLUSIVE and v.reason == access.WRONG_ACCOUNT
    assert "one account recorded twice" in v.headline


# --- what must keep working --------------------------------------------

def test_two_real_accounts_still_confirm():
    v, calls = run([acct(A), F(200, NOTE), F(401, ""), acct(B), F(200, NOTE)])
    assert v.status == CONFIRMED and calls[-1] == "/api/notes/2"


def test_answers_that_name_no_one_never_stop_a_check():
    # A bare {"ok": true} from both is identical but names no email: no conclusion
    v, _ = run([F(200, '{"ok": true}'), F(200, NOTE), F(401, ""), F(200, '{"ok": true}'), F(200, NOTE)])
    assert v.status == CONFIRMED


def test_an_answer_that_names_both_accounts_is_not_read_as_wrong():
    # B's account page lists A as a contact but names B too: B is B
    both = F(200, json.dumps({"email": B, "contacts": [A]}))
    v, _ = run([acct(A), F(200, NOTE), F(401, ""), both, F(200, NOTE)])
    assert v.status == CONFIRMED


def test_a_longer_email_containing_the_other_login_doesnt_count():
    # "x41ok+a@wearehackerone.test.example" is not A
    v, _ = run([acct(A), F(200, NOTE), F(401, ""), acct(A + ".example"), F(200, NOTE)])
    assert v.status == CONFIRMED


def test_the_answers_are_never_put_in_the_verdict():
    v, _ = run([F(200, '{"email": "%s", "token": "SECRET-T"}' % A), F(200, NOTE), F(401, ""),
                F(200, '{"email": "%s", "token": "SECRET-T"}' % A)])
    assert v.reason == access.WRONG_ACCOUNT
    text = json.dumps([v.headline, v.evidence, v.fix])
    assert "SECRET-T" not in text and "OWNER" not in text and "ACTOR" not in text


def test_the_graphql_viewer_answer_is_compared_the_same_way():
    viewer = gql.Request(operation="Me", query="query Me { me { email } }", variables={})

    def me(email):
        return F(200, json.dumps({"data": {"me": {"email": email}}}))
    v, calls = run([me(A), F(200, NOTE), F(401, ""), me(A)], graphql_check=viewer)
    assert v.status == INCONCLUSIVE and v.reason == access.WRONG_ACCOUNT


def test_the_check_itself():
    assert access.wrong_account(A, B, {A: acct(A).body, B: acct(B).body}) is None
    assert access.wrong_account(A, B, {A: acct(A).body}) is None             # actor not checked yet
    assert "is " + A + "'s" in access.wrong_account(A, B, {A: acct(A).body, B: acct(A).body})
