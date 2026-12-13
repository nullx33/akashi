"""
An empty answer is a refusal (v0.15.1): when the actor gets a 200 whose
"data" is empty ([], {} or null) while the owner got the object, nothing
came back, which is how a JSON:API list answers a filter for an object the
account can't see. RULED_OUT with reason "empty", never "unexpected".
No network.
"""

import json

import pytest

from akashi.app import case as case_mod
from akashi.proofs import access
from akashi.verdict import CONFIRMED, INCONCLUSIVE, RULED_OUT

F = access.Fetched
A, B = "alice", "bob"
MINE = json.dumps({"data": [{"id": "p1", "type": "person", "attributes": {"owner": A}}]})


class Scope:
    def match(self, host):
        return type("M", (), {"allowed": True, "rule": "*.test"})()


def run(b_answer, owner_answer=MINE):
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      "/api/v1/person.jsonapi?filter[id]=p1", A, B,
                      case_mod.Login(None, session="recorded", check="/api/v1/account"))
    item = {"id": "A1", "targets": {"case": c, "passwords": {A: {"Authorization": "Bearer A"},
                                                             B: {"Authorization": "Bearer B"}}}}
    answers = [F(200, '{"user": "alice"}'), F(200, owner_answer), F(401, ""), F(200, '{"user": "bob"}'), b_answer]
    return access.prove(item, scope=Scope(), send=lambda *a: answers.pop(0), sleep=lambda s: None)


@pytest.mark.parametrize("empty", ['{"data": []}', '{"data": null}', '{"data": {}}',
                                   '{"data": [], "meta": {"count": 0}}'])
def test_an_empty_answer_for_the_actor_is_ruled_out(empty):
    v = run(F(200, empty))
    assert v.status == RULED_OUT and v.reason == access.EMPTY
    assert "empty answer" in v.headline


def test_the_owners_object_still_confirms():
    assert run(F(200, MINE)).status == CONFIRMED


@pytest.mark.parametrize("not_empty", ['{"items": []}', "[]", "<html>ok</html>", '{"data": [{"id": "x"}]}'])
def test_anything_else_isnt_called_empty(not_empty):
    assert run(F(200, not_empty)).reason != access.EMPTY


def test_an_empty_owner_baseline_is_no_baseline_never_a_match():
    # A filter spelling the app doesn't know can answer {"data": []} to everyone:
    # A and B then get identical answers, which must never read as "B got A's object"
    v = run(F(200, '{"data": []}'), owner_answer='{"data": []}')
    assert v.status == INCONCLUSIVE and "did not get the resource" in v.headline


def test_the_actor_request_isnt_even_sent_after_an_empty_baseline():
    sent = []
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      "/api/v1/person.jsonapi?ids=p1", A, B,
                      case_mod.Login(None, session="recorded", check="/api/v1/account"))
    item = {"id": "A1", "targets": {"case": c, "passwords": {A: {"Authorization": "Bearer A"},
                                                             B: {"Authorization": "Bearer B"}}}}
    answers = [F(200, '{"user": "alice"}'), F(200, '{"data": []}')]

    def send(method, url, headers, body):
        sent.append(url)
        return answers.pop(0)
    access.prove(item, scope=Scope(), send=send, sleep=lambda s: None)
    assert len(sent) == 2
