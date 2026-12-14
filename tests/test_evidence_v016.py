"""
v0.16.0, from the Corporate Tools run of 2026-12-13: three checks all came
back "unexpected result (status 200)" and the verdicts said nothing about
what B got, so it took a browser to find out. Every answer the app gave
carried a "timestamp" that changes each second, so identical answers
looked different; one check asked for A's person and got B's own; one got
{"service": null} for both. This file covers what changed:

- a summary line for each answer (names and counts, never values)
- per-request fields left out when answers are compared
- "not_returned": B's whole answer holds neither A's id nor A's marks
- "no_baseline": the owner's own answer has nothing in it

Planted data is made up; no network.
"""

import json

import pytest

from akashi.app import case as case_mod
from akashi.proofs import access
from akashi.verdict import CONFIRMED, INCONCLUSIVE, RULED_OUT

F = access.Fetched
A, B = "owner@41xlab.test", "actor@41xlab.test"
A_ID, B_ID = "6ee19c8d-b05c-47cb-a232-106f3bf29fe7", "3a4d8424-15f3-42f9-b3f1-3a36db232dd1"


class Scope:
    def match(self, host):
        return type("M", (), {"allowed": True, "rule": "*.test"})()


def run(resource, owner_answer, b_answer, *, tie=True, marks=(A_ID,), anon=None):
    c = case_mod.Case("access_between_accounts", "https://app.41xlab.test", "app.41xlab.test",
                      resource, A, B, case_mod.Login(None, session="recorded", check="/api/account"),
                      owner_tie=tie, owner_marks=tuple(marks))
    item = {"id": "E1", "targets": {"case": c, "passwords": {A: {"Authorization": "Bearer A"},
                                                             B: {"Authorization": "Bearer B"}}}}
    answers = [F(200, json.dumps({"email": A})), F(200, owner_answer), anon or F(401, ""),
               F(200, json.dumps({"email": B})), b_answer]
    return access.prove(item, scope=Scope(), send=lambda *a: answers.pop(0), sleep=lambda s: None)


def stamped(result, second="12"):
    """How the app answered: success, a timestamp to the second, the result."""
    return json.dumps({"success": True, "timestamp": f"2026-12-13T16:40:{second}-08:00", "result": result})


def person(pid, first="hackerone"):
    return json.dumps({"data": [{"id": pid, "type": "person", "attributes": {"first_name": first}}],
                       "meta": {"pagination": {"current": 1, "records": 1}}})


# --- not_returned ---------------------------------------------------------------

def test_b_getting_its_own_person_instead_of_as_is_ruled_out():
    v = run(f"/api/person.jsonapi?filter[id]={A_ID}", person(A_ID), F(200, person(B_ID)))
    assert v.status == RULED_OUT and v.reason == access.NOT_RETURNED
    assert f"the id {A_ID} isn't in it" in v.headline


def test_not_returned_needs_the_owners_answer_to_hold_the_id():
    # the owner's answer doesn't show the id either, so its absence in B's proves nothing
    v = run(f"/api/person.jsonapi?filter[id]={A_ID}", person("someotherid99x"), F(200, person(B_ID)))
    assert v.reason != access.NOT_RETURNED


def test_not_returned_never_reads_a_cut_answer():
    # B's answer was cut at 4 KB: A's object could be past the cut, so no ruling
    big = json.dumps({"data": [{"id": B_ID, "pad": "x" * access.BODY_BYTES}]})[:access.BODY_BYTES]
    v = run(f"/api/person.jsonapi?filter[id]={A_ID}", person(A_ID), F(200, big))
    assert v.status == INCONCLUSIVE and v.reason != access.NOT_RETURNED


def test_not_returned_never_fires_when_bs_answer_is_tied_to_a():
    # no id, but A's login is in B's answer: that's not "B didn't get A's data"
    leak = json.dumps({"data": [{"id": "x9y8z7w6v5", "email": A}]})
    v = run(f"/api/person.jsonapi?filter[id]={A_ID}", person(A_ID), F(200, leak))
    assert v.status != RULED_OUT


def test_the_same_object_for_b_still_confirms_when_tied():
    v = run(f"/api/person.jsonapi?filter[id]={A_ID}", person(A_ID), F(200, person(A_ID)))
    assert v.status == CONFIRMED


# --- per-request fields ignored when comparing ------------------------------------

def test_answers_that_differ_only_in_their_timestamp_are_the_same_answer():
    x, y = stamped({"id": "w1", "name": "Brand"}, "12"), stamped({"id": "w1", "name": "Brand"}, "16")
    assert access._fingerprint(x) == access._fingerprint(y)
    assert access._fingerprint(x) != access._fingerprint(stamped({"id": "w1", "name": "Other"}))


def test_a_shared_page_with_a_timestamp_reads_as_shared_not_unexpected():
    # the website settings every customer sees: same answer, nothing of A's in it
    site = {"id": "81cb6c28-b104-44e8-9dd3-59ce8fac2ad1", "name": "Brand", "emails": ["help@brand.test"]}
    v = run("/api/websites/81cb6c28-b104-44e8-9dd3-59ce8fac2ad1", stamped(site, "12"),
            F(200, stamped(site, "16")))
    assert v.status == INCONCLUSIVE and v.reason == access.NOT_OWNED   # "may be shared with every account"


def test_a_public_page_with_a_timestamp_is_still_seen_as_public():
    page = {"id": "x1y2z3w4", "title": "help"}
    v = run("/api/pages/x1y2z3w4", stamped(page, "10"), F(200, stamped(page, "30")),
            anon=F(200, stamped(page, "20")))
    assert v.status == INCONCLUSIVE and "public resource" in v.headline


def test_numeric_and_request_id_fields_are_ignored_too():
    a = json.dumps({"request_id": "abc", "took": 12, "data": {"id": 1}})
    b = json.dumps({"request_id": "def", "took": 40, "data": {"id": 1}})
    assert access._fingerprint(a) == access._fingerprint(b)


# --- no_baseline -----------------------------------------------------------------

def test_an_owner_answer_with_nothing_in_it_is_no_baseline():
    # both got {"service": null}: the same, but there's nothing to have leaked
    v = run("/api/monitoring?owner_id=bb4ce14c-9c95-43b6-9b4e-0ba4c1932a01",
            stamped({"service": None}, "12"), F(200, stamped({"service": None}, "13")), tie=False)
    assert v.status == INCONCLUSIVE and v.reason == access.NO_BASELINE
    assert "has nothing in it" in v.headline


@pytest.mark.parametrize("body, hollow", [
    ('{"success": true, "timestamp": "t", "result": {"service": null}}', True),
    ('{"data": {"items": [], "note": ""}}', True),
    ('{"result": {"count": 0}}', False),            # a number is something
    ('{"result": {"enabled": false}}', False),      # so is false
    ('{"result": {"id": "x"}}', False),
    ("not json", False),
])
def test_hollow(body, hollow):
    assert access._hollow(body) is hollow


# --- the summary line --------------------------------------------------------------

def test_every_answer_gets_a_summary_line_with_no_values():
    v = run(f"/api/person.jsonapi?filter[id]={A_ID}", person(A_ID, "secretname"), F(200, person(B_ID)))
    lines = [e for e in v.evidence if "answer:" in e]
    assert len(lines) == 2
    owner_line, actor_line = lines
    assert "owner's answer:" in owner_line and "holds the object id: yes" in owner_line
    assert "actor's answer:" in actor_line and "holds the object id: no" in actor_line
    assert "JSON fields: data, meta" in actor_line and "1 item(s)" in actor_line
    assert "owner's marks: 0 of 1" in actor_line
    text = json.dumps(v.evidence)
    assert "secretname" not in text and "hackerone" not in text and B_ID not in text   # never a value


def test_summary_says_when_an_answer_was_cut():
    s = access.summary("x" * access.BODY_BYTES, oid=None, owner=A, actor=B, marks=())
    assert "cut at 4 KB" in s and "can't tell" in s


def test_summary_keeps_field_names_short_and_plain():
    body = json.dumps({"a" * 50: 1, "we<ird>": 2})
    s = access.summary(body, oid=None, owner=A, actor=None, marks=())
    assert "a" * 30 + "," in s and "we_ird_" in s and "<" not in s
    assert "names the actor" not in s                     # solo: no actor to name
