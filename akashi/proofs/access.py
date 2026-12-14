"""
Prove a broken-access-control lead, actively, between two accounts the person
controls.

The question: can the `actor` account read a resource that belongs to the
`owner` account? Both accounts are the person's own test accounts, so the only
data ever touched is theirs. AKASHI sends a fixed, short set of requests and
stops the moment it has its answer — it never walks ids or pages through data.

The requests, in order (the plan prints these before the yes):

  1. POST login as owner.
  2. owner GET resource         -> must be 200. The baseline: the resource
                                   exists and its owner can read it. Without
                                   this, there is nothing to prove.
  3. GET resource with no login -> if this is 200 too, the resource is simply
                                   public, which is not an access-control flaw.
                                   The verdict is INCONCLUSIVE, not confirmed.
  4. POST login as actor.
  5. actor GET resource.

Then:

  actor gets 200 and the SAME response the owner got (compared by a hash of the
      body, so AKASHI keeps no copy of the data)   -> CONFIRMED: the actor
      reached another account's resource.
  actor gets 401 / 403 / 404                        -> RULED_OUT: access control
      is doing its job.
  actor gets 200 with a JSON answer whose top-level "data" is empty ([],
      {} or null), while the owner's had data       -> RULED_OUT (v0.15.1,
      reason "empty"): nothing came back. How a JSON:API list answers a
      filter for an object the account can't see, the same rule as an
      empty GraphQL answer (v0.13.2).
  actor gets another 4xx (not 408 / 429), with an answer that differs from
      the owner's and doesn't name the owner        -> RULED_OUT too, the status
      named (v0.8.0: Juice Shop refuses another user's address with 400)
  the no-login request gets 200 and its answer names the owner's login, an
      email address                                 -> CONFIRMED: anyone can
      read the owner's data with no login at all (v0.8.0, reason "no_login").
      Only an email counts: a username often appears on public pages by
      design, an account's email shouldn't.
  an answer (with no login, or to the actor) holds the owner's own
      password                                      -> CONFIRMED, whoever can
      read it (v0.11.0, reason "secret_exposed": a debug dump is the same for
      everyone, so "public" never hides it). Matched in memory only, never
      logged or kept, and only for passwords of 8+ characters.
  no object id in the path, and the actor gets 200 with an answer that names
      the actor and not the owner                   -> RULED_OUT (v0.11.0,
      reason "own_data"): a /me-style endpoint serving each account itself.
  the request names an object id that the owner's answer holds, and the
      actor's whole answer (not cut short) holds neither that id nor
      anything that ties it to the owner           -> RULED_OUT (v0.16.0,
      reason "not_returned"): the actor got something, but not the owner's
      object (an app that ignores a filter and lists the actor's own).
  the owner's answer has nothing in it (every value null or empty, once
      fields like "success" and "timestamp" are set aside) -> INCONCLUSIVE
      (v0.16.0, reason "no_baseline"): there's no object to compare against.

Comparing answers (v0.16.0): fields that change on every request
("timestamp", "request_id" and the like) are left out of the hash, so the
same record a second later counts as the same. Before, an app stamping
every answer made identical answers look different, and a check that
should have been read as "same answer" fell through to "unexpected".

What the verdict shows (v0.16.0): after each answer, an evidence line
describes it without copying it: status, size (and whether it was cut at
4 KB), its top-level field names, how many items, whether it holds the
requested object id, how many of the owner's marks, and whether it names
the owner or the actor. Names and counts only, never values.
  anything else (a login failed, an unexpected status, the owner baseline
      wasn't 200, the resource was public)          -> INCONCLUSIVE, the safe
      default, with the reason.

How the login keeps a session is set by the case (login.session, v0.5.0):
"token" (default) reads a token from the login's JSON body and sends it as
`Authorization: Bearer ...`; "cookie" captures the login's Set-Cookie and
sends it back as `Cookie: ...` on every later request, the way a browser
does, so the check works against ordinary session-cookie web apps and not
only JSON-token APIs. Either way the login body is sent once, to the login
path only, and the session credential it returns is never logged or returned.
"recorded" (v0.12.0) sends no login at all: each account's session headers
come from the creds file (recorded from the person's own browser), and the
session step is one GET to the case's check path. A session that isn't
answered 200 there has expired: the check stops as INCONCLUSIVE (reason
"session_expired"), so an expired actor session is never read as the app
refusing the actor. A recorded case can't find a leaked password (it holds
none), so that check is skipped.

Whose session is it? (v0.15.0) A recorded session is only as good as its
label: two recordings of one account, or B's recording saved as A, make
"B read A's data" mean nothing (a session can always read its own data).
So the session check's answers are compared, in memory only, right after
the actor's session check and before the actor's request is sent: when
one account's answer names the other account's login and not its own, or
both answers are identical and name the same email, the check stops as
INCONCLUSIVE with reason "wrong_account": record the sessions again, each
signed in as its own account. Nothing is concluded from an answer that
names no login.

GraphQL reads (v0.13.0): when the case holds a [graphql] query, every GET
of the resource above is instead one POST of that exact query to the
endpoint (queries only, checked when the case loads), and each answer is
read by app/graphql.classify, not by status alone: a 200 whose errors left
the object null is a refusal, a half-filled answer is "partial" (never
confirmed or ruled out), a rate limit is "busy". Answers are compared by
their "data" alone. The recorded session check is the case's viewer query,
alive only when it comes back ok.

Solo cases (v0.13.0): no actor. Steps 1-3 only. The no-login answer can
confirm missing authentication by the rules above (it names the owner's
email, or holds a password field); a refusal is RULED_OUT with reason
"needs_login", which says the object needs a login, not that it is safe
from other accounts.

Fail-closed on scope, like around_cdn: the host is re-checked right before any
request, GET is only ever sent to the one resource and POST only to the login
path, no redirects are followed, the research header rides every request, and
each request is logged before it is sent. Passwords are never logged or
returned.
"""

import hashlib
import re
import time
from dataclasses import dataclass, field

from monomi import common
from monomi.common import ACTIVE_USER_AGENT

from akashi.verdict import CONFIRMED, INCONCLUSIVE, RULED_OUT, Verdict

TIMEOUT = 10          # seconds per request
BODY_BYTES = 4096     # how much of each body we hash
PACE = 1.0            # seconds between requests (1 req/sec)
# The actor being refused the resource looks like one of these.
REFUSING_STATUS = {401, 403, 404}
NOT_A_REFUSAL = {408, 429}   # a timeout or a rate limit says nothing about access (v0.8.0)
NO_LOGIN = "no_login"        # reason code: the owner's data is served with no login (v0.8.0)
SHARED = "shared_by_design"  # reason code: the app itself lists the object for the actor (v0.9.0)
SECRET_EXPOSED = "secret_exposed"   # reason code: an answer holds the owner's password (v0.11.0)
OWN_DATA = "own_data"        # reason code: a /me-style endpoint gives each account itself (v0.11.0)
SESSION_EXPIRED = "session_expired"   # reason code: a recorded session no longer works (v0.12.0)
RATE_LIMITED = "rate_limited"         # reason code: the session check was rate limited, not refused (v0.12.1)
PARTIAL = "partial"                   # reason code: a GraphQL answer with some fields and errors (v0.13.0)
NEEDS_LOGIN = "needs_login"           # reason code: a solo case's no-login request was refused (v0.13.0)
NOT_OWNED = "not_shown_owned"         # reason code: nothing in the owner's answer ties it to the owner (v0.13.3)
WRONG_ACCOUNT = "wrong_account"       # reason code: the recorded sessions aren't the accounts they're labeled (v0.15.0)
EMPTY = "empty"                       # reason code: the actor got a 200 with no data at all (v0.15.1)
NOT_RETURNED = "not_returned"         # reason code: the actor's answer doesn't hold the owner's object (v0.16.0)
NO_BASELINE = "no_baseline"           # reason code: the owner's answer has nothing in it (v0.16.0)
# Fields that change on every request (v0.16.0): left out when two answers are compared.
VOLATILE_KEYS = ("timestamp", "time", "server_time", "servertime", "generated_at", "generatedat",
                 "request_id", "requestid", "x_request_id", "trace_id", "traceid", "correlation_id",
                 "correlationid", "nonce", "took", "elapsed", "duration_ms")
_VOLATILE = re.compile(r'"(?:' + "|".join(VOLATILE_KEYS) + r')"\s*:\s*(?:"[^"]*"|-?\d+(?:\.\d+)?)\s*,?',
                       re.I)
# Fields that say how a request went, not what it returned (v0.16.0): set
# aside, with the volatile ones, when asking whether an answer has anything in it.
META_KEYS = {"success", "status", "ok", "message", "code"}
ANY_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
# A field name that points at an account (v0.13.3): a numeric owner mark counts only under one of these.
OWNER_KEY = re.compile(r"user|owner|author|creator|created_?by|customer|account|member|researcher|profile",
                       re.I)
BUSY_STATUS = {408, 429, 503}         # a timeout, a rate limit or an overloaded server: says nothing about a session
# A field holding a password (v0.12.1): matched by its exact name, in one flat JSON object
PASSWORD_FIELD = re.compile(r'"(password|passwd|pwd|pass|password_hash|passwordhash|hashed_password)"'
                            r'\s*:\s*"([^"]+)"', re.I)
MASKED = re.compile(r"[*x•.\-]+|(?i:redacted|hidden|null|none)")
MIN_SECRET = 8               # shorter passwords aren't searched for: too likely to match by chance
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_CODE = re.compile(r"[A-Za-z0-9_-]{8,}")


def _looks_like_id(s: str) -> bool:
    return bool(s) and (s.isdigit() or bool(_UUID.fullmatch(s)) or (
        bool(_CODE.fullmatch(s)) and any(c.isdigit() for c in s) and any(c.isalpha() for c in s)))


def _object_id(resource: str) -> str | None:
    """The id the resource names: the last id-shaped query value or path
    segment (/api/posts/AbC123xyz9, ?report_id=6)."""
    from urllib.parse import parse_qsl, urlsplit
    u = urlsplit(resource)
    pieces = [s for s in u.path.split("/") if s] + [v for _, v in parse_qsl(u.query)]
    found = [p for p in pieces if _looks_like_id(p)]
    return found[-1] if found else None


def _lists_object(body: str, oid: str, owner: str) -> bool:
    """Does this list hold the object itself: a JSON object whose own "id"
    or "uuid" (not authorid, vehicleid or any other reference) is the id?
    A number repeats everywhere, so a numeric id must also come with the
    owner named in that same object."""
    import json
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return False
    stack = [data]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            if any(str(v.get(k)) == oid for k in ("id", "uuid", "_id") if k in v):
                if not oid.isdigit() or _names(json.dumps(v), owner):
                    return True
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return False


def _tied(body: str, login: str, marks: tuple) -> bool:
    """Is this answer tied to the owner (v0.13.3)? It names the owner's login,
    or holds one of their marks as a whole JSON value: any field for a mark
    with letters in it, an owner-like field (UserId, owner_id) for a plain
    number, since a number repeats everywhere."""
    import json
    if _names(body, login):
        return True
    if not marks:
        return False
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return any(not m.isdigit() and _names(body, m) for m in marks)
    want = set(marks)
    stack = [data]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            for k, x in v.items():
                if isinstance(x, (dict, list)):
                    stack.append(x)
                elif isinstance(x, (str, int)) and not isinstance(x, bool) and str(x) in want:
                    if not str(x).isdigit() or OWNER_KEY.search(str(k)):
                        return True
        elif isinstance(v, list):
            stack.extend(v)
    return False


def _dig(data, dotted: str):
    """data["a"]["b"] for "a.b" (a login token nested in the answer, v0.8.0);
    None when any step is missing."""
    for key in dotted.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _names(body: str, login: str) -> bool:
    """Does this answer contain the account's login? Case-insensitive, whole
    value (not inside a longer name)."""
    return bool(login) and re.search(rf"(?<![\w.+-]){re.escape(login)}(?![\w-])(?!\.\w)", body or "", re.I) is not None


def _holds_secret(body: str, secret: str) -> bool:
    """Does this answer contain the secret (the owner's password) as a whole
    value? Checked in memory only; the secret is never logged or returned."""
    return (len(secret or "") >= MIN_SECRET
            and re.search(rf"(?<!\w){re.escape(secret)}(?!\w)", body or "") is not None)


def _password_field(body: str, owner: str) -> str | None:
    """The name of a password field in a record of the owner's, or None
    (v0.12.1). Works with no password to search for, so a recorded session
    (which holds none) still catches a debug dump: a flat JSON object that
    names the owner and has a password-type field with a real value in it.
    A masked value (****, "redacted") doesn't count. Only the field name is
    ever returned; the value is never logged or kept."""
    for chunk in re.finditer(r"\{[^{}]*\}", body or ""):
        text = chunk.group(0)
        if not _names(text, owner):
            continue
        for m in PASSWORD_FIELD.finditer(text):
            if not MASKED.fullmatch(m.group(2).strip()):
                return m.group(1)
    return None


def _field_leak(item, case, who: str, field: str, ev, now) -> Verdict:
    """CONFIRMED: an answer `who` got holds a password field in the owner's
    record (v0.12.1). Same finding and fix as _password_leak."""
    ev.append(f"the answer {who} got holds a \"{field}\" field with a value in {case.owner}'s record "
              "(only the field name is kept; the value is never logged or kept)")
    return Verdict(item["id"], "access_between_accounts", CONFIRMED,
                   f"{who} gets {case.owner}'s password field at {case.resource} — "
                   "sensitive data exposed", ev, now,
                   fix=[f"stop {case.resource} from returning passwords or their hashes (remove it if it's a "
                        "debug endpoint), server-side",
                        "store passwords only as salted hashes, so no endpoint can ever return one",
                        "treat every password this endpoint served as known: have those accounts change it"],
                   owner="app / backend developer", reason=SECRET_EXPOSED)


def _password_leak(item, case, who: str, ev, now) -> Verdict:
    """CONFIRMED: an answer `who` got holds the owner's own password (v0.11.0)."""
    ev.append(f"the answer {who} got holds {case.owner}'s own password "
              "(matched in memory; the password is never logged or kept)")
    return Verdict(item["id"], "access_between_accounts", CONFIRMED,
                   f"{who} gets {case.owner}'s own password at {case.resource} — "
                   "sensitive data exposed", ev, now,
                   fix=[f"stop {case.resource} from returning passwords (remove it if it's a debug "
                        "endpoint), server-side",
                        "store passwords only as salted hashes, so no endpoint can ever return one",
                        "treat every password this endpoint served as known: have those accounts change it"],
                   owner="app / backend developer", reason=SECRET_EXPOSED)


def _empty_data(body: str) -> bool:
    """A JSON object whose top-level "data" is there and empty ([], {} or
    null): an answer with nothing in it (v0.15.1). Anything else, including
    an answer that isn't JSON or has no "data" key, is not "empty"."""
    import json
    try:
        doc = json.loads(body or "")
    except ValueError:
        return False
    return isinstance(doc, dict) and "data" in doc and doc["data"] in ([], {}, None)


def _hollow(body: str) -> bool:
    """Does this JSON answer have nothing in it (v0.16.0)? Every value is
    null, "" or an empty list/object, once how-it-went fields ("success",
    "status"...) and per-request ones ("timestamp"...) are set aside. A
    number or true/false is something. Not JSON (or cut short) is never
    hollow: then it can't be told."""
    import json
    try:
        doc = json.loads(body or "")
    except ValueError:
        return False
    skip = META_KEYS | set(VOLATILE_KEYS)
    stack = [doc]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            stack.extend(x for k, x in v.items() if str(k).lower() not in skip)
        elif isinstance(v, list):
            stack.extend(v)
        elif v is not None and v != "":
            return False
    return True


def _items(doc):
    """How many items an answer lists, when it plainly lists some: a
    top-level list, or the first list under "data", "result", "results",
    "items" or "records" (one level down too). None when it can't tell."""
    if isinstance(doc, list):
        return len(doc)
    if not isinstance(doc, dict):
        return None
    for key in ("data", "result", "results", "items", "records"):
        v = doc.get(key)
        if isinstance(v, list):
            return len(v)
        if isinstance(v, dict):
            n = _items(v)
            if n is not None:
                return n
    return None


def summary(body: str, *, oid: str | None, owner: str, actor: str | None, marks: tuple) -> str:
    """One line that describes an answer without copying it (v0.16.0): size,
    the top-level field names, how many items, and whether it holds the
    requested object id, the owner's marks, the owner's or the actor's
    login. Names and counts only, never a value. Field names come from the
    target: data, kept short and to plain characters."""
    import json
    body = body or ""
    parts = [f"{len(body)} bytes" + (" (cut at 4 KB, so the rest wasn't read)" if len(body) >= BODY_BYTES else "")]
    try:
        doc = json.loads(body)
    except ValueError:
        doc = None
    if isinstance(doc, dict):
        keys = [re.sub(r"[^\w.-]", "_", str(k))[:30] for k in list(doc)[:8]]
        parts.append("JSON fields: " + (", ".join(keys) or "none") + (" ..." if len(doc) > 8 else ""))
    elif isinstance(doc, list):
        parts.append("a JSON list")
    elif body.strip():
        parts.append("not JSON" if len(body) < BODY_BYTES else "JSON or not, can't tell (cut)")
    n = _items(doc)
    if n is not None:
        parts.append(f"{n} item(s)")
    if doc is not None and _hollow(body):
        parts.append("nothing in it (all null or empty)")
    if oid:
        parts.append(f"holds the object id: {'yes' if oid.lower() in body.lower() else 'no'}")
    if marks:
        hit = sum(1 for m in marks if _names(body, m))
        parts.append(f"owner's marks: {hit} of {len(marks)}")
    parts.append(f"names the owner: {'yes' if _names(body, owner) else 'no'}")
    if actor:
        parts.append(f"names the actor: {'yes' if _names(body, actor) else 'no'}")
    return "; ".join(parts)


def _is_email(login: str) -> bool:
    return re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", login or "") is not None


@dataclass
class Fetched:
    """What one request got back (or why it didn't). Small on purpose so tests
    can hand one in with no network."""
    status: int | None = None
    body: str = ""
    error: str = ""
    cookie: str = ""      # the cookies the response set, "name=value; ..." (cookie-session login)


def _fingerprint(body: str) -> str:
    """A hash of the body with whitespace runs collapsed: the same record
    matches, trivial differences don't, and AKASHI keeps no copy of the data.
    Fields that change on every request ("timestamp": ..., v0.16.0) are left
    out first, so the same record a second later still matches. Done on the
    text, so it works on a body cut at BODY_BYTES too."""
    norm = re.sub(r"\s+", " ", _VOLATILE.sub("", body.strip()))[:BODY_BYTES]
    return hashlib.sha256(norm.encode("utf-8", "replace")).hexdigest()


def _send(method: str, url: str, headers: dict, body: bytes | None) -> Fetched:
    """The real sender: one request, no redirects, a capped body. Any network
    failure becomes a Fetched with .error set, never an exception. The cookies
    the response set are captured (for a cookie-session login), not the request's."""
    import requests
    from monomi.scope import named_host, request_host
    # Last check before sending (v0.5.1): the host requests will connect to
    # must be the one the URL names, so a URL built to read one way and
    # connect another is never sent (and never gets a password).
    real = request_host(url)
    if real is None or real != named_host(url):
        return Fetched(error=f"refused, not sent: {url[:120]!r} doesn't name one clear host")
    try:
        r = requests.request(method, url, headers=headers, data=body,
                             allow_redirects=False, timeout=TIMEOUT)
        cookie = "; ".join(f"{c.name}={c.value}" for c in r.cookies)
        return Fetched(r.status_code, r.text[:BODY_BYTES], cookie=cookie)
    except requests.RequestException as e:
        return Fetched(error=str(e))


def _inconclusive(item, headline, ev, now, reason=""):
    return Verdict(item["id"], "access_between_accounts", INCONCLUSIVE, headline, ev, now, reason=reason)


def session_gone(case, name: str, status) -> str:
    """The headline when a recorded session's check isn't answered 200
    (v0.12.0). A timeout, a 429 or a 503 is the site being busy, not the
    session expiring (v0.12.1): try later, the session may be fine."""
    if status in BUSY_STATUS:
        return (f"the session check for {name} was rate limited or timed out ({case.login.check} answered "
                f"{status}): try again later; nothing was proven")
    return (f"the recorded session for {name} no longer works ({case.login.check} answered "
            f"{status}): record a new one; nothing was proven")


def wrong_account(owner: str, actor: str, checked: dict) -> str | None:
    """Why the two recorded sessions can't be the accounts they're labeled
    (v0.15.0), or None. `checked` holds each account's session check answer.
    One answer naming the other account's login and not its own, or both
    answers identical and naming the same email, means one account was
    recorded twice or the labels are swapped. An answer naming no login
    proves nothing either way, so it never stops a check."""
    a, b = checked.get(owner), checked.get(actor)
    if a is None or b is None:
        return None
    for name, body, other in ((actor, b, owner), (owner, a, actor)):
        if _names(body, other) and not _names(body, name):
            return (f"the recorded session saved as {name} is {other}'s: its session check answer names "
                    f"{other}, not {name}. Record {name}'s session again, signed in as {name}; nothing was proven")
    if a.strip() and a == b and ANY_EMAIL.search(a):
        return (f"the recorded sessions for {owner} and {actor} answer the session check identically, "
                "naming the same email: they're one account recorded twice. Record each again, signed in "
                "as its own account; nothing was proven")
    return None


def session_reason(status) -> str:
    """rate_limited for a busy answer, else session_expired (v0.12.1)."""
    return RATE_LIMITED if status in BUSY_STATUS else SESSION_EXPIRED


def password_of(passwords: dict, name: str) -> str:
    """The account's password, or "" for a recorded session (which holds none)."""
    pw = passwords.get(name)
    return pw if isinstance(pw, str) else ""


class Session:
    """How an app-logic proof talks to the target: log in as an account, then
    GET the one resource. Scope is already checked by the caller; this class
    owns the pacing, the per-request log line, the GET-to-resource /
    POST-to-login-only rule, and the cookie-or-token session (login.session).
    Shared by every app-logic proof, so the session handling and its safety
    rules live in one place. A password is sent only inside login(), to the
    login path, and the token or cookie it yields is never logged or returned."""

    def __init__(self, case, passwords, *, rule, base_headers, log, send, sleep):
        self.case, self.passwords, self.rule = case, passwords, rule
        self.base_headers, self.log, self.send, self.sleep = base_headers, log, send, sleep
        self.sent = 0
        self.checked = {}     # account -> its session check's answer (v0.15.0), in memory only

    def _pace(self):
        if self.sent:
            self.sleep(PACE)
        self.sent += 1

    def login(self, name: str):
        """Log in as `name`; return (auth-headers or None, status). The headers
        are {"Authorization": "Bearer ..."} for a token login or {"Cookie": "..."}
        for a cookie session; None means no usable session came back."""
        import json
        if self.case.login.session == "recorded":
            return self._recorded(name)
        self._pace()
        if self.log:
            self.log(self.case.host, self.case.login_url, self.rule)  # the URL, never the body
        body = json.dumps({self.case.login.user_field: name,
                           self.case.login.password_field: self.passwords[name]}).encode()
        got = self.send("POST", self.case.login_url,
                        {**self.base_headers, "Content-Type": "application/json"}, body)
        if got.status != 200:
            return None, got.status
        if self.case.login.session == "cookie":
            return ({"Cookie": got.cookie} if got.cookie else None), got.status
        try:
            token = _dig(json.loads(got.body), self.case.login.token_field)   # "a.b" reads one level down
        except ValueError:
            token = None
        return ({"Authorization": f"Bearer {token}"} if isinstance(token, str) and token
                else None), got.status

    def _recorded(self, name: str):
        """A recorded session (v0.12.0): no login. One GET to the check path
        with the account's recorded headers; (headers, 200) when it's alive,
        (None, status) when not. The headers are never logged or returned
        anywhere but to the proof that sends them."""
        session = self.passwords.get(name)
        if not isinstance(session, dict) or not session:
            return None, "no recorded session"
        self._pace()
        if self.log:
            self.log(self.case.host, self.case.login_url, self.rule)
        if self.case.graphql_check is not None:      # v0.13.0: the viewer query, by POST
            from akashi.app import graphql as gql
            got = self.send("POST", self.case.login_url, {**self.base_headers, **session,
                                                          "Content-Type": "application/json"},
                            self.case.graphql_check.body())
            kind, _ = gql.classify(got.status, got.body)
            if kind == "ok":
                self.checked[name] = got.body or ""
                return dict(session), 200
            if kind == "busy":
                return None, got.status if got.status in BUSY_STATUS else 429
            return None, (gql.describe(got.status, got.body) if got.status else got.error)
        got = self.send("GET", self.case.login_url, {**self.base_headers, **session}, None)
        if got.status != 200:
            return None, got.status or got.error
        self.checked[name] = got.body or ""
        return dict(session), 200

    def get(self, auth: dict | None, path: str | None = None, listed=None):
        """GET the one resource, optionally signed in (auth from login()).
        `path` is one of the case's listed_in paths instead (v0.9.0): the
        only other paths a proof may read, and only by GET. `listed` is one
        of a GraphQL read's list queries (v0.13.1), POSTed to the endpoint."""
        if listed is not None:
            if listed not in self.case.graphql_listed:
                raise ValueError("that query isn't one of the case's graphql.listed_in queries")
            self._pace()
            if self.log:
                self.log(self.case.host, self.case.resource_url, self.rule)
            headers = {**self.base_headers, **(auth or {}), "Content-Type": "application/json"}
            return self.send("POST", self.case.resource_url, headers, listed.body())
        if path is not None and path not in self.case.listed_in:
            raise ValueError(f"{path} isn't the resource or one of the case's listed_in paths")
        url = self.case.base + path if path is not None else self.case.resource_url
        self._pace()
        if self.log:
            self.log(self.case.host, url, self.rule)
        headers = dict(self.base_headers)
        if auth:
            headers.update(auth)
        if path is None and self.case.graphql is not None:    # v0.13.0: the one query, by POST
            headers["Content-Type"] = "application/json"
            return self.send("POST", url, headers, self.case.graphql.body())
        return self.send("GET", url, headers, None)


def prove(item: dict, *, scope, research=None, log=None, send=None, sleep=None) -> Verdict:
    """Prove (or rule out) one access_between_accounts case.

    item carries the Case and the per-account passwords under "targets":
        {"case": Case, "passwords": {owner: pw, actor: pw}}
    scope, research, log, send: same roles as in around_cdn. sleep is the pacing
    hook (tests pass a no-op)."""
    send = send or _send
    sleep = sleep or time.sleep   # looked up per call, so tests can switch the pause off
    case = item["targets"]["case"]
    passwords = item["targets"]["passwords"]
    now = common.now_utc()
    ev = []

    # Fail closed: re-check scope right before sending, not just at plan time.
    if scope is None or not scope.match(case.host).allowed:
        if log:
            log(case.host, case.resource_url, None)
        return _inconclusive(item, f"refused: {case.host} is not in the approved scope, "
                             "so the access check did not run", [f"{case.host}: out of scope"], now)

    rule = scope.match(case.host).rule
    base_headers = {"User-Agent": ACTIVE_USER_AGENT}
    if research is not None:
        base_headers.update(research.headers)
        ev.append(f"research header sent: {research.summary}")

    http = Session(case, passwords, rule=rule, base_headers=base_headers,
                   log=log, send=send, sleep=sleep)
    login, get = http.login, http.get

    rd = _Reader(case)
    m, check_m = case.method, ("POST" if case.graphql_check is not None else "GET")

    # 1-2. Baseline: the owner can read their own resource.
    owner_auth, owner_login_status = login(case.owner)
    if owner_auth is None and case.login.session == "recorded":
        return _inconclusive(item, session_gone(case, case.owner, owner_login_status),
                             ev + [f"{case.owner} {check_m} {case.login.check}: {owner_login_status}"], now,
                             reason=session_reason(owner_login_status))
    if owner_auth is None:
        return _inconclusive(item, f"could not log in as the owner {case.owner} "
                             f"(status {owner_login_status}), so there is nothing to prove",
                             ev + [f"login {case.owner}: {owner_login_status}"], now)
    owner_resp = get(owner_auth)
    ev.append(f"owner {case.owner} {m} {rd.what}: {rd.desc(owner_resp)}")
    if rd.status(owner_resp) != 200:
        return _inconclusive(item, f"the owner {case.owner} did not get the resource "
                             f"(status {rd.desc(owner_resp)}); "
                             "without a baseline there is nothing to prove", ev, now)
    oid = rd.object_id()
    actor_name = None if case.solo else case.actor
    ev.append("  owner's answer: " + summary(owner_resp.body, oid=oid, owner=case.owner,
                                             actor=actor_name, marks=case.owner_marks))
    if case.graphql is None and _empty_data(owner_resp.body):   # v0.15.1: an empty list is no baseline
        return _inconclusive(item, f"the owner {case.owner} did not get the resource (a 200 with no data: "
                             "\"data\" is empty); without a baseline there is nothing to prove", ev, now)
    if case.graphql is None and _hollow(owner_resp.body):       # v0.16.0: nothing in it, so nothing to compare
        return _inconclusive(item, f"the owner {case.owner}'s own answer at {rd.what} has nothing in it "
                             "(every value null or empty); without a baseline there is nothing to prove",
                             ev, now, reason=NO_BASELINE)
    owner_fp = rd.fp(owner_resp.body)

    # 3. Is it simply public? If so, it's not an access-control flaw, unless
    # the answer holds the owner's own email: then anyone can read their data.
    anon = get(None)
    ev.append(f"no login {m} {rd.what}: {rd.desc(anon)}")
    if rd.has_data(anon) and _holds_secret(anon.body, password_of(passwords, case.owner)):
        return _password_leak(item, case, "anyone, with no login,", ev, now)
    field = _password_field(anon.body, case.owner) if rd.has_data(anon) else None
    if field:
        return _field_leak(item, case, "anyone, with no login,", field, ev, now)
    if rd.has_data(anon) and _is_email(case.owner) and _names(anon.body, case.owner):
        ev.append(f"the answer with no login names {case.owner}, the owner's own login; "
                  "no copy of the data is kept")
        return Verdict(item["id"], "access_between_accounts", CONFIRMED,
                       f"anyone, with no login, can read {case.owner}'s data at {rd.what} — "
                       "missing authentication", ev, now,
                       fix=[f"require a login on {rd.what}, server-side",
                            "then check that the logged-in user owns (or is allowed) the requested object",
                            "check every endpoint that returns a user's data for the same missing login check"],
                       owner="app / backend developer", reason=NO_LOGIN)
    if rd.status(anon) == 200 and rd.fp(anon.body) == owner_fp:
        return _inconclusive(item, f"the resource is served to anyone with no login, so this is "
                             "a public resource, not broken access control", ev, now)

    # Solo (v0.13.0): no actor, so the no-login answer is the whole check.
    if case.solo:
        if rd.status(anon) in REFUSING_STATUS:
            return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                           f"{rd.what} needs a login (no login: {rd.desc(anon)}); a solo check says "
                           "nothing about other accounts", ev, now, reason=NEEDS_LOGIN)
        if rd.status(anon) == "busy":
            return _inconclusive(item, f"the no-login request was rate limited ({rd.desc(anon)}): "
                                 "try again later", ev, now, reason=RATE_LIMITED)
        if rd.status(anon) == "partial":
            return _inconclusive(item, f"with no login, {rd.what} gave part of an answer "
                                 f"({rd.desc(anon)}): check by hand", ev, now, reason=PARTIAL)
        return _inconclusive(item, f"with no login, {rd.what} got an unexpected result "
                             f"({rd.desc(anon)}); can't say either way", ev, now)

    # 4-5. The actor: can they read the owner's resource?
    actor_auth, actor_login_status = login(case.actor)
    if actor_auth is None and case.login.session == "recorded":
        return _inconclusive(item, session_gone(case, case.actor, actor_login_status),
                             ev + [f"{case.actor} {check_m} {case.login.check}: {actor_login_status}"], now,
                             reason=session_reason(actor_login_status))
    if actor_auth is None:
        return _inconclusive(item, f"could not log in as {case.actor} "
                             f"(status {actor_login_status})",
                             ev + [f"login {case.actor}: {actor_login_status}"], now)
    problem = wrong_account(case.owner, case.actor, http.checked)
    if problem:   # v0.15.0: before the actor's request is sent
        return _inconclusive(item, problem, ev + [f"{case.owner} and {case.actor} {check_m} {case.login.check}: "
                                                  "answers compared (not kept)"], now, reason=WRONG_ACCOUNT)
    actor_resp = get(actor_auth)
    actor_st = rd.status(actor_resp)
    ev.append(f"actor {case.actor} {m} {rd.what}: {rd.desc(actor_resp)}")
    if actor_resp.status:
        ev.append("  actor's answer: " + summary(actor_resp.body, oid=oid, owner=case.owner,
                                                 actor=case.actor, marks=case.owner_marks))
    if rd.has_data(actor_resp) and _holds_secret(actor_resp.body, password_of(passwords, case.owner)):
        return _password_leak(item, case, case.actor, ev, now)   # never shared by design
    field = _password_field(actor_resp.body, case.owner) if rd.has_data(actor_resp) else None
    if field:
        return _field_leak(item, case, case.actor, field, ev, now)   # never shared by design either

    if actor_st == 200 and rd.fp(actor_resp.body) == owner_fp:
        ev.append("the actor received the same resource the owner did "
                  "(identical response fingerprint); no copy of the data is kept")
        # 6. Shared by design? The app itself lists the object for the actor (v0.9.0).
        oid = rd.object_id()
        for listed in case.graphql_listed if oid else ():      # v0.13.1: a GraphQL list query
            got = get(actor_auth, listed=listed)
            ev.append(f"actor {case.actor} POST {case.resource} ({listed.operation}): {rd.desc(got)}")
            from akashi.app import graphql as gql
            if gql.classify(got.status, got.body)[0] == "ok" and _lists_object(got.body, oid, case.owner):
                ev.append(f"{listed.operation} lists the object (its own id {oid}) for {case.actor}: "
                          "the app shares it")
                return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                               f"{case.actor} can read {case.owner}'s {rd.what}, but the app itself lists "
                               f"it for {case.actor} in {listed.operation}: shared by design, not a leak",
                               ev, now, reason=SHARED)
        for path in case.listed_in if oid else ():
            listed = get(actor_auth, path)
            ev.append(f"actor {case.actor} GET {path}: {listed.status or listed.error}")
            if listed.status == 200 and _lists_object(listed.body, oid, case.owner):
                ev.append(f"{path} lists the object (its own id {oid}) for {case.actor}: the app shares it")
                return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                               f"{case.actor} can read {case.owner}'s {case.resource}, but the app itself "
                               f"lists it for {case.actor} at {path}: shared by design, not a leak",
                               ev, now, reason=SHARED)
        if case.owner_tie and not _tied(owner_resp.body, case.owner, case.owner_marks):
            ev.append(f"nothing in {case.owner}'s own answer names {case.owner} or one of their "
                      f"{len(case.owner_marks)} marks")
            return _inconclusive(item, f"{case.actor} can read {rd.what}, but nothing in "
                                 f"{case.owner}'s answer ties it to {case.owner}: it may be shared with "
                                 "every account (like a public catalog page). Check by hand whether "
                                 f"{case.actor} can find it in the app on their own", ev, now,
                                 reason=NOT_OWNED)
        return Verdict(item["id"], "access_between_accounts", CONFIRMED,
                       f"{case.actor} can read {case.owner}'s resource {rd.what} — "
                       "broken access control", ev, now,
                       fix=[f"on {rd.what}, check that the logged-in user owns (or is allowed) "
                            "the requested object before returning it, server-side",
                            "apply the same owner check to every endpoint that returns a user's object, "
                            "not just this one",
                            "return 404 (not 403) for someone else's object, so the endpoint doesn't "
                            "reveal that it exists"],
                       owner="app / backend developer")
    if actor_st in REFUSING_STATUS:
        return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                       f"{case.actor} is refused {rd.what} (status {rd.desc(actor_resp)}); "
                       "access control is enforced", ev, now)
    if actor_st == "partial":
        return _inconclusive(item, f"{case.actor} got part of {case.owner}'s {rd.what} "
                             f"({rd.desc(actor_resp)}): some fields came back, some were refused; "
                             "check by hand", ev, now, reason=PARTIAL)
    if actor_st == "busy":
        return _inconclusive(item, f"{case.actor}'s request was rate limited ({rd.desc(actor_resp)}): "
                             "try again later", ev, now, reason=RATE_LIMITED)
    if (case.graphql is None and actor_resp.status and 400 <= actor_resp.status < 500
            and actor_resp.status not in NOT_A_REFUSAL
            and _fingerprint(actor_resp.body) != owner_fp and not _names(actor_resp.body, case.owner)):
        ev.append(f"the actor's answer differs from the owner's and doesn't name {case.owner}")
        return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                       f"{case.actor} is refused {case.resource} (status {actor_resp.status}, an error "
                       "without the owner's data); access control is enforced", ev, now)
    if (case.graphql is None and actor_resp.status == 200 and _empty_data(actor_resp.body)
            and not _empty_data(owner_resp.body)):
        ev.append(f"the actor's answer has no data at all (\"data\" is empty); the owner's had data")
        return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                       f"{case.actor} gets an empty answer at {rd.what} (no data), where {case.owner} gets "
                       "the object: it isn't served to other accounts", ev, now, reason=EMPTY)
    if (actor_st == 200 and oid and len(actor_resp.body) < BODY_BYTES
            and oid.lower() in owner_resp.body.lower()
            and oid.lower() not in actor_resp.body.lower()
            and not _tied(actor_resp.body, case.owner, case.owner_marks)):
        ev.append(f"the owner's answer holds the object id {oid}; the actor's whole answer holds neither "
                  f"it nor anything tying it to {case.owner}")
        return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                       f"{case.actor} gets an answer at {rd.what}, but not {case.owner}'s object: "
                       f"the id {oid} isn't in it (the app likely ignores it and answers with "
                       f"{case.actor}'s own data)", ev, now, reason=NOT_RETURNED)
    if (actor_st == 200 and rd.object_id() is None
            and rd.fp(actor_resp.body) != owner_fp
            and _names(actor_resp.body, case.actor) and not _names(actor_resp.body, case.owner)):
        ev.append(f"no object id in {rd.what}, and the actor's answer names {case.actor}, "
                  f"not {case.owner}")
        return Verdict(item["id"], "access_between_accounts", RULED_OUT,
                       f"{case.actor} gets its own data at {rd.what}, not {case.owner}'s: "
                       "the endpoint serves each account itself", ev, now, reason=OWN_DATA)
    return _inconclusive(item, f"{case.actor} got an unexpected result "
                         f"(status {rd.desc(actor_resp)}); can't say either way",
                         ev, now)


class _Reader:
    """How one answer is read (v0.13.0). For a plain resource: by its status
    and a hash of its body, exactly as before. For a GraphQL read: by
    app/graphql.classify, so status() is 200 only for an ok answer, 403 for
    a refusal (a 200 with errors and no object included), "partial" or
    "busy", and None for anything else; fp() hashes "data" alone."""

    # v0.13.2: "empty" (all null, no errors) is a refusal for the no-login and
    # actor tries: nothing came back. The owner's baseline needs 200 (ok), so
    # an empty owner answer still means "no baseline".
    _GQL_STATUS = {"ok": 200, "refused": 403, "empty": 403, "partial": "partial", "busy": "busy", "other": None}

    def __init__(self, case):
        self.case = case
        self.gql = case.graphql is not None
        self.what = (f"{case.resource} ({case.graphql.operation})" if self.gql else case.resource)

    def status(self, got: Fetched):
        if not self.gql:
            return got.status
        from akashi.app import graphql as gql
        if not got.status:
            return None
        return self._GQL_STATUS[gql.classify(got.status, got.body)[0]]

    def has_data(self, got: Fetched) -> bool:
        """Did the answer carry anything to search (for an email, a password)?"""
        return self.status(got) in (200, "partial")

    def desc(self, got: Fetched) -> str:
        if not got.status:
            return got.error
        if not self.gql:
            return str(got.status)
        from akashi.app import graphql as gql
        return gql.describe(got.status, got.body)

    def fp(self, body: str) -> str:
        if not self.gql:
            return _fingerprint(body)
        from akashi.app import graphql as gql
        return gql.fingerprint(body)

    def object_id(self) -> str | None:
        """The id the request names: in the path, or for a GraphQL read the
        last id-shaped value among its variables (nested ones too)."""
        if not self.gql:
            return _object_id(self.case.resource)
        found, stack = [], [self.case.graphql.variables]
        while stack:
            v = stack.pop()
            if isinstance(v, dict):
                stack.extend(v.values())
            elif isinstance(v, list):
                stack.extend(v)
            elif isinstance(v, (str, int)) and not isinstance(v, bool) and _looks_like_id(str(v)):
                found.append(str(v))
        return found[-1] if found else None
