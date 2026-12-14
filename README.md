<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Nullx33/akashi/main/assets/akashi-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Nullx33/akashi/main/assets/akashi-light.png">
    <img src="https://raw.githubusercontent.com/Nullx33/akashi/main/assets/akashi-banner.png" alt="AKASHI by Nullx33" width="357">
  </picture>
</p>

**MONOMI finds. AKASHI proves. KAIDOKU explains.**

AKASHI is the third tool in the [Nullx33](https://0x41.sh) security suite. It takes
a lead from a [MONOMI](https://github.com/Nullx33/monomi) scan, confirms or rules
it out with evidence, gives the exact fix, and re-checks it after the fix:
**prove, fix, re-check.**

It is not an autonomous pentester. It never picks its own targets, never runs
exploits, and never changes anything on a target. Every active check stays
inside an approved scope and waits for a typed `yes`.

## Only reports what it can prove

AI security tools have a reputation problem: reports full of flaws that turn
out not to exist. AKASHI is built the other way around.

- **Unproven until proven.** Every verdict starts as **inconclusive**. Only
  evidence from a check moves it to **confirmed** or **ruled out**, and a
  partial result never counts as confirmed.
- **Every verdict carries its evidence.** The DNS answers, registry record, or
  HTTP responses behind it are saved to an append-only history, so anyone can
  check how the call was made.
- **No AI makes the call.** AKASHI's checks are plain code that give the same
  answer every run. [KAIDOKU](https://github.com/Nullx33/kaidoku) can explain a
  verdict in plain English, but it never changes one.
- **"Unclear" is an honest answer.** When the evidence can't settle it (a
  timeout, a firewall that drops traffic, a stock default page), AKASHI says so
  instead of guessing.
- **A fix isn't done until it's re-checked.** `recheck` runs the same check
  again and records fixed, still open, or unclear.

> Status: **v0.13.3.** The full **prove, fix, re-check** loop is built: `plan`
> (show what would be checked, send nothing), `verify` (run the checks after a
> typed yes), and `recheck` (re-run a confirmed lead after you fix it, to prove
> it's closed). The passive checks (the takeover re-check over DNS, the registry
> (RDAP) lookup for an unknown-service takeover, and the email re-check) never
> touch the target; the active checks (going around the CDN, and since v0.6.0
> exposed files) run only inside scope. A **confirmed** lead prints the exact fix to close it. Since
> v0.2, a library API (`akashi.api`) lets the [s33k](https://github.com/OSLO-33/s33k)
> pipeline run AKASHI too (`s33k vet`, and from Claude over MCP), with every
> active request logged with who started it and which approval allowed it.
>
> Since v0.3, AKASHI also proves one **application-logic** flaw: broken access
> control between two accounts you own (`akashi app plan|verify|recheck`). It
> reads a small case file naming one resource and two of your own test
> accounts, checks whether the second can read the first's resource, and stops
> at proof — one record, never a sweep. Fail-closed on scope, a typed yes, and
> it keeps only a hash of the response, never the data.
>
> Since v0.3.1 the library API covers app checks too (`akashi.api.app_plan()`,
> `akashi.api.prove_app()`), so [s33k](https://github.com/Nullx33/s33k) can run one Claude asked for, after a
> person's typed yes in a terminal.
>
> v0.3.2 to v0.3.5 only move AKASHI onto [MONOMI](https://github.com/OSLO-33/monomi) v1.22.0 (new
> `management` hostname category), v1.22.1 (Microsoft 365 and Google's front end count as third-party
> hosting) and v1.23.0 (the target's own server decided by CNAME too, vendor hosts out of around-the-CDN
> leads, ranked leads) and v1.23.1 (CVEs on someone else's server never count as the
> target's), so 0x41 can pin both to the same MONOMI. Nothing AKASHI proves changes; a fix for
> a lead behind Azure Front Door now names it instead of "the CDN".
>
> v0.4.0 proves MONOMI v1.24's grouped **go around the CDN** leads: one lead per CDN with every
> origin candidate in it, ranked. The plan lists one request through the CDN and one per origin
> (the first 5 reachable through an in-scope name), and the verdict is **confirmed** if any origin
> serves the site (naming which), **ruled out** only if every origin was tried and none does, and
> **inconclusive** otherwise, including when origins past the cap weren't tried. The lead's key
> (its re-check history) is now its fronted hosts and CDN, not its origin IPs, which rotate. A
> lead from an older MONOMI scan, with one origin, works exactly as before.
>
> v0.5.0 widens the **application-logic** checks in two ways. The login step now keeps a session the
> way real web apps do: set `login.session = "cookie"` in a case and AKASHI carries the login's
> `Set-Cookie` on every later request, instead of only reading a bearer token from a JSON body
> (`session = "token"`, still the default). And a second check type, `privileged_function`, proves
> missing **function-level** access control: can a low-privilege account (`actor`) reach an admin-only
> endpoint that the `privileged` account can? Same shape as the object-level (IDOR) check — one
> endpoint, two of your own accounts, fail-closed on scope, a typed yes, only a hash of the response
> kept — and conservative on purpose: it confirms only when the actor gets the privileged account's
> exact response and the endpoint refuses an anonymous request, and stays inconclusive otherwise.
>
> v0.5.1 is a safety fix. A case file's `base` must now name one clear host: no `@` (a login
> inside the URL) and no backslash. Before, `https://evil.test\@app.example.com` read as
> `app.example.com` to the scope check while `requests` connected to `evil.test`, so the login,
> with your test account's password, would have gone there. Every request the app checks send
> is also checked one last time, right before sending: the host it will really connect to must
> be the one the URL names, or nothing is sent. AKASHI now pins [MONOMI](https://github.com/Nullx33/monomi)
> v1.25.0 (whose scope check got the same fix), and `requirements.txt` agrees with
> `pyproject.toml` again (a test keeps them in step).
>
> v0.6.0 proves MONOMI v1.27's **exposed files**: the files `--content` found on a host (a Git
> folder, an `.env`, a backup zip...), one path per host. For each file AKASHI asks again, right
> now: three made-up paths first, to see what the host's "not found" looks like today, then the
> file itself, and the same content check MONOMI used (it calls MONOMI's `content.recheck_file()`,
> so the two tools never disagree on what "the real file" is). **Confirmed** if any file is still
> served, naming each; **ruled out** only when every file is gone (removed, or refused for that path
> alone, which is the fix); **inconclusive** otherwise: a timeout, a host that refuses every path, a
> catch-all page, or files past the cap of 5 not asked. The evidence says what a file is, never
> what it holds. A confirmed secrets file's fix says to change everything in it, not just remove it.
> AKASHI now pins [MONOMI](https://github.com/Nullx33/monomi) v1.27.0, and every active log line
> names the rule it was for (`exposed_file` or `around_cdn`).
>
> v0.6.1 says exactly what a registered vendor domain rules out: a dangling CNAME at an unknown
> service whose domain is registered is ruled out because it "can't be claimed by registering the
> domain", no longer "an attacker can't claim it" (a claim inside the vendor's own platform isn't
> tested). It pins [MONOMI](https://github.com/Nullx33/monomi) v1.28.0, which stops sending leads for
> names nobody on the internet can create (`*.internal.aws` and other brand or private TLDs) and
> lists around-the-CDN origins likeliest first, so the five AKASHI tries go to the best candidates.
> Licensed AGPL-3.0-only from this version on; earlier versions stay MIT.
>
> v0.7.0 proves MONOMI's **broken DNS delegations** (`dangling_ns`), until now listed as "not
> handled yet": a zone delegated to nameservers that refuse it. AKASHI re-checks it's still broken,
> asks one of the parent zone's own nameservers, once, which nameservers the zone is delegated to
> (the question every resolver asks while looking a name up, sent to the DNS provider, never to the
> target's web servers), and looks up whether their domains are registered. A nameserver on a domain
> with no registration found is the dangerous case, since whoever registers it answers DNS for the
> whole zone, and like every "free" answer it's **inconclusive: confirm by hand**, never "go claim
> it". Pins [MONOMI](https://github.com/Nullx33/monomi) v1.28.1 (Route 53 delegations graded right).
> The registry check now tells "no registration found" (HTTP 404) apart from "couldn't check" (a
> rate limit, an error): only the first can raise the confirm-by-hand alarm, for takeovers too. Each
> domain is asked once per run, and a rate limit waits once, as the registry asks, before trying again.
>
> v0.7.1 pins [MONOMI](https://github.com/OSLO-33/monomi) v1.29.2 (BBOT import, every own server
> checked on Shodan InternetDB, OpenSearch endpoints graded stale), so the suite installs together.
>
> v0.7.2 pins MONOMI v1.29.3. Registry (RDAP) lookups are paced, about one a second per registry, and a rate limit waits as
> long as the registry asks (up to 30 seconds, twice) before giving up. A vet with five Route 53
> delegations asks about 20 awsdns domains, and one was left "couldn't be checked" before.
> A broken delegation's verdict also carries a reason code (`pooled_registered`, `ns_registered`,
> `ns_unregistered`, `registry_unchecked`, `parent_unreachable`, `delegation_elsewhere`), since every
> outcome but "fixed" is inconclusive: the code tells them apart without reading the headline.
>
> v0.7.3 pins MONOMI v1.29.4 (API Gateway and ServiceNow servers are no longer read as the target's own).
>
> v0.7.4 pins MONOMI v1.30.0 (a server named only through another domain's CNAME is "likely a vendor's platform" everywhere; the target's own network and DNS-only steering like Akamai GTM keep a server the target's, so around-the-CDN leads can list those servers as origins).
>
> v0.7.5 pins MONOMI v1.32.2 (more of the target's own hosts reach AKASHI: parent names, forward-confirmed reverse DNS including the domain's SPF addresses, and three more sources; SendGrid and Proofpoint servers are third-party hosting, never the target's; a by-design sample is marked "sampled").
>
> v0.7.6: app-logic checks can run against a practice lab on your own machine (crAPI, Juice Shop in Docker). A case's `base` must still be `https://`, except a name under `.localhost` (reserved for "this machine" by RFC 6761) whose every address is a loopback address: then `http://` is allowed. Both are checked when the case loads; any other `http://` base, including a real name pointed at 127.0.0.1 or a bare IP, is refused. Use names like `crapi.gym.localhost` so the scope file can name them.
>
> v0.9.0, from the gym's first false alarm (a crAPI forum post: every user reads every post, by design): an access case may name up to 3 `listed_in` paths, lists the app shows any account (a feed, a directory). When the actor can read the owner's object, AKASHI GETs them as the actor first; if the app itself lists the object for the actor, under the object's **own** `id` or `uuid`, it's ruled out as shared by design (reason `shared_by_design`), not called a bug. A reference in another field never counts: crAPI's feed names each poster's vehicle as `author.vehicleid`, and that's a leak feeding a BOLA, not sharing. A numeric id counts only when the listed object also names the owner. The plan shows the extra GETs before any yes.
>
> v0.10.0: the suite is now OSLO33 (code name 0x33), and the `0x41` command is `s33k`. The repo moved to github.com/OSLO-33/akashi (old links redirect). Pins [MONOMI](https://github.com/OSLO-33/monomi) v1.33.0, so active requests carry `oslo33-monomi/...` as their User-Agent. The banner reads `by Øx33`. Nothing AKASHI proves, plans or records changes, and every `akashi.api` field is the same.
>
> v0.10.1: the tool names are written MONOMI, AKASHI and KAIDOKU everywhere they're shown, and the banner reads `by OSLO-33`. Pins MONOMI v1.33.1 (the same change). Commands, proofs, verdicts and every `akashi.api` field are unchanged.
> v0.10.2: the names v0.10.1 missed (`AKASHI plan for ... (from MONOMI ...)`, the old-scan message and a README line). Pins MONOMI v1.33.2. Display text only.
> v0.10.3: the company is written OSLO-33 (was OSLO33). Pins MONOMI v1.33.3. Display text only.
> v0.10.4: pins MONOMI v1.34.0 (its `--ai` can use any OpenAI-compatible endpoint). Nothing AKASHI proves, plans or records changes.
>
> v0.11.0, from the first unseen lab (VAmPI: 1 of 2 known bugs proven, 0 false alarms, before any change): two gaps closed in the access check. (1) **A leaked password is always a finding.** When an answer, with no login or to the actor, holds the owner's own password as a whole value, it's confirmed (reason `secret_exposed`) whoever can read it: VAmPI's `/users/v1/_debug` gives every user's password to anyone, the same answer for everyone, which used to read as "public". The password is matched in memory only, never logged or kept, and only passwords of 8+ characters are searched for (a short one could match by chance). Like every check, it reads the first 4 KB of an answer. (2) **A `/me`-style endpoint is ruled out.** With no object id in the path, an actor answer that names the actor and not the owner means the endpoint serves each account itself (reason `own_data`), not an unclear result. A path with an object id never gets this.
>
> v0.12.0, for real targets: **recorded sessions.** Set `login = { session = "recorded", check = "/api/me" }` in a case and AKASHI sends no login at all. Each account's session (a bearer token or a cookie, recorded from your own signed-in browser) sits in the creds file in place of its password, `{"bob": {"session": {"Authorization": "Bearer ..."}}}`: only `Authorization`, `Cookie` or an app's own `X-...` header, at most 3, one line each, the file still 600. Real sites put CAPTCHAs, 2FA and lockouts in front of a scripted login; a recorded session is simply your own browser's. Before each account is used, AKASHI GETs the `check` path with its session: anything but 200 means the session has expired, and the check stops as inconclusive (reason `session_expired`) with "record a new one", so a dead actor session is never read as the app refusing the actor. The plan shows two check GETs where the logins were, and no POST at all. Sessions are never printed, logged or kept. A recorded case holds no password, so the leaked-password check (v0.11.0) is skipped. Token and cookie logins work exactly as before.
>
> v0.12.1, from the first real-target gym run (VAmPI on recorded sessions: the book bug found, `/users/v1/_debug` missed): (1) **a password field is a finding even with no password to search for.** When an answer, with no login or to the actor, holds a flat JSON object that names the owner and has a password-type field (`password`, `passwd`, `pwd`, `pass`, `password_hash`, `hashed_password`) with a real value, it's confirmed (reason `secret_exposed`). A masked value (`****`, `redacted`) or an empty one doesn't count, another user's record doesn't count, and only the field name is kept, never the value. It works with every session type, so a recorded session (which holds no password) catches VAmPI's debug dump again. (2) **A busy site is not an expired session.** A 408, 429 or 503 on a recorded session's check is now inconclusive with reason `rate_limited` ("try again later"), not `session_expired` ("record a new one"). The value search of v0.11.0 still skips passwords under 8 characters.
>
> v0.13.0, for GraphQL apps: **GraphQL reads and solo checks.** (1) A case can name one fixed GraphQL query: `resource` is the endpoint, a `[graphql]` table holds `operation`, `query` and optional JSON `variables`, and `[graphql.check]` holds the viewer query each recorded session is checked with. Every resource request becomes one POST of that exact query (the same text for the owner, no login and the actor), and the case is refused when it loads if the document holds any mutation or subscription: it is parsed with `graphql-core`, so the operation type is read the way the server reads it. Answers are read by what they hold, not only their status: a 200 whose errors left the object null is a refusal, an answer with some fields and errors is inconclusive (reason `partial`, check by hand), a rate-limit code is `rate_limited`, and answers are compared by their `data` alone, so `extensions` that change per request never hide a match. GraphQL reads need a recorded session and take no `listed_in` yet. (2) A case with no `actor` is a **solo** check: owner, then no login, 3 requests. It confirms missing authentication by the usual rules (the owner's email, or a password field, served with no login); a refusal is ruled out with reason `needs_login`, which says nothing about other accounts. REST checks are unchanged.
>
> v0.13.1, from the first GraphQL gym run (the notes lab: its shared note was called a bug): **`listed_in` for GraphQL reads.** A GraphQL case can name up to 3 list queries as `[[graphql.listed_in]]` tables (`operation`, `query`, optional `variables`), held to the same queries-only rule. When the actor gets the owner's object, AKASHI POSTs each list query as the actor; an ok answer that holds the object under its own id (a numeric id only with the owner named beside it, as for paths) rules it out as shared by design (reason `shared_by_design`). A refused or partial list answer proves nothing, and the check stays confirmed. Path `listed_in` is unchanged and still refused on a GraphQL read.
>
> v0.13.2, from the first real GraphQL run (Whatnot, solo): (1) **an empty answer is no answer.** A 200 whose top-level fields are all null with no errors (how many GraphQL APIs answer a stranger) is now its own kind, `empty`: for the no-login and actor tries it counts as a refusal (nothing came back, so nothing leaked: ruled out, or `needs_login` in a solo check), while an empty owner baseline or viewer check still means no baseline or a dead session. (2) **A GET case can be checked with a GraphQL viewer query.** `[graphql.check]` alone, with no query of its own, keeps the resource a plain GET and checks each session by POSTing the viewer query to `login.check`, for hosts whose only session check is GraphQL (Whatnot's `/services/graphql/` 404s a GET). The plan says "POST only for the session check".

> v0.13.3, from the first real two-account run (Intigriti's test environment): **"confirmed" can require proof of ownership.** On a site where most data is shared (every researcher reads every program page), the actor getting the owner's exact answer isn't a bug by itself, and a recording rarely holds a list that proves the sharing. With `owner_tie = true` a read is confirmed only when the owner's own answer names the owner's login or holds one of `owner_marks` (the owner's own ids and names; a plain number only under an owner-like field such as `UserId`). Otherwise it's inconclusive with reason `not_shown_owned`, to check by hand. No extra request is sent. Off by default; Hunter turns it on for every real-target check.
>
> v0.14.0: the suite is now Nullx33 (code name 0x33 unchanged). The repo moved to github.com/Nullx33/akashi (old links redirect), the banner reads `by Nullx33`, and it pins MONOMI v1.35.0 (same rename; its key folder is now `~/.config/nullx33/` and its `--ai` settings `NX33_AI_*`). Nothing AKASHI proves, plans or records changes.
>
> v0.15.0, from the Corporate Tools run (two recordings that were really one account gave a false "LEAK"): **whose session is it?** Before the actor's request is sent, the two recorded sessions' session-check answers are compared in memory: if one names the other account's login and not its own, or both are identical and name the same email, the check stops as inconclusive with reason `wrong_account` ("record the sessions again, each signed in as its own account"). An answer that names no login never stops a check. The answers aren't kept.
>
> v0.15.1, for Hunter's list-filter checks: **an empty answer is no answer.** When the actor gets a 200 whose top-level `data` is empty (`[]`, `{}` or `null`) while the owner got the object, it's ruled out with reason `empty` (nothing came back: how a JSON:API list answers a filter for an object the account can't see), instead of "unexpected". And an empty owner baseline is no baseline: the check stops as inconclusive before the actor's request, so an app answering an unknown filter with an empty list to everyone can never read as "B got A's object".
>
> v0.15.2: pins MONOMI v1.36.2 (no change to AKASHI's code; the path contract it reads is unchanged). MONOMI v1.36.2's gate no longer makes an attack path from a distro build's CVE matches, so `known_cves` and `side_door` leads resting only on them now arrive as leads, which AKASHI already handles the same way
>
> v0.15.3: pins MONOMI v1.38.0 (no change to AKASHI's code). The scope file AKASHI reads through MONOMI now takes the "contains" exclusions programs write (`!*test*.example.com`), and an exclusion line that can't be read makes the scope file unusable: AKASHI then refuses to send anything and names the lines, where before the line was only a warning and the hosts it meant to keep out stayed in scope
>
> v0.16.0, from the Corporate Tools run (three checks came back "unexpected result (status 200)" and it took a browser to see what B got): **every answer is described in the evidence, and two new readings.** (1) After the owner's and the actor's answers, an evidence line describes each without copying it: size (and whether it was cut at 4 KB), its top-level field names, how many items, whether it holds the requested object id, how many of the owner's marks, and whether it names the owner or the actor. Names and counts only, never a value. (2) Fields that change on every request (`timestamp`, `request_id`, `took`...) are left out when answers are compared: the app stamped every answer to the second, so identical answers looked different and a shared settings page fell through to "unexpected" instead of "may be shared". The no-login check and the privileged check compare the same way. (3) Ruled out, reason `not_returned`: the request names an object id the owner's answer holds, and the actor's whole answer (never one cut at 4 KB) holds neither that id nor anything tying it to the owner, like an app that ignores `filter[id]` and lists the actor's own record. (4) Inconclusive, reason `no_baseline`: the owner's own answer has nothing in it (every value null or empty, once `success`, `status` and per-request fields are set aside), so there's nothing that could have leaked; this also keeps (2) from ever reading two empty answers as "the same object"

> v0.8.0, from the first gym baseline (crAPI and Juice Shop; 2 of 4 known bugs proven, 0 false alarms): three gaps closed in the access check. (1) A login token nested in the answer is read: `token_field = "authentication.token"` (Juice Shop). (2) When the no-login request gets the owner's data, and that answer names the owner's login **email**, it's confirmed as missing authentication (reason `no_login`) instead of "public"; a username never counts, since usernames are often public by design, and a page without the owner's email stays "public". (3) Another account refused with any 4xx but 408/429, with an answer that differs from the owner's and doesn't name the owner, is ruled out with the status named (Juice Shop answers 400). The privileged-function check reads nested tokens too.

## What it proves

AKASHI reads the typed fields MONOMI writes since v1.15.0, so it knows what each
lead is without reading its text.

| MONOMI lead | How AKASHI proves it | Touches the target? |
|---|---|---|
| `takeover` (claimable service) | Re-check now that the dangling CNAME still points at the deleted target and that the target still doesn't exist, on both DoH resolvers. Never claims the name. | No — DNS only |
| `takeover_unknown` | The same DNS re-check, plus a registry (RDAP) lookup: if the target's domain is registered, an attacker can't claim it (ruled out); otherwise inconclusive, since claiming a domain is a human decision | No — DNS + registry |
| `around_cdn` | One request to the fronted host through the CDN, one to the origin IP with the same `Host` header; compare the responses. A stock default page or a short generic title never counts as a match | Yes — one request each |
| `exposed_file` (v0.6.0) | For each file found (up to 5): three made-up paths on the host, then the file, judged by MONOMI's own content check. Confirmed if any is still the real file; ruled out only when all are gone | Yes — four requests per file |
| `dangling_ns` (v0.7.0) | Re-check over DoH that the zone is still a broken delegation (fixed: ruled out). Then one non-recursive NS query to a nameserver of the parent zone, for the exact nameservers it's delegated to, and an RDAP lookup of each one's domain. Never confirmed: a nameserver on an unregistered domain is inconclusive with "confirm by hand", and registered ones say who runs them (Route 53: a large pool, impractical) | No — DNS + registry, plus one query to the parent zone's nameserver (named in the evidence) |
| `email_spoofing` | Fresh SPF / DMARC / DKIM lookup. The evidence names the SPF `all` rule, the DKIM selectors found and whether DMARC reports (`rua=`) are collected, and the fix is built from that setup (v0.1.3): reports first, what's already in place, the senders SPF lists, then enforce | No — DNS only |

Every verdict is **confirmed**, **ruled out**, or **inconclusive** (the default),
and carries its evidence.

**Fixes fit the target (v0.1.3).** An email fix is built from what the live
check found, by code: a domain with SPF and DKIM but no DMARC reports is told to
collect reports first and that SPF and DKIM are already in place; a domain that
says it sends no mail (`v=spf1 -all`, no DKIM) can go straight to `p=reject`; a
domain with neither is given both paths. Only hostname-like `include:` names
from the target's SPF record ever reach the fix text. The facts behind a fix are
saved on the verdict (`facts`) in the proof history; history from before v0.1.3
keeps the general steps.

## Install

Requires Python 3.14+. AKASHI imports MONOMI as a library, pinned to the release
whose contract test locks the fields AKASHI reads.

```bash
git clone https://github.com/Nullx33/akashi.git
cd akashi
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -e .
```

## Use

```bash
# Show what would be checked to prove a scan's leads. Sends nothing.
akashi plan scan.json --scope scope.txt

# Run the checks after a typed yes. The passive ones always run; the active
# one (around the CDN) runs only for hosts the scope allows. Records each
# verdict, with its evidence, to an append-only history per target.
akashi verify scan.json --scope scope.txt

# Some bug bounty programs want an identifying header on active traffic. Put it
# in a file (one "Name: value" per line); it's hashed, shown in the plan, and
# sent on the active requests only.
akashi verify scan.json --scope scope.txt --research research.txt

# After fixing a confirmed lead, re-run its check to prove it's closed. Only
# leads that were confirmed before are re-checked; each reports fixed, still
# open, or unclear, and the result is appended to the proof history. Leads are
# matched by what they're about (rule + targets), not their id, so a fresh scan
# taken after the fix works too.
akashi recheck scan.json --scope scope.txt
```

`scan.json` is a MONOMI scan saved with `monomi --json`, from MONOMI v1.15.0 or
newer. `--scope` is a scope file in MONOMI's format; the active check (going
around the CDN) only runs against hosts it allows, and is shown as blocked
without it. The passive checks (DNS and registry) never contact the target, so
they need no scope.

### As a library (v0.2)

The s33k pipeline (`s33k vet`) calls AKASHI directly. All three functions are
quiet (they print nothing) and use the same scope, plan and proofs as the
`akashi` command:

```python
from akashi import api

p = api.plan("scan.json", scope_path="scope.txt")      # what it would check; sends nothing
out = api.prove_passive("scan.json")                    # DNS / registry only, never the target
out = api.prove_active("scan.json", "scope.txt", approved_ids=["L2"])
```

`prove_passive()` runs without asking, because its checks never contact the
target; the `akashi verify` command still asks first. `prove_active()` never
decides anything itself: it needs a usable scope file and runs only the leads
the caller lists in `approved_ids` that the plan marked ready, so the caller
must show the plan and get a person's yes first. Every verdict goes into the
proof history, so `akashi recheck` works on them. What these return is locked
by `tests/test_api.py`.

`prove_active(..., via="mcp", approval="<id>")` (v0.2.2) marks every
`scans/active.log` line of that run with where it came from: s33k uses it for
an active proof an agent asked for and a person approved in a terminal
(`s33k approve`), so the log ties each request to its approval. The default is
`via="cli"`, with no approval.

## Known limits

- **Origins that require SNI.** The origin request goes to a bare IP, so it can't
  send the site's name during the TLS handshake. Origins that insist on it fail
  the handshake, and the verdict is **inconclusive** ("check by hand"), never
  ruled out. A real bypass can hide here.
- **Firewalls that drop.** The usual fix for going around the CDN is a firewall
  that only lets the CDN in. If it *drops* other traffic, the origin just goes
  silent, and a timeout can't prove anything (a slow server looks the same), so
  re-check says **unclear (likely firewalled)** instead of fixed. Set the
  firewall to *reject* instead (ufw: `reject`, not `deny`): a refused
  connection reads as **fixed**.
- **Default pages.** If the origin answers with a stock page ("Welcome to
  nginx!"), AKASHI can't tell whether it would serve the site, so it says
  inconclusive instead of guessing either way.

- **Exposed files behind a WAF.** A host that refuses AKASHI on every path
  (made-up ones too) can't show whether a file was removed, so the verdict is
  **inconclusive**, never ruled out. Run it with the research header the
  program asks for, or check by hand.

## Guardrails

- Active checks are fail-closed: no scope, no active check.
- The plan is shown in full and sent only after a typed `yes`.
- Only the approved plan is sent — no newly found hosts, no extra URLs.
- Every active request is logged to `scans/active.log` before it goes out,
  with `via` (`cli`, or `mcp` plus the approval id when s33k ran it).
- A partial result is **inconclusive**, never "confirmed".
- Through the library, active checks run only for lead IDs a person approved
  (`approved_ids`), only inside scope, and never without a scope file.

## Licensing

Copyright (c) 2026 Nullx33.

From v0.6.1 on, AKASHI is licensed under the **GNU Affero General Public License v3.0 only** (AGPL-3.0-only); see [LICENSE](LICENSE). Versions before v0.6.1 were released under the MIT License and stay under it.

In short: you can use, study, change and share it. If you share a changed version, or run one as a network service other people use, you must make its source available to them under the same license. This is a summary; the LICENSE text is what counts.

Outside contributions need a contributor license agreement (CLA), so Nullx33 can keep licensing the project as a whole. Open an issue and ask before sending a pull request.
