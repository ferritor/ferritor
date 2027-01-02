---
title: 'Dynamic secrets'
description: 'Database logins made for one caller, with a lease: how targets, roles and leases work, granting, issuing, renewing and revoking.'
seo:
  title: 'Dynamic secrets in ferritor: database logins with a lease'
---

A dynamic secret isn't stored: ferritor makes it when a caller asks, for
that caller alone, and takes it away when its **lease** ends. It's a login
on a database, a user name and a password. A leaked one stops working on
its own, and the database's log names a login that leads to one lease, and
so to one caller.

This page covers what's the same for every database. Setting one up, and what's
particular about its logins, is on its own page:

| Database | In `ferritor.toml` | Set it up |
|---|---|---|
| PostgreSQL 16 or later | `[[dynamic.postgres]]` | [PostgreSQL](/guides/dynamic-secrets/postgresql) |

Three words come up throughout:

- A **target** is a database server ferritor makes logins on.
- A **role** is what can be issued there. It has a path
  (`orders/db/app`), which policies grant `issue` on, and names what its
  logins may do in the database. Nothing is stored at its path.
- A **lease** is one login's life: who has it and until when. Its holder
  can renew it, up to a limit, or give it up early.

Targets and roles are in `ferritor.toml` alone, never in an API: whoever
may write secrets or policies can't point ferritor at another database or
give a login more privileges.

The [agent](/guides/agent) and the [CSI provider](/guides/csi) don't issue
dynamic secrets yet: an application asks for its login through the gRPC or
JSON API, or a script does with the CLI.

## 1. Set up the database

ferritor connects to each target as an admin of its own there, which can
make logins and give them the privileges you chose, and is never a
superuser. The target's page has the statements.

Its password is stored in ferritor, as any secret. The server reads it
itself: nobody needs a grant on it.

```sh
ferritor put infra/orders-db/admin < admin-password.txt
```

The namespace (`infra`) must exist. The value is used exactly as stored,
so the file must hold no newline at its end.

ferritor connects over TLS, and the server's certificate must be valid for
the target's `host`.

## 2. Add the target and its roles

Targets go in every server's `ferritor.toml`, alike, each with its roles
below it: the target's page has an example, and every key and default is in
the [configuration](/reference/configuration#dynamic-secrets) reference.
They're reloaded with the rest of the file. The database isn't contacted until
something is issued, so issue once to test it.

**Finish the rolling upgrade first.** A server older than 1.6 refuses to
start (or to reload) with `[dynamic]` in its file or `issue` in a
`[[policy]]`, and neither issues nor revokes.

## 3. Grant it

```toml
[[policy]]
name = "apps/orders"
identity = "apps/orders"
actions = ["issue"]
paths = ["orders/db/app"]
```

`issue` covers issuing, and renewing and revoking one's own leases.
`revoke` on the path shows who has leases there and revokes anyone's: for
the people who [cut someone off](#cut-someone-off), and it issues nothing.
The grants on secrets (`read`, `write`, `delete`, `list`, `label`) give
nothing on a role or its leases, nor `issue` and `revoke` on a secret.

A policy taken away stops new leases and renewals, but not the logins
already issued: they run to their expiry unless you
[revoke them](#cut-someone-off). The same goes for a client certificate
that's revoked or expires.

## Issue, renew, revoke

```console
$ ferritor lease issue orders/db/app
username: fe_app_0199c2d47a1b7c3e8f00112233445566
password: …
host: orders-db.internal
port: 5432
database: orders
engine: postgres
lease: 0199c2d4-7a1b-7c3e-8f00-112233445566
expires: 2026-12-27T11:00:00Z
```

The password is shown this once and stored nowhere: lost, issue again.
`--format json` prints what the JSON API answers.

```sh
ferritor lease renew orders/db/app 0199c2d4-7a1b-7c3e-8f00-112233445566
ferritor lease revoke orders/db/app 0199c2d4-7a1b-7c3e-8f00-112233445566
ferritor lease list orders            # every role below orders/
```

An application does the same over the [JSON API](/reference/http-api#dynamic-secrets)
or gRPC (`DynamicService`):

- **Issue once per instance**, at its start, and keep the login for its
  connection pool. Each one takes a place under the role's `max_leases`.
- **Renew** at about half its life. A renewal moves the expiry to
  `ttl_minutes` from now, never past `max_ttl_minutes` after the issue;
  the login and its password stay the same. If one fails because the
  database is away, renew again: the lease may show the later expiry
  already, but the login still ends at the earlier one.
- **Issue again** once a renewal no longer moves the expiry, or answers
  `NOT_FOUND`: open new connections with the new login, then close the old
  ones. Do it before the old lease ends, which closes them.
- **Revoke** when it stops, or its lease stays until it expires.

## When a lease ends

At its expiry or a revocation, a server closes the login's sessions and
drops it.

- **Revoked by a caller**: at once. If the database can't be reached
  then, the answer says it's pending, and the servers keep trying. Until
  they succeed, the login may still work. A [stranded
  lease](#changing-the-configuration) is pending too, but trying doesn't
  help there: the audit log's entry has `"stranded": true`.
- **Expired**: any unsealed server closes its sessions and drops the
  login, normally within 10 seconds. PostgreSQL itself refuses new sessions
  from that moment, whatever ferritor's state. A login that
  can't be dropped is tried again after a minute, then less and less
  often, at most 10 minutes apart.

**While every server is sealed**, nothing is issued, renewed or revoked:
the admin password is a secret like any other. Logins already issued work
until their expiry, and sessions already open stay open until a server is
unsealed. Sealing ferritor is not a way to cut a database's users off.

### Cut someone off

```sh
ferritor lease list orders/db/app
ferritor lease revoke orders/db/app LEASE --any
```

Both take `revoke` on the path.

Take their `issue` grant away first, or they issue another.

## Changing the configuration

- **Removing or renaming a target** strands its leases: no server knows
  where to drop their logins any more. **Pointing one at another database
  server** (`host`, `port`, `database`) strands them too: each lease
  remembers where its login was made, and one that isn't found at the new
  address stays. The address is compared as written: `DB.internal` for
  `db.internal`, or the IP address for the name, is another one. If it's
  the same server moved, its roles with it, the logins are found there and
  dropped as usual. Revoke them first (or remove its roles, and the target
  once `ferritor lease list` is empty).
- **Stranded leases** show in the `ferritor_dynamic_leases_overdue` metric
  once they expire, and count towards `max_leases`. Putting the target
  back gets them dropped. If the old server is gone for good, forget each
  one, once it ended:

  ```sh
  ferritor lease revoke orders/db/app LEASE --any   # if it's still live
  ferritor lease forget orders/db/app LEASE
  ```

  `forget` takes the admin action
  [`forget_lease`](/guides/policy#actions), on a server whose config is up
  to date. It refuses a lease whose target the config still has where it
  was. For a target moved, it looks for the login at the new address first,
  drops it if it's there, and forgets nothing if that server can't be
  reached. A login still on the old server is yours to end: the command
  prints its name and address, and the audit log keeps them.
- **Removing a role** stops new leases and renewals; the ones it has
  still end as they should.
- **Changing a role** (with the `[[policy]]` it came with, or neither)
  applies to new leases, and `ttl_minutes` to renewals
  too. Logins already made keep the privileges they have.
- **Rotating the admin password**: change it in the database, then
  `ferritor put` the new one. In between, issuing fails and revocations
  wait.

## Troubleshooting

The caller learns only what kind of failure it was; the server's log has
the database's answer.

| Reason | Meaning |
|---|---|
| `TARGET_UNAVAILABLE` | the database couldn't be reached, its certificate wasn't accepted, or it didn't answer in time |
| `TARGET_REFUSED` | it refused: a wrong admin password, or the admin lacks a right or the role names something that isn't there ([PostgreSQL](/guides/dynamic-secrets/postgresql#troubleshooting)) |
| `TARGET_PASSWORD` | `password_secret` isn't stored, or can't be read |
| `LEASE_NOT_STRANDED` | `ferritor lease forget` on a lease that hasn't ended, or whose target the server's config still has: revoke it instead |
| `TOO_MANY_LEASES` | the role has `max_leases` leases, those still being dropped included: list them, revoke what's unused, or raise it |
| `NOT_FOUND` | the server reached has no such role (is its config the same as the others'?), or no such live lease is the caller's |

What's audited: [audit log](/operations/audit). What to alert on:
[monitoring](/operations/monitoring#what-to-alert-on). What an attacker could do
with a target: [security model](/concepts/security).
