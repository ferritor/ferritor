---
title: 'Dynamic secrets: PostgreSQL'
description: 'Setting up a PostgreSQL server for ferritor to make logins on: its admin role, the group, pg_hba.conf, the target in ferritor.toml, and how a login ends.'
seo:
  title: 'Dynamic PostgreSQL logins with ferritor'
---

What's PostgreSQL's own about [dynamic secrets](/guides/dynamic-secrets):
read that first for roles, grants and leases. A lease here is a database
role with a password, a member of a group whose privileges it has.

## 1. Set up the database

PostgreSQL 16 or later. ferritor needs a role of its own there, which can
create roles and add them to the groups you name: never a superuser. Run
this in the database the logins are for (`orders` below), since the grants
on a schema hold only in the one they were made in:

```sql
-- What the application may do: a group, nobody logs in as it.
CREATE ROLE orders_app NOLOGIN;
GRANT USAGE ON SCHEMA public TO orders_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO orders_app;
-- For `serial` columns, whose inserts use a sequence.
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO orders_app;

-- Who ferritor connects as.
CREATE ROLE ferritor_admin LOGIN CREATEROLE PASSWORD 'a long random one';
-- It may put logins in the group; it doesn't have the group's privileges
-- itself (it could give them to itself, so guard its password).
GRANT orders_app TO ferritor_admin WITH ADMIN OPTION, INHERIT FALSE, SET FALSE;
```

Every login ferritor makes is a member of the group and acts as it
(`SET role`), so a table an application creates belongs to the group and
stays when the login goes.

ferritor connects directly, not through a connection pooler, over TLS: the
server's certificate must be valid for the `host` below. `pg_hba.conf`
must let in `ferritor_admin` from the ferritor servers, and the logins
from wherever the applications run: their names differ each time, so match
them by group (`+orders_app`). Use `scram-sha-256` for the logins: the
database checks a login's expiry for passwords only, so under `trust`,
`peer` or a certificate method an expired one still gets in until it's
dropped.

PostgreSQL 19 warns at every login whose password expires within a week,
which these always do. If your applications log it, set
`password_expiration_warning_threshold = 0` on the server.

Then [store the admin role's password](/guides/dynamic-secrets#1-set-up-the-database)
in ferritor, here at `infra/orders-db/admin`.

## 2. Add the target and its roles

In every server's `ferritor.toml`, alike:

```toml
[[dynamic.postgres]]
name = "orders"
host = "orders-db.internal"
database = "orders"
username = "ferritor_admin"
password_secret = "infra/orders-db/admin"
ca_file = "/etc/ferritor/orders-db-ca.pem"

[[dynamic.postgres.role]]
path = "orders/db/app"
member_of = "orders_app"
ttl_minutes = 60
max_ttl_minutes = 1440
```

`member_of` is the group its logins join. Every key and default:
[configuration](/reference/configuration#dynamic-secrets). Then
[grant `issue`](/guides/dynamic-secrets#3-grant-it) on the path, and issue
once to test it.

## The login

`ferritor lease issue` answers `engine: postgres`, with `username`,
`password`, `host`, `port` and `database`. The user name is `fe_`, the last
segment of the role's path (its first 20 characters, in lower case, `_` for
anything but letters and digits) and the lease's id without its dashes, so a
name in the database's log leads to its lease.

- **At its expiry** the database itself refuses new sessions (`VALID
  UNTIL`), whatever ferritor's state. The open ones go on until a server
  closes them.
- **When it's dropped**, whatever the login owns itself (its application ran
  `RESET ROLE` first) goes to the group.

## Rotating the admin password

Change it in the database (`ALTER ROLE ferritor_admin PASSWORD …`), then
`ferritor put` the new one. In between, issuing fails and revocations wait.

## Troubleshooting

**`TARGET_REFUSED`**: a wrong admin password, no `CREATEROLE`, no admin
option on `member_of`, or no such group. The server's log has PostgreSQL's
answer. The other reasons are [every database's](/guides/dynamic-secrets#troubleshooting).

**A login that can't be dropped** though the database answers, usually
owns objects or has privileges in another database of the same server than
the target's `database`: ferritor cleans up only in that one. The login
can't be used any more. As a superuser in the other database, run
`REASSIGN OWNED BY "fe_…" TO orders_app; DROP OWNED BY "fe_…";`, and the
next try drops it.
