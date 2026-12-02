# pgEdge SafeSession

pgEdge SafeSession is a PostgreSQL extension that enforces
read-only sessions for specified database roles. It provides
defense-in-depth protection using executor and utility hooks
to block all write operations, DDL, and other potentially
dangerous commands.

## Features

- Block DML (INSERT, UPDATE, DELETE, MERGE) for restricted
  roles
- Block DDL (CREATE, ALTER, DROP, TRUNCATE, etc.)
- Block COPY FROM and COPY TO PROGRAM
- Block GRANT/REVOKE, VACUUM/ANALYZE
- Block volatile C-language function execution (which can
  bypass the executor)
- Prevent tampering with read-only GUC settings
- Role membership inheritance: members of restricted roles
  are also restricted
- Superuser exemption: superusers are never restricted, even
  if they are members of restricted roles; a superuser login
  on `delegating_roles` is the exception, judged by the role
  each request acts as
- Session-user anchored: SET ROLE cannot escape restrictions
  (a delegating session is judged by the role it acts as)
- Delegating sessions: a pooled login role, such as
  PostgREST's, is judged by the role each request acts as
- Configurable protection layers via GUCs

## Requirements

- PostgreSQL 14 or later
- Must be loaded via `shared_preload_libraries`

## Installation

### Build from Source

```bash
make
make install
```

### Configure PostgreSQL

Add the extension to `shared_preload_libraries` in
`postgresql.conf`:

```
shared_preload_libraries = 'pgedge_safesession'
```

Restart PostgreSQL for the change to take effect.

### Create the Extension (Optional)

The extension is fully functional once loaded via
`shared_preload_libraries`. Running `CREATE EXTENSION` is
optional, but registers it in the `pg_extension` catalog
so it appears in `\dx` output:

```sql
CREATE EXTENSION pgedge_safesession;
```

## Configuration

All GUCs are SUSET parameters (only superusers can modify
them).

Each list of roles is a comma-separated list of names.
Spaces around a name are ignored, and a name not in double
quotes is read in lower case. A role named `Mixed` must be
written `"Mixed"`; written `Mixed`, it is read as `mixed`
and protects nothing. In SQL, write the whole list as one
string in single quotes, such as
`SET pgedge_safesession.read_only_roles = '"Mixed", other'`.
Written `SET ... = "Mixed"`, the double quotes are taken by
SQL, and the name is read as `mixed`.

A list that does not parse is refused by `SET` and
`ALTER SYSTEM`. In the configuration file, it stops the
server from starting; at a reload, PostgreSQL keeps the
previous value and logs the error. A `pgedge_safesession`
setting name the extension does not know, such as a
misspelled one, also stops the server from starting, and
is refused by `SET`, `ALTER SYSTEM`, `ALTER ROLE` and
`ALTER DATABASE` on every PostgreSQL version. `RESET` and
`SET ... TO DEFAULT` still work, so a saved name can be
removed. A name added to the configuration file and
applied with a reload is not refused: the server keeps
running without it, and its next start fails. The same
check runs in single-user mode and, on PostgreSQL 15 and
later, for `postgres -C` of a computed setting.

Before upgrading from an earlier release, look for such
names; PostgreSQL 14 could save one with `ALTER SYSTEM`:

```sql
SELECT sourcefile, sourceline, name
FROM pg_file_settings
WHERE name ILIKE 'pgedge_safesession.%';
```

Before going back to an earlier release, remove the
settings it does not know. If the server does not start,
start it with `-c shared_preload_libraries=''`, remove the
setting with `ALTER SYSTEM RESET`, and start it again.

A role name that does not exist is accepted, since the
role may be created later. `SET` warns about it, and a
name from the configuration file is reported in the
server log once in each session that looks the names up,
and again after a list changes.

### `pgedge_safesession.read_only_roles`

A comma-separated list of PostgreSQL role names whose
sessions will be restricted to read-only operations.

```sql
ALTER SYSTEM SET pgedge_safesession.read_only_roles =
    'readonly_user, reporting_role';
SELECT pg_reload_conf();
```

Any session authenticated as one of these roles, or as a
role that is a member of one of these roles, will be
restricted to read-only operations. A session of
`delegating_roles` is judged by the role it acts as
instead; see [Delegating Sessions](#delegating-sessions).

### `pgedge_safesession.roles`

The old name of `read_only_roles`, which keeps working. A
role on either list is restricted.

Releases 1.0 and 1.1 know only `roles`. They ignore
`read_only_roles`, `delegating_roles` and
`acting_read_only_roles` with a warning, so after going
back to one of them, roles on `acting_read_only_roles` can
write again. Listing them on `roles` instead makes every
request through the login role fail, because those
releases judge a session by the login role's memberships.
They cannot make only API requests read-only.

### `pgedge_safesession.delegating_roles`

Default: empty

Login roles that switch into another role for each
transaction, such as PostgREST's authenticator. A session
whose login role is one of these roles itself, not a
member of one, is judged by the role it acts as, not by
the login role's own memberships. See
[Delegating Sessions](#delegating-sessions).

Name the exact login role. A member of it, or the same
role after a rename, is an ordinary session, and
`acting_read_only_roles` does not apply to it. A superuser
login role on this list is judged the same way. Do not
give the login role a role at login, such as with
`ALTER ROLE ... SET role`: its sessions then start
switched, and if that role is read-only, every request
fails.

### `pgedge_safesession.acting_read_only_roles`

Default: empty

Roles that are read-only when a delegating session acts as
them, or as a member of one. Only delegated requests are
affected: a person who logs in directly as a member of the
same role can still write. Use `read_only_roles` for a
role that must never write, however it is reached.

It has no effect unless `delegating_roles` is set; the
server log says so.

### `pgedge_safesession.require_where_roles`

Default: empty

Login roles whose `UPDATE` and `DELETE` must have a
`WHERE` clause. A session is covered when the role it
logged in as, or its session user, is one of these roles or
a member of one that can act as it. Such a session has an
`UPDATE` or `DELETE` with no `WHERE` clause refused, with
SQLSTATE 21000 and `UPDATE requires a WHERE clause` (or
`DELETE`). PostgREST answers it with 400. Set it to the
pool's login role, such as PostgREST's authenticator, so
that one API call with no filter cannot change or delete a
whole table.

- It also applies inside `WITH` queries and in functions
  the session calls, `SECURITY DEFINER` ones included, so
  an app function with an unfiltered `DELETE` stops
  working for these logins.
- `SET ROLE` changes neither role, so it does not change
  whether a session is covered. `SET SESSION AUTHORIZATION`
  changes the session user: a superuser that switches into
  a listed role is covered from then on, and a listed
  superuser pool that switches to an unlisted role is still
  covered, because the role it logged in as still counts.
  So is a superuser that is listed by name. A superuser
  does not count as a member of a listed role.
- On PostgreSQL 16 and later, a member counts only if it
  can `SET ROLE` to the listed role. The `ADMIN`-only
  membership PostgreSQL gives a `CREATEROLE` role over a
  role it creates does not count.
- A read-only session's `UPDATE` or `DELETE` gets the
  read-only error instead, which PostgREST answers with
  405. It is refused as soon as it is parsed or planned, so
  no unchecked plan is kept for later, once the session can
  write.
- A cached plan is checked again when the setting, a role's
  memberships, the database's owner or the session user
  changes, even a change of session user made in the middle
  of a statement with `set_config()`. A plan made earlier in
  the same transaction, such as by a SQL function that plans
  all its statements before it runs them, is refused when it
  runs once the rule applies.
- Any `WHERE` clause counts, even `WHERE true`. This
  guards against mistakes; row-level security still
  decides which rows a request can change.
- A view's own `WHERE` does not count as the statement's.
- Unlike safeupdate, an `UPDATE` or `DELETE` with no
  `WHERE` that a rule adds, or that a plain `EXPLAIN`
  shows, is refused too. Creating a SQL function whose
  body has one is refused while `check_function_bodies` is
  on.
- Not covered: `MERGE` and `TRUNCATE`, which PostgREST
  never sends, and an unfiltered `UPDATE` or `DELETE` on a
  view with its own `WHERE` inside a `BEGIN ATOMIC`
  function.

### `pgedge_safesession.locked_setting_prefixes`

Default: `request`

Setting prefixes whose settings a delegated request cannot
change after the role switch. PostgREST puts the request's
claims, method, path and headers under `request`, and
row-level security policies and functions such as
`auth.uid()` trust them. See [Role Lock](#role-lock).

Each entry is one or more names joined by dots, such as
`request` or `app.user`, with no trailing dot. An entry
covers every setting under it: `app.user` covers
`app.user.id`, not `app.username`. The settings the pool
sets under these prefixes are held, and no other setting
under them, new or defined by another extension, can be
set after the switch. Only custom settings, whose names
have a dot, are covered. An empty list holds no settings;
the role is still locked. Do not list a prefix that a
library uses for its own settings; see
[Role Lock](#role-lock).

It has no effect unless `delegating_roles` is set.

### `pgedge_safesession.block_dml`

Default: `on`

Block INSERT, UPDATE, DELETE, and MERGE for restricted
roles.

### `pgedge_safesession.block_ddl`

Default: `on`

Block DDL and other utility commands for restricted roles.
Uses a whitelist approach: only explicitly allowed
statements (SELECT, EXPLAIN, transaction control, SET,
SHOW, LISTEN/NOTIFY, cursors, DO blocks) can execute.

### `pgedge_safesession.block_c_functions`

Default: `on`

Block C-language function execution for restricted roles.
By default, only **volatile** C functions are blocked.
IMMUTABLE and STABLE C functions (such as PostGIS geometry
operations or pgvector distance operators) are allowed
since they promise no side effects.

### `pgedge_safesession.block_all_c_functions`

Default: `off`

When enabled, blocks **all** C-language functions
regardless of volatility. This provides stricter
protection at the cost of blocking read-only extension
functions. Only applies when `block_c_functions` is on.

## What is Blocked

For restricted sessions (with all protections enabled),
the following operations are blocked:

- **DML**: INSERT, UPDATE, DELETE, MERGE (PostgreSQL 15+),
  including data-modifying CTEs
  (`WITH c AS (INSERT ... RETURNING ...) ...`)
- **DDL**: CREATE, ALTER, DROP, TRUNCATE, and all other
  schema modification commands
- **COPY FROM**: data import (COPY TO is allowed)
- **COPY TO PROGRAM**: program execution via COPY
- **CREATE TABLE AS / SELECT INTO**: table creation from
  queries, including their `EXPLAIN ANALYZE` forms
- **EXPLAIN ANALYZE of a writing statement**: it executes
  the statement, so it is treated as a write
- **GRANT / REVOKE**: privilege modifications
- **VACUUM / ANALYZE**: maintenance commands
- **CHECKPOINT**: forces heavy I/O and emits WAL
- **Two-phase commit**: PREPARE TRANSACTION, COMMIT
  PREPARED, ROLLBACK PREPARED
- **Side-effecting functions**: volatile functions in
  untrusted languages (C, internal, or an untrusted PL
  such as `plpython3u`), plus any volatile built-in
  (`pg_catalog`) function that is not on a small allow-list
  of built-ins confirmed to have no observable side effect
  (`random()`, `clock_timestamp()`, and similar). A volatile
  built-in is blocked by default; only functions verified
  harmless are exempted, so a new PostgreSQL release that
  adds a side-effecting built-in is blocked automatically.
  A `DO` block or `CALL` in an untrusted language is
  blocked for the same reason. Arguments count as part of
  the statement, so a blocked function is rejected whether
  it is called directly, passed as a `CALL` argument, or
  passed as an `EXECUTE` parameter (including through
  `EXPLAIN EXECUTE` and `CREATE TABLE AS ... EXECUTE`). A
  function reached only indirectly, through a view body, a
  row-level security policy's `USING`/`WITH CHECK` qual, or
  a domain `CHECK` constraint, is rejected the same way as a
  direct call. For a domain this holds however the coercion
  that runs the constraint is reached: a cast, a prepared
  statement's declared parameter type, a parameter bound
  over the extended query protocol, a PL/pgSQL variable's
  declared type, or a function's `RETURNS` type.
- **Fast-path function calls**: the protocol behind libpq's
  `PQfn`, which the large-object client API is built on. It
  bypasses the parser and planner entirely, so the same
  function policy is applied to it directly.
- **Exclusive locks**: LOCK TABLE with modes above
  ROW SHARE
- **GUC tampering**: any attempt to relax
  `transaction_read_only` or `default_transaction_read_only`,
  whether by setting one of them to a false value, by
  RESET or SET TO DEFAULT, or through SET TRANSACTION READ
  WRITE and SET SESSION CHARACTERISTICS AS TRANSACTION READ
  WRITE

## What is Allowed

- **SELECT**: all read queries, including those using
  WHERE clauses, aggregates, and built-in functions
- **EXPLAIN**: query plans. Plain EXPLAIN only plans and
  is always allowed; EXPLAIN ANALYZE is allowed only when
  the statement it runs does not write.
- **Transaction control**: BEGIN, COMMIT, ROLLBACK,
  SAVEPOINT
- **SET / RESET**: non-protected GUC changes
  (e.g., work_mem)
- **SET TRANSACTION**: ISOLATION LEVEL and READ ONLY
  (tightening the transaction is allowed)
- **SET CONSTRAINTS**: it only changes when the
  transaction's deferred checks run; PostgREST sends it to
  roll a request back
- **Asserting read-only**: setting `transaction_read_only`
  or `default_transaction_read_only` to on, which asks for
  the state that is already enforced. Clients that assert
  read-only on every connection they open, such as a
  connection pool with writes disabled, therefore work
  against restricted roles.
- **SHOW**: display settings
- **LISTEN / NOTIFY**: notification channels
- **Cursors**: DECLARE, FETCH, CLOSE
- **Connection-pooler resets**: DISCARD ALL, DISCARD
  PLANS, and RESET ALL (they cannot relax the restriction,
  which is re-asserted per statement)
- **DO blocks and CALL**: in a trusted language (PL/pgSQL,
  SQL, ...); any write inside is caught by the executor
  hook
- **PL/pgSQL and SQL functions**: read-only functions
  execute normally; any write attempt inside a function
  is caught by the executor hook, and a blocked function
  called from a SQL function body is rejected before the
  call runs
- **IMMUTABLE/STABLE functions**, and harmless volatile
  built-ins such as `random()` and `clock_timestamp()`

## Security Model

### Session User is the Anchor

The session user identity (set at connection time) is the
primary check. Even if a restricted user executes
`SET ROLE` to assume another role, the session user remains
restricted. This prevents bypass via role switching.
A delegating session is the exception; see
[Delegating Sessions](#delegating-sessions).

### Delegating Sessions

A connection pool such as PostgREST logs in as one role
and, for each request, switches into the role the request
acts as with `SET LOCAL ROLE` or `set_config('role', ...,
true)`. The login role is a member of every role a request
can act as, so its memberships say nothing about the
request. When the login role is listed in
`delegating_roles`:

- The pool's own statements, before it switches, are not
  read-only.
- After the switch, the request is judged by the role it
  acts as. A role on `read_only_roles` or
  `acting_read_only_roles`, or a member of one, makes the
  request read-only, and so does the login role itself on
  `read_only_roles`. A request that switches into the login
  role itself is judged the same way, by that role's
  memberships too, so it is read-only if the login role is
  a member of a listed role.
- Inside a SECURITY DEFINER function the request is still
  judged by the role it switched into, so the function's
  owner cannot lift the restriction. A SECURITY DEFINER
  function owned by a role on `read_only_roles`, or a
  member of one, is read-only inside, as in any session.

A read-only delegated request may call `set_config()` on a
`response.*` setting, such as `response.status` or
`response.headers`, when the name is written in the
statement, the third argument is written as `true`, and
the statement is a simple one that reads no table: no
`UNION`, `INTERSECT` or `EXCEPT`, no function or `VALUES`
list of more than one row in `FROM`, no window function
and no `GROUPING SETS`. Examples are
`SELECT set_config(...)`, `PERFORM set_config(...)` in
PL/pgSQL, and a SQL function called the way PostgREST
calls a function. PostgREST reads these settings to set
the HTTP status and headers. To use a value read from a
table, read it into a variable first, then pass the
variable to `PERFORM set_config(...)`.

Any other `set_config()` call is still refused. That
includes one in a PL/pgSQL assignment, `RETURN` or `IF`
(such as `v := set_config(...)`), which PL/pgSQL runs
outside any statement; one in the arguments of `CALL` or
`EXECUTE`; one in a polymorphic SQL function; and one
whose name is cast to a type other than `text`. A function
that sets other settings, such as `app.*` names, with
`set_config()` fails in a read-only request; use
`SET LOCAL` instead, for example
`EXECUTE format('SET LOCAL app.x = %L', v)`.

The pool must switch role before it binds a statement of
the request or opens a cursor for it; PostgREST does. Each
switch into a read-only role discards the connection's
cached plans, so every role's prepared statements and
PL/pgSQL plans are planned again. A pool that switches
with SQL `PREPARE` and `EXECUTE` sent as a simple query
gets an error on each read-only request; switch with the
protocol's prepared statements, `SET LOCAL ROLE`, or an
unprepared `set_config()`.

A request cannot switch role a second time in the same
transaction, or change its claims; see
[Role Lock](#role-lock).

### Role Lock

A delegating session may switch role once in each
transaction. The first change of role takes the lock, and
any later change in the same transaction is refused with
SQLSTATE 42501. PostgREST answers it with 403, or with 401
when the request has no token. Every way to change role is
covered: `SET ROLE`, `SET LOCAL ROLE`, `RESET ROLE`,
`set_config('role', ...)`, a function's `SET role` clause,
and `SET SESSION AUTHORIZATION` and its `RESET`. Setting
the same role again is refused too, and so is going from a
role set with `SET ROLE` back to no role, even when both
mean the same user. The next transaction starts with no
lock, so the next request on the connection works.

When the statement that switched role ends, every setting
the session already has under a prefix in
`locked_setting_prefixes` is held until the transaction
ends. It keeps its value, and `set_config()`, `SET`,
`SET LOCAL` and `RESET` on it are refused with SQLSTATE
42501.

No other setting under those prefixes can be set after the
switch either: not a new one, such as an older PostgREST
claim like `request.jwt.claim.org` that the pool did not
set, and not one another extension defines. This is
refused with SQLSTATE 42501 whichever way it is tried:
`set_config()`, `SET`, `SET LOCAL`, `RESET`, a function's
`SET` clause, a view or a function body, or `CREATE` or
`ALTER FUNCTION`, `ALTER ROLE` or `ALTER DATABASE ... SET`.
`RESET ALL` is refused too. A `set_config()` call whose
name is built at run time, or that PL/pgSQL runs as an
expression on its own (`v := set_config(...)`), is checked
when the statement ends, after its `AFTER` triggers, and
before `COMMIT`; such a setting then refuses the whole
transaction, so what the statement wrote is undone. A new
name is found even when PostgreSQL has already undone its
value, as at the end of a command such as `REFRESH
MATERIALIZED VIEW`, `CREATE INDEX` or `ANALYZE`. Until the
statement ends, code in it can read the value, so anything
it does that a rollback does not undo, such as calling
`nextval()` or writing through `dblink`, stays. Other
settings, such as `response.status` and
`response.headers`, can still change for the transaction.
When SafeSession cannot read a `set_config()` call before
it runs, the refusal says so: "cannot set a request setting
from a call checked only at run time". This happens when
the setting's name is not known when the statement is
planned, such as a name built at run time, when the call is
in a PL/pgSQL expression other than `PERFORM`, such as an
assignment, `IF` or `RETURN`, or in the arguments of `CALL`
or `EXECUTE`, or when the statement has a step SafeSession
does not read, such as `INSERT`, `UPDATE`, reading a table,
`UNION`, `GROUP BY`, a window function, `VALUES` or a
function in `FROM`. A name passed in as a parameter is
often known by then, so its refusal can give either
message. Once such a call has been set up on the
connection, even one the pool made before the switch, a
function's `SET` clause on a held name gets this message
too, in that request and every later one.

A request also cannot leave a setting change or a prepared
statement behind for the next request on the connection,
or for later sessions, through the commands and calls
below. A C function that changes a setting itself is not
always caught; see the limits further down. After the
switch, these are refused with SQLSTATE 42501:

- A change to any setting for the whole session: `SET`
  without `LOCAL`, `RESET`, `RESET ALL`, `SET SESSION
  CHARACTERISTICS`, or `set_config()` with `is_local`
  false or null, also with a name built at run time. `SET
  LOCAL`, including `SET LOCAL name TO DEFAULT`,
  `set_config(..., true)` and `SET TRANSACTION` still work.
- `PREPARE`, which would leave a prepared statement, and
  `DEALLOCATE`, which would remove one the pool uses. A
  client library that removes its own prepared statements
  with `DEALLOCATE` during a request is refused too, so
  turn off such a statement cache for the pool's login.
- `ALTER ROLE` and `ALTER DATABASE ... SET` or `RESET`,
  which would change the settings of later sessions.
- `LISTEN`, which would leave the connection listening.
  `UNLISTEN` still works.
- `DECLARE ... WITH HOLD`, which would leave the cursor
  open. A cursor without `WITH HOLD` still works.
- A function that takes an advisory lock for the session:
  `pg_advisory_lock`, `pg_advisory_lock_shared`,
  `pg_try_advisory_lock` and `pg_try_advisory_lock_shared`,
  in both forms, however they are called. The lock would
  outlast the request, so a later request on another
  connection that asks for the same lock in a mode that
  conflicts with it would wait or fail (shared requests do
  not conflict with each other), until a request on that
  connection let it go with `pg_advisory_unlock` or
  `pg_advisory_unlock_shared`, or the pool closed the
  connection.
  Use `pg_advisory_xact_lock` or
  `pg_try_advisory_xact_lock`, or for a shared lock
  `pg_advisory_xact_lock_shared` or
  `pg_try_advisory_xact_lock_shared`, which let go when
  the transaction ends. The `pg_advisory_unlock` functions
  still work. The planner itself calls an operator's
  function on a column's statistics to estimate a clause,
  so in a database that has an operator whose function
  takes such a lock, a request is planned without
  statistics after the switch, from default estimates.
  Any role that can create an operator can cause this,
  which needs only `CREATE` on a schema (`PUBLIC` has it on
  `public` in PostgreSQL 14 and earlier). The server log
  names the operator, once per backend. To find such
  operators:

    ```sql
    SELECT o.oid::regoperator AS operator, o.oprcode
    FROM pg_operator o JOIN pg_proc p ON p.oid = o.oprcode
    WHERE p.pronamespace = 'pg_catalog'::regnamespace
      AND p.proname IN ('pg_advisory_lock',
                        'pg_advisory_lock_shared',
                        'pg_try_advisory_lock',
                        'pg_try_advisory_lock_shared');
    ```

- A temporary object still there when the statement ends:
  a temporary table, view or sequence, or a function in
  `pg_temp`, however it was created, such as with
  `CREATE TABLE AS`, `SELECT ... INTO TEMP` or with
  `pg_temp` first in `search_path`. Its rows or its body
  would reach the next request, whoever sends it. The
  statement is refused when it ends, so what it wrote is
  undone, and an exception block in it cannot catch the
  error. `COMMIT` looks again at every object the
  transaction created, so one a later statement or an
  `AFTER` trigger cut loose, such as a partition it
  detached, an inheritance child it took out with `NO
  INHERIT` or a sequence no longer `OWNED BY` the table,
  is refused there.

A temporary table created with `ON COMMIT DROP` is dropped
at commit, so it may stay until then, and so may everything
that depends on it directly, which PostgreSQL drops with it:
its indexes, constraints and sequences, its partitions and
inheritance children, a function in `pg_temp` that takes
its row type, and a temporary view that reads it. A
temporary view that reads no such table is refused, even
when one of its other rules, such as `ON INSERT`, writes to
one. So is a table with a column of that row type:
PostgreSQL drops only the column, and the table stays.

`ON COMMIT DELETE ROWS` is refused, though no rows outlast
the request. The table itself stays, and PostgreSQL looks
in the temporary schema first for table and type names
unless `search_path` names `pg_temp` later on, which most
functions with their own `search_path` do not. An empty
table named like one of the database's, with a rule or a
trigger on it, would then take the next request's rows or
claims, or run code as its role.

An object the request drops again before the statement
ends, such as a scratch table a function creates, uses and
drops, or the tables `REFRESH MATERIALIZED VIEW
CONCURRENTLY` makes for itself, leaves nothing and is not
refused.

The next request on the connection then works as usual. A
read-only request keeps the read-only error where the
read-only rule already refuses, such as `SET
default_transaction_read_only = off`, `ALTER ROLE ... SET`
or `set_config(..., false)`. Its `PREPARE` gets the
`PREPARE` error.

- The pool must set the request's settings in the same
  transaction as the role switch, in the switch statement
  or before it. PostgREST does. Once a setting has been
  held on a connection, the pool cannot set it in a later
  statement than the switch.
- A superuser pool may switch with `SET SESSION
  AUTHORIZATION` or its `RESET`. The role PostgreSQL sets
  right after, such as a role the login has by default, is
  part of the same switch.
- A switch inside a savepoint that rolls back does not
  count, so the pool can switch again. A request's own
  savepoint cannot undo the lock, and a setting a rolled
  back savepoint created is still found.
- After the switch, a `CALL` or `DO` runs as inside a
  transaction block, so a `COMMIT` or `ROLLBACK` in it is
  refused, also when the pool sends the request with no
  `BEGIN`, such as in a pipeline.
- SECURITY DEFINER functions work as before. PostgreSQL
  does not let them change role.
- Sessions that are not delegating are not locked. A
  transaction is judged once, as it is at its first change
  of role, so a superuser not on `delegating_roles` that
  becomes a login that is, with `SET SESSION
  AUTHORIZATION`, is not locked, as when `pg_restore`
  restores objects owned by that login.
- A function that sets a setting of its own should use a
  prefix that is not locked, such as `app`.
- In a parallel worker of a delegating session, a function
  whose `SET` clause sets the role,
  `session_authorization` or a setting under a locked
  prefix is refused with SQLSTATE 42501, before the switch
  too, since the worker cannot see the lock. Other `SET`
  clauses work in a worker. Running without a worker does
  not help a function whose `SET` clause changes the role or
  a locked setting: after the switch, the role lock refuses
  it there too.
- A `set_config()` call that is checked when the statement
  ends, such as `v := set_config(...)` or one in a domain's
  `CHECK`, makes SafeSession look over every setting the
  session has, at the end of each later statement and each
  time a savepoint or exception block rolls back. This
  lasts for the rest of the connection, not only the
  transaction: PL/Perl and PL/Tcl keep a domain's `CHECK`
  for the whole session, so it can run again in a later
  request without being checked. Set `response.status`
  with `PERFORM set_config(...)` instead, which costs
  nothing extra. On PostgreSQL 16 and later each look takes
  longer the more settings the session has, about 17 ms
  with 50,000. With the default settings, on PostgreSQL 18,
  a short read request on such a connection took about
  0.15 ms longer, so about a third fewer ran per second.
- A new name under a locked prefix that the session gets
  some other way than by `SET` or `set_config()`, such as
  from a config reload that reaches it during a request,
  or from the pool's own `CREATE FUNCTION ... SET` or
  `ALTER ROLE ... SET`, is not held at once. A request
  that is then checked when its statement ends is refused,
  as if it had set the name. The next request works, and
  the name is held from then on.
- The pool's own change to a setting for the whole session,
  made before the switch in the same transaction, is
  refused too when the request then makes the connection's
  first `set_config()` call that is checked when the
  statement ends. In later requests it works, and so does
  a `SET LOCAL` the request adds to that setting. The
  request's own change to it for the whole session is
  still refused, even one that a `SET LOCAL` then covers,
  since `COMMIT` would keep the request's value. PostgREST
  makes no such change.
- A pool statement, or a statement in a function the pool
  calls, that calls `set_config()` itself and, as it
  starts, also runs a PL/pgSQL function that calls
  `set_config()`, for example to prune a partitioned
  table, before the switch: if the request then runs that
  function again in the same transaction, its call is not
  checked. PostgREST sends no such statement.
- A C function that changes a setting for the whole
  session itself, such as `pg_trgm`'s old `set_limit()`,
  is refused only when the request also makes a
  `set_config()` call that is checked when the statement
  ends. Otherwise the change stays for the next request.
  Use `SET LOCAL pg_trgm.similarity_threshold` instead.
- The state of `random()` can outlast a request and is not
  refused: `SET LOCAL seed` sets it as well as `setseed()`,
  so refusing `setseed()` alone would not help. Do not use
  `random()` for anything secret; `gen_random_uuid()` does
  not depend on it. Nor are `lastval()` and `currval()`:
  the next request on the connection gets the last value a
  sequence gave this one. Take the value from `nextval()`
  or `RETURNING` instead. A custom setting outside the locked
  prefixes, such
  as `app.owner`, that a request sets for the first time,
  even with `SET LOCAL`, stays defined for the session
  with an empty value: on the next request,
  `current_setting('app.owner', true)` gives an empty
  string, not null. PostgreSQL does this, and `NULLIF(...,
  '')` reads both the same. PL/Perl's `%_SHARED` and
  PL/Python's `GD` and `SD` also outlast a request, and so
  do rows a request inserts into a temporary table that
  the pool created before the switch and keeps.
- `DISCARD TEMP`, `DISCARD PLANS`, `DISCARD SEQUENCES` and
  `UNLISTEN` are allowed after the switch on purpose. They
  drop what the connection holds rather than leave
  something for the next request, and unlike `DEALLOCATE`
  they do not remove the pool's prepared statements.
- When `locked_setting_prefixes` changes, a session that is
  already open follows the new list from its next request:
  a setting whose prefix was removed can be set again. An
  empty list holds nothing.
- Do not list a prefix that a library uses for its own
  settings, such as `pg_trgm`. If the pool sets such a
  setting before the library is loaded in the session,
  SafeSession holds the name, and the library then cannot
  load in that session. A change to such a setting made
  inside a command such as `CREATE INDEX` is also not
  found, since PostgreSQL undoes it before the look.

### Superuser Exemption

Superusers are never restricted, even if they are members
of a restricted role. The superuser check is based on the
session user, so SECURITY DEFINER functions owned by
superusers cannot bypass restrictions when called from a
restricted session. A superuser login role on
`delegating_roles` is judged by the role it acts as once
it switches. `require_where_roles` is not a read-only
restriction and covers a listed superuser too.

### SECURITY DEFINER Functions

A SECURITY DEFINER function temporarily changes the
effective user to the function owner. However, SafeSession
checks the session user, not the effective user. This
means a restricted session cannot use a SECURITY DEFINER
function owned by a privileged user to perform writes. A
delegating session is judged by the role it acts as, which
also stays the same inside such a function; see
[Delegating Sessions](#delegating-sessions).

### Role Membership Inheritance

If role `app_reader` is listed in
`pgedge_safesession.read_only_roles`, then any role that is a member
of `app_reader` is also restricted. Membership is tested
with PostgreSQL's `is_member_of_role_nosuper()`, so it
follows actual grants only.

The distinction matters because PostgreSQL otherwise reports
a superuser as a member of every role in the database, with
no grant behind it, which is the right answer for a
privilege test and the wrong one here. Any mechanism that
briefly makes the current user a superuser whilst the
session user is not, such as a SECURITY DEFINER function
owned by a superuser or an extension like supautils
elevating a privileged role for a single command, would
otherwise appear to be acting as a member of every
restricted role and be blocked. Enforcement still anchors on
the session user (in a delegating session, on the role it
acts as), so such elevation is not a way out of the
restriction either: a restricted session stays restricted
inside a superuser-owned SECURITY DEFINER function.

### Restriction Changes and Cached Plans

Side-effecting function calls are detected when a statement
or expression is parsed, and again when it is planned (to
catch a function reached only through a view body or an RLS
qual, which are substituted during query rewrite, after
parse analysis), rather than when it is executed, so a plan
cached before a session became restricted would otherwise be
replayed without either check running again. That matters
because a session can become restricted part-way through its
life: the roles list can be edited and the configuration
reloaded, or a role can be granted membership of a listed
role, whilst sessions are open.

Becoming restricted is therefore treated as an invalidation
event, and the session's cached plans are discarded exactly
as `DISCARD PLANS` does, so that everything is re-analysed
under the new state. This covers prepared statements and the
plans PL/pgSQL caches for its expressions alike. Plans built
whilst a session was restricted are left alone when the
restriction is lifted, since they have already been checked.
In a delegating session this happens at every request that
acts as a read-only role.

### Belt-and-Suspenders

For every restricted session SafeSession also forces the
current transaction read-only (`XactReadOnly`), re-asserted
on each statement. This provides an additional layer of
protection that cannot be turned off: even if something
bypasses the hooks and attempts direct heap writes,
PostgreSQL's own internal read-only checks will catch it.
The setting is applied without writing any session-level
GUC, so it leaves no state behind and does not interfere
with connection poolers.

## Known Limitations

- The allow-list of harmless volatile built-in functions is
  deliberately conservative rather than exhaustive: a
  volatile built-in that is actually harmless but missing
  from the list is blocked anyway, which can surface as a
  restricted session being refused a read-only built-in
  call that a future release should add to the list. This
  is a usability trade-off in favour of failing closed: a
  newly added side-effecting built-in is blocked by default
  rather than silently allowed. A volatile function in a
  trusted language is allowed to run, and any write it
  performs is caught at execution instead.
- Enforcement anchors on the session user, except in a
  delegating session, which is judged by the role it acts
  as. A superuser can
  still use `SET SESSION AUTHORIZATION` to become a
  restricted role (that is how the restriction is entered);
  this is by design and is not a bypass.
- The roles list must be set from the server configuration
  (`shared_preload_libraries` is required, and the roles
  are normally set in `postgresql.conf` or with
  `ALTER SYSTEM`). Setting it only for a single session
  with `SET` would be undone by that session's `DISCARD
  ALL` or `RESET ALL`.
- SafeSession and Spock both install executor, utility, and
  planner hooks. They chain correctly, but if both are
  deployed the interaction has not been exhaustively tested.
- A blocked function is caught either when it appears in a
  statement's parse tree or when the executor compiles it as
  part of an expression. A function PostgreSQL calls directly
  through `fmgr`, without compiling an expression around it,
  is seen by neither: a type's own input and output
  functions, and an index access method's support functions,
  are the cases that arise in practice. Reaching one requires
  a type or operator class that somebody else defined, since
  a restricted role cannot create either.

## Example

```sql
-- As superuser: configure restrictions
ALTER SYSTEM SET pgedge_safesession.read_only_roles =
    'reporting_user';
SELECT pg_reload_conf();

-- Connect as reporting_user
-- Reads work normally:
SELECT * FROM sales;          -- OK
SELECT count(*) FROM sales;   -- OK
EXPLAIN SELECT * FROM sales;  -- OK
COPY sales TO '/tmp/out.csv'; -- OK

-- Writes are blocked:
INSERT INTO sales VALUES (1); -- ERROR
CREATE TABLE tmp (id int);    -- ERROR
COPY sales FROM '/tmp/in.csv'; -- ERROR
```

## Licence

See the [Licence](LICENCE.md) page for details.
