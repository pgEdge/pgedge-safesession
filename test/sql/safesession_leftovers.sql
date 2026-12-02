-------------------------------------------------------------------------
--
-- pgEdge SafeSession
--
-- Copyright (c) 2025 - 2026, pgEdge, Inc.
-- This software is released under The PostgreSQL License
--
-------------------------------------------------------------------------

-- After a delegating login (safesession_lo_auth) switches role, a request
-- cannot leave a temporary object, a session advisory lock, a listener or
-- a cursor WITH HOLD for the next request on the connection. Each request
-- below is written the way PostgREST sends it: a transaction whose first
-- statement switches role with set_config(..., true).

-- Setup: clean any stale state, quietly, whether or not an earlier test
-- left the extension or these objects behind
SET client_min_messages = warning;
RESET SESSION AUTHORIZATION;
SET default_transaction_read_only = off;
DROP FUNCTION IF EXISTS ss_lo_try(text);
DROP FUNCTION IF EXISTS ss_lo_scratch();
DROP FUNCTION IF EXISTS ss_lo_keep();
DROP FUNCTION IF EXISTS ss_lo_undone();
DROP FUNCTION IF EXISTS ss_lo_view();
DROP FUNCTION IF EXISTS ss_lo_lock(bigint);
DROP FUNCTION IF EXISTS ss_lo_left();
DROP TABLE IF EXISTS ss_lo_trig;
DROP TABLE IF EXISTS ss_lo_scr;
DROP FUNCTION IF EXISTS ss_lo_scr_make();
DROP FUNCTION IF EXISTS ss_lo_scr_drop();
DROP FUNCTION IF EXISTS ss_lo_trig_fill();
DROP FUNCTION IF EXISTS ss_lo_trig_cut();
DROP MATERIALIZED VIEW IF EXISTS ss_lo_mv;
DROP VIEW IF EXISTS ss_lo_opv;
DROP FUNCTION IF EXISTS ss_lo_is7(int);
DROP OPERATOR IF EXISTS === (int4, int4);
DROP FUNCTION IF EXISTS ss_lo_rows(text);
DROP TABLE IF EXISTS ss_lo_opt;
DROP ROLE IF EXISTS safesession_lo_auth;
DROP ROLE IF EXISTS safesession_lo_user;
DROP ROLE IF EXISTS safesession_lo_reader;

CREATE EXTENSION IF NOT EXISTS pgedge_safesession;
RESET client_min_messages;

CREATE ROLE safesession_lo_user NOLOGIN;
CREATE ROLE safesession_lo_reader NOLOGIN;
CREATE ROLE safesession_lo_auth LOGIN NOINHERIT;
GRANT safesession_lo_user, safesession_lo_reader TO safesession_lo_auth;

-- Run a statement and give the SQLSTATE it fails with, or ok
CREATE FUNCTION ss_lo_try(stmt text) RETURNS text LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE stmt;
    RETURN 'ok';
EXCEPTION WHEN OTHERS THEN
    RETURN SQLSTATE || ': ' || SQLERRM;
END $$;

-- A temporary table a function creates, uses and drops leaves nothing
CREATE FUNCTION ss_lo_scratch() RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE n bigint;
BEGIN
    CREATE TEMP TABLE ss_lo_scratch_t AS SELECT g FROM generate_series(1, 3) g;
    SELECT count(*) INTO n FROM ss_lo_scratch_t;
    DROP TABLE ss_lo_scratch_t;
    RETURN n;
END $$;

-- One that keeps a caller's rows in a temporary table
CREATE FUNCTION ss_lo_keep() RETURNS text LANGUAGE plpgsql AS $$
BEGIN
    CREATE TEMP TABLE IF NOT EXISTS ss_lo_stash (v text);
    INSERT INTO ss_lo_stash VALUES ('first caller');
    RETURN 'kept';
END $$;

-- One whose exception block undoes the temporary table it created
CREATE FUNCTION ss_lo_undone() RETURNS text LANGUAGE plpgsql AS $$
BEGIN
    BEGIN
        CREATE TEMP TABLE ss_lo_undone_t (v text);
        RAISE EXCEPTION 'undo';
    EXCEPTION WHEN OTHERS THEN
        RETURN 'undone';
    END;
END $$;

-- One that creates a temporary view, called from a CREATE TABLE AS query
CREATE FUNCTION ss_lo_view() RETURNS int LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE 'CREATE TEMP VIEW ss_lo_v AS SELECT ''first caller'' AS v';
    RETURN 1;
END $$;

-- One that takes a session advisory lock with dynamic SQL
CREATE FUNCTION ss_lo_lock(k bigint) RETURNS text LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE 'SELECT pg_advisory_lock($1)' USING k;
    RETURN 'locked';
END $$;

-- A table whose triggers create an ON COMMIT DROP table with a partition,
-- fill it, and cut the partition loose, all in one INSERT
CREATE TABLE ss_lo_trig (s text);
CREATE FUNCTION ss_lo_trig_fill() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    CREATE TEMP TABLE ss_lo_tp (s text) PARTITION BY LIST (s) ON COMMIT DROP;
    CREATE TEMP TABLE ss_lo_tc PARTITION OF ss_lo_tp DEFAULT;
    INSERT INTO ss_lo_tp VALUES (NEW.s);
    RETURN NEW;
END $$;
CREATE FUNCTION ss_lo_trig_cut() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    ALTER TABLE ss_lo_tp DETACH PARTITION ss_lo_tc;
    RETURN NULL;
END $$;
CREATE TRIGGER ss_lo_trig_fill BEFORE INSERT ON ss_lo_trig
    FOR EACH ROW EXECUTE FUNCTION ss_lo_trig_fill();
CREATE TRIGGER ss_lo_trig_cut AFTER INSERT ON ss_lo_trig
    FOR EACH STATEMENT EXECUTE FUNCTION ss_lo_trig_cut();
GRANT INSERT ON ss_lo_trig TO safesession_lo_user;

-- A table whose BEFORE trigger makes a scratch table that its AFTER
-- trigger drops, unless the row says to keep it
CREATE TABLE ss_lo_scr (keep bool);
CREATE FUNCTION ss_lo_scr_make() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    CREATE TEMP TABLE IF NOT EXISTS ss_lo_scr_t (x int);
    RETURN NEW;
END $$;
CREATE FUNCTION ss_lo_scr_drop() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT NEW.keep THEN
        DROP TABLE ss_lo_scr_t;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER ss_lo_scr_make BEFORE INSERT ON ss_lo_scr
    FOR EACH ROW EXECUTE FUNCTION ss_lo_scr_make();
CREATE TRIGGER ss_lo_scr_drop AFTER INSERT ON ss_lo_scr
    FOR EACH ROW EXECUTE FUNCTION ss_lo_scr_drop();
GRANT INSERT ON ss_lo_scr TO safesession_lo_user;

-- What a request left on the connection
CREATE FUNCTION ss_lo_left() RETURNS TABLE (what text, n bigint)
    LANGUAGE sql AS $$
    SELECT 'temporary relations', count(*) FROM pg_class
        WHERE relnamespace = pg_my_temp_schema()
    UNION ALL
    SELECT 'temporary functions', count(*) FROM pg_proc
        WHERE pronamespace = pg_my_temp_schema()
    UNION ALL
    SELECT 'advisory locks', count(*) FROM pg_locks
        WHERE locktype = 'advisory' AND pid = pg_backend_pid()
    UNION ALL
    SELECT 'listeners', count(*) FROM pg_listening_channels()
    UNION ALL
    SELECT 'cursors', count(*) FROM pg_cursors
$$;

-- A materialized view the user owns, for REFRESH ... CONCURRENTLY
CREATE MATERIALIZED VIEW ss_lo_mv AS
    SELECT g AS id FROM generate_series(1, 3) g;
CREATE UNIQUE INDEX ss_lo_mv_id ON ss_lo_mv (id);
ALTER MATERIALIZED VIEW ss_lo_mv OWNER TO safesession_lo_user;

GRANT EXECUTE ON FUNCTION ss_lo_try(text), ss_lo_scratch(), ss_lo_keep(),
    ss_lo_undone(), ss_lo_view(), ss_lo_lock(bigint), ss_lo_left()
    TO PUBLIC;

SET pgedge_safesession.delegating_roles = 'safesession_lo_auth';
\set SHOW_CONTEXT never

-------------------------------------------------------------------------
-- Test 1: LISTEN is refused after the switch; UNLISTEN still works. The
-- pool's own LISTEN, with no switch, is not refused.
-------------------------------------------------------------------------
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
LISTEN ss_lo_chan;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_try('LISTEN ss_lo_chan');
UNLISTEN *;
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'listeners';
LISTEN ss_lo_pool;
SELECT pg_listening_channels();
UNLISTEN ss_lo_pool;

-------------------------------------------------------------------------
-- Test 2: a cursor WITH HOLD is refused; one without it still works.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
DECLARE ss_lo_held CURSOR WITH HOLD FOR SELECT 1;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_try('DECLARE ss_lo_held CURSOR WITH HOLD FOR SELECT 1');
DECLARE ss_lo_plain CURSOR FOR SELECT 1 AS one;
FETCH ss_lo_plain;
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'cursors';

-------------------------------------------------------------------------
-- Test 3: every function that takes a session advisory lock is refused,
-- however it is called. The transaction-level ones still work, and so do
-- the ones that let go.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT pg_advisory_lock(42);
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_try('SELECT pg_advisory_lock(42)');
SELECT ss_lo_try('SELECT pg_advisory_lock(4, 2)');
SELECT ss_lo_try('SELECT pg_advisory_lock_shared(42)');
SELECT ss_lo_try('SELECT pg_advisory_lock_shared(4, 2)');
SELECT ss_lo_try('SELECT pg_try_advisory_lock(42)');
SELECT ss_lo_try('SELECT pg_try_advisory_lock(4, 2)');
SELECT ss_lo_try('SELECT pg_try_advisory_lock_shared(42)');
SELECT ss_lo_try('SELECT pg_try_advisory_lock_shared(4, 2)');
SELECT ss_lo_try('SELECT ss_lo_lock(42)');
SELECT pg_advisory_xact_lock(42), pg_try_advisory_xact_lock(4, 2),
       pg_advisory_xact_lock_shared(43), pg_try_advisory_xact_lock_shared(44);
SELECT pg_advisory_unlock_all();
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'advisory locks';
-- The pool's own lock, with no switch, is not refused
SELECT pg_advisory_lock(42);
SELECT pg_advisory_unlock(42);

-------------------------------------------------------------------------
-- Test 4: a temporary table still there when the statement ends is
-- refused, which rolls the request back. So is one created without the
-- TEMP keyword, in pg_temp, and one from CREATE TABLE AS or SELECT INTO.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_t (v text);
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TABLE pg_temp.ss_lo_t (v text);
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SET LOCAL search_path = pg_temp, public;
CREATE TABLE ss_lo_t (v text);
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_t AS SELECT 'first caller' AS v;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT 'first caller' AS v INTO TEMP ss_lo_t;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_t (v text) ON COMMIT PRESERVE ROWS;
ROLLBACK;
SELECT * FROM ss_lo_left() WHERE what = 'temporary relations';

-------------------------------------------------------------------------
-- Test 5: the check runs when the statement ends, so a function's own
-- exception block cannot catch it, and a function that keeps a caller's
-- rows fails. The next request works and finds nothing.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_try('CREATE TEMP TABLE ss_lo_t (v text)');
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_keep();
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT to_regclass('pg_temp.ss_lo_stash') AS stash;
COMMIT;

-------------------------------------------------------------------------
-- Test 6: a temporary table with ON COMMIT DROP works, with what is part
-- of it, also when added by a later statement: an index, a sequence, a
-- constraint, a TOAST table and a view on it. Nothing outlasts the
-- request.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_d (id serial PRIMARY KEY, v text CHECK (v <> ''))
    ON COMMIT DROP;
INSERT INTO ss_lo_d (v) VALUES ('first caller');
CREATE INDEX ON ss_lo_d (v);
ALTER TABLE ss_lo_d ADD COLUMN w text;
CREATE TEMP TABLE ss_lo_d2 ON COMMIT DROP AS SELECT * FROM ss_lo_d;
SELECT count(*) FROM ss_lo_d2;
-- Anything that depends on it is dropped with it at commit, and so is a
-- view that reads it
CREATE FUNCTION pg_temp.ss_lo_f(r ss_lo_d) RETURNS text LANGUAGE sql
    AS $$ SELECT r.v $$;
CREATE TEMP VIEW ss_lo_dv AS SELECT id, v FROM ss_lo_d;
SELECT count(*) AS view_rows FROM ss_lo_dv;
COMMIT;
SELECT * FROM ss_lo_left() WHERE what LIKE 'temporary%';

-------------------------------------------------------------------------
-- Test 7: a temporary table with ON COMMIT DELETE ROWS is refused. Its
-- rows go, but the table stays, and PostgreSQL looks in the temporary
-- schema first, so an empty table named like one of the database's, with
-- a rule on it, would take the next request's rows.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_r (v text) ON COMMIT DELETE ROWS;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
DO $$
BEGIN
    CREATE TEMP TABLE ss_lo_mv (id int) ON COMMIT DELETE ROWS;
    CREATE RULE ss_lo_take AS ON INSERT TO ss_lo_mv DO ALSO NOTIFY ss_lo_chan;
END $$;
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'temporary relations';

-------------------------------------------------------------------------
-- Test 8: other temporary objects are refused: a view that reads no ON
-- COMMIT DROP table, a sequence and a function in pg_temp, and a view
-- created by a function the query of an allowed CREATE TABLE AS calls.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP VIEW ss_lo_v AS SELECT 'first caller' AS v;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP SEQUENCE ss_lo_s;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
\set VERBOSITY terse
CREATE FUNCTION pg_temp.ss_lo_h() RETURNS text LANGUAGE sql
    AS $$ SELECT 'first caller' $$;
\set VERBOSITY default
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_c ON COMMIT DROP AS SELECT ss_lo_view() AS x;
ROLLBACK;
SELECT * FROM ss_lo_left() WHERE what LIKE 'temporary%';

-------------------------------------------------------------------------
-- Test 9: what a request creates and drops again leaves nothing, so it
-- is not refused: a function's scratch table, one an exception block
-- undoes, and REFRESH MATERIALIZED VIEW CONCURRENTLY, which makes
-- temporary tables of its own.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_scratch();
SELECT ss_lo_undone();
REFRESH MATERIALIZED VIEW CONCURRENTLY ss_lo_mv;
COMMIT;
SELECT * FROM ss_lo_left() WHERE what LIKE 'temporary%';

-------------------------------------------------------------------------
-- Test 10: the pool's own temporary table, with no switch, is not
-- refused.
-------------------------------------------------------------------------
CREATE TEMP TABLE ss_lo_pool_t (v text);
DROP TABLE ss_lo_pool_t;

-------------------------------------------------------------------------
-- Test 11: a read-only request keeps its own error for what read-only
-- already refuses, and gets the leftover error for LISTEN, which
-- read-only allows.
-------------------------------------------------------------------------
RESET SESSION AUTHORIZATION;
SET pgedge_safesession.acting_read_only_roles = 'safesession_lo_reader';
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_reader', true);
CREATE TEMP TABLE ss_lo_t (v text) ON COMMIT DROP;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_reader', true);
LISTEN ss_lo_chan;
ROLLBACK;
BEGIN;
SELECT set_config('role', 'safesession_lo_reader', true);
SELECT ss_lo_try('SELECT pg_advisory_lock(42)');
ROLLBACK;
RESET SESSION AUTHORIZATION;
RESET pgedge_safesession.acting_read_only_roles;

-------------------------------------------------------------------------
-- Test 12: partitions and inheritance children of an ON COMMIT DROP table
-- are dropped with it, so they may stay until COMMIT.
-------------------------------------------------------------------------
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_pa (a int, s text) PARTITION BY LIST (a)
    ON COMMIT DROP;
CREATE TEMP TABLE ss_lo_pa1 PARTITION OF ss_lo_pa FOR VALUES IN (1);
CREATE TEMP TABLE ss_lo_ph (s text) ON COMMIT DROP;
CREATE TEMP TABLE ss_lo_pi () INHERITS (ss_lo_ph);
INSERT INTO ss_lo_pa VALUES (1, 'first caller');
INSERT INTO ss_lo_pi VALUES ('first caller');
SELECT (SELECT count(*) FROM ss_lo_pa) + (SELECT count(*) FROM ss_lo_ph)
    AS rows_in_request;
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'temporary relations';

-------------------------------------------------------------------------
-- Test 13: what is cut loose from an ON COMMIT DROP table before COMMIT
-- would outlast it, so COMMIT judges every object again and refuses it:
-- a detached partition, an inheritance child no longer inheriting, a
-- sequence no longer owned, and a partition detached by an AFTER trigger
-- of the statement that created it.
-------------------------------------------------------------------------
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_pb (s text) PARTITION BY LIST (s) ON COMMIT DROP;
CREATE TEMP TABLE ss_lo_pb1 PARTITION OF ss_lo_pb DEFAULT;
INSERT INTO ss_lo_pb VALUES ('first caller');
ALTER TABLE ss_lo_pb DETACH PARTITION ss_lo_pb1;
COMMIT;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_pc (s text) ON COMMIT DROP;
CREATE TEMP TABLE ss_lo_pc1 () INHERITS (ss_lo_pc);
ALTER TABLE ss_lo_pc1 NO INHERIT ss_lo_pc;
COMMIT;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
CREATE TEMP TABLE ss_lo_pd (id int) ON COMMIT DROP;
CREATE TEMP SEQUENCE ss_lo_pd_s OWNED BY ss_lo_pd.id;
ALTER SEQUENCE ss_lo_pd_s OWNED BY NONE;
COMMIT;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
INSERT INTO ss_lo_trig VALUES ('first caller');
COMMIT;
SELECT * FROM ss_lo_left() WHERE what LIKE 'temporary%';

-------------------------------------------------------------------------
-- Test 14: EXPLAIN ANALYZE of CREATE TABLE AS ... ON COMMIT DROP is
-- allowed like the statement it runs.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_try('EXPLAIN ANALYZE CREATE TEMP TABLE ss_lo_e ON COMMIT DROP'
                 || ' AS SELECT 1 AS x');
COMMIT;

-------------------------------------------------------------------------
-- Test 15: a scratch table a BEFORE trigger makes and an AFTER trigger
-- of the same statement drops leaves nothing; one the AFTER trigger
-- keeps is refused.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
INSERT INTO ss_lo_scr VALUES (false);
COMMIT;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
INSERT INTO ss_lo_scr VALUES (true);
ROLLBACK;

-------------------------------------------------------------------------
-- Test 16: an ON COMMIT DROP table the pool creates before the switch is
-- dropped at commit too, so the request may add to it, and may create a
-- function that takes its row type, or an array of it, which PostgreSQL
-- drops with the table.
-------------------------------------------------------------------------
BEGIN;
CREATE TEMP TABLE ss_lo_pool_d (id int) ON COMMIT DROP;
ALTER TABLE ss_lo_pool_d OWNER TO safesession_lo_user;
SELECT set_config('role', 'safesession_lo_user', true);
ALTER TABLE ss_lo_pool_d ADD COLUMN v text;
CREATE INDEX ON ss_lo_pool_d (v);
CREATE FUNCTION pg_temp.ss_lo_pool_f(pg_temp.ss_lo_pool_d) RETURNS int
    LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION pg_temp.ss_lo_pool_fa(pg_temp.ss_lo_pool_d[]) RETURNS int
    LANGUAGE sql AS 'SELECT 1';
COMMIT;

-------------------------------------------------------------------------
-- Test 17: a column a request adds to a temporary table that stays is
-- refused, unless it drops the column again in the same statement. (A
-- column that makes PostgreSQL create a TOAST table is refused either way,
-- since the TOAST table stays.)
-------------------------------------------------------------------------
CREATE TEMP TABLE ss_lo_pool_p (id int);
ALTER TABLE ss_lo_pool_p OWNER TO safesession_lo_user;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
DO $$
BEGIN
    ALTER TABLE ss_lo_pool_p ADD COLUMN v int;
    ALTER TABLE ss_lo_pool_p DROP COLUMN v;
END $$;
COMMIT;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
ALTER TABLE ss_lo_pool_p ADD COLUMN w int;
ROLLBACK;
RESET SESSION AUTHORIZATION;
DROP TABLE ss_lo_pool_p;

-------------------------------------------------------------------------
-- Test 18: a table with a column of an ON COMMIT DROP table's row type is
-- refused. PostgreSQL drops only that column at commit, not the table.
-------------------------------------------------------------------------
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
DO $$
BEGIN
    CREATE TEMP TABLE ss_lo_rt (a int) ON COMMIT DROP;
    CREATE TEMP TABLE ss_lo_rt_user (secret text, c ss_lo_rt);
END $$;
\echo :LAST_ERROR_SQLSTATE
ROLLBACK;

-------------------------------------------------------------------------
-- Test 19: a view kept only by an ON INSERT rule that writes to an ON
-- COMMIT DROP table is refused. PostgreSQL drops that rule at commit, not
-- the view.
-------------------------------------------------------------------------
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
DO $$
BEGIN
    CREATE TEMP TABLE ss_lo_rv (a int) ON COMMIT DROP;
    CREATE TEMP VIEW ss_lo_rv_view AS SELECT 1 AS a;
    CREATE RULE ss_lo_rv_ins AS ON INSERT TO ss_lo_rv_view
        DO INSTEAD INSERT INTO ss_lo_rv VALUES (NEW.a);
END $$;
\echo :LAST_ERROR_SQLSTATE
ROLLBACK;
RESET SESSION AUTHORIZATION;

-------------------------------------------------------------------------
-- Test 20: the planner calls an operator's function on a column's
-- statistics, with no hook on the way. In a database with an operator
-- whose function takes a session advisory lock, the planner gets no
-- statistics after the switch, so planning takes no lock: not for the
-- operator in the query, in an inlined SQL function, in a view, with
-- extended statistics or in a join. The server log names the operator.
-- Once the operator is gone, the statistics are used again.
-------------------------------------------------------------------------
CREATE TABLE ss_lo_opt (a int, b int);
INSERT INTO ss_lo_opt SELECT g % 5, g % 5 FROM generate_series(1, 1000) g;
CREATE STATISTICS ss_lo_opt_st (mcv) ON a, b FROM ss_lo_opt;
ANALYZE ss_lo_opt;
CREATE FUNCTION ss_lo_rows(q text) RETURNS int LANGUAGE plpgsql AS $$
DECLARE p json;
BEGIN
    EXECUTE 'EXPLAIN (FORMAT JSON) ' || q INTO p;
    RETURN (p -> 0 -> 'Plan' ->> 'Plan Rows')::int;
END $$;
CREATE OPERATOR === (LEFTARG = int4, RIGHTARG = int4,
    FUNCTION = pg_try_advisory_lock, RESTRICT = eqsel, JOIN = eqjoinsel);
CREATE FUNCTION ss_lo_is7(int) RETURNS bool LANGUAGE sql
    AS 'SELECT $1 === 7';
CREATE VIEW ss_lo_opv AS SELECT * FROM ss_lo_opt WHERE a === 7;
GRANT SELECT ON ss_lo_opt, ss_lo_opv TO safesession_lo_user;
GRANT EXECUTE ON FUNCTION ss_lo_rows(text) TO PUBLIC;
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
-- The first planning after the switch logs the operator. One query, so a
-- server that logs statements adds no lines of its own.
SET LOCAL client_min_messages = log\; DO $$ BEGIN PERFORM count(*) FROM ss_lo_opt WHERE a = 1; END $$\; SET LOCAL client_min_messages = notice;
SELECT ss_lo_rows('SELECT * FROM ss_lo_opt WHERE a = 1') AS rows_guessed;
SELECT ss_lo_try('SELECT count(*) FROM ss_lo_opt WHERE a === 7');
SELECT ss_lo_try('SELECT count(*) FROM ss_lo_opt WHERE ss_lo_is7(a)');
SELECT ss_lo_try('SELECT count(*) FROM ss_lo_opv');
SELECT ss_lo_try('SELECT count(*) FROM ss_lo_opt WHERE a === 7 AND b = 1');
SELECT ss_lo_try('EXPLAIN SELECT * FROM ss_lo_opt x JOIN ss_lo_opt y
                  ON x.a === y.b');
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'advisory locks';
RESET SESSION AUTHORIZATION;
DROP VIEW ss_lo_opv;
DROP FUNCTION ss_lo_is7(int);
DROP OPERATOR === (int4, int4);
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_rows('SELECT * FROM ss_lo_opt WHERE a = 1')
    AS rows_from_statistics;
COMMIT;
RESET SESSION AUTHORIZATION;
DROP FUNCTION ss_lo_rows(text);
DROP TABLE ss_lo_opt;

-------------------------------------------------------------------------
-- Test 21: a session advisory lock taken by an aggregate's final
-- function, which the executor sets up for the aggregate, is refused.
-------------------------------------------------------------------------
CREATE AGGREGATE ss_lo_lockagg(bigint) (SFUNC = int8larger, STYPE = bigint,
    FINALFUNC = pg_try_advisory_lock);
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
SELECT ss_lo_try('SELECT ss_lo_lockagg(g) FROM generate_series(1, 3) g');
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'advisory locks';
RESET SESSION AUTHORIZATION;
DROP AGGREGATE ss_lo_lockagg(bigint);

-------------------------------------------------------------------------
-- Test 22: a temporary table OF an ON COMMIT DROP table's row type cannot
-- be left either: PostgreSQL itself refuses a typed table OF a table's
-- row type, and nothing stays.
-------------------------------------------------------------------------
SET SESSION AUTHORIZATION safesession_lo_auth;
BEGIN;
SELECT set_config('role', 'safesession_lo_user', true);
-- only the SQLSTATE, since the message differs between versions
\set VERBOSITY sqlstate
DO $$
BEGIN
    CREATE TEMP TABLE ss_lo_ofk (a int) ON COMMIT DROP;
    CREATE TEMP TABLE ss_lo_of OF ss_lo_ofk;
END $$;
\set VERBOSITY default
COMMIT;
SELECT * FROM ss_lo_left() WHERE what = 'temporary relations';
RESET SESSION AUTHORIZATION;

\set SHOW_CONTEXT errors
SELECT * FROM ss_lo_left();
RESET pgedge_safesession.delegating_roles;

-- Cleanup
DROP MATERIALIZED VIEW ss_lo_mv;
DROP FUNCTION ss_lo_try(text);
DROP FUNCTION ss_lo_scratch();
DROP FUNCTION ss_lo_keep();
DROP FUNCTION ss_lo_undone();
DROP FUNCTION ss_lo_view();
DROP FUNCTION ss_lo_lock(bigint);
DROP FUNCTION ss_lo_left();
DROP TABLE ss_lo_trig;
DROP TABLE ss_lo_scr;
DROP FUNCTION ss_lo_scr_make();
DROP FUNCTION ss_lo_scr_drop();
DROP FUNCTION ss_lo_trig_fill();
DROP FUNCTION ss_lo_trig_cut();
DROP ROLE safesession_lo_auth;
DROP ROLE safesession_lo_user;
DROP ROLE safesession_lo_reader;
