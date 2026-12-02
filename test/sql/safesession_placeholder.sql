-------------------------------------------------------------------------
--
-- pgEdge SafeSession
--
-- Copyright (c) 2025 - 2026, pgEdge, Inc.
-- This software is released under The PostgreSQL License
--
-------------------------------------------------------------------------

-- The pool's own change for the whole session to a placeholder setting,
-- made before the switch, still passes once the look is on for the
-- connection when the request loads the library that defines the
-- setting for real. PostgreSQL then replaces the placeholder and frees
-- it, so the pool's change is known by its name, and a request's change
-- to another setting is still refused. Skipped where pg_trgm is not
-- installed (safesession_placeholder_1.out).

SELECT EXISTS (SELECT FROM pg_available_extensions WHERE name = 'pg_trgm')
    AS have_pg_trgm \gset
\if :have_pg_trgm
\else
\echo pg_trgm is not installed; skipped
\quit
\endif

-- Setup
RESET SESSION AUTHORIZATION;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
DROP FUNCTION IF EXISTS ss_ph_set(text, text, bool);
DROP ROLE IF EXISTS safesession_ph_auth;
DROP ROLE IF EXISTS safesession_ph_user;
CREATE ROLE safesession_ph_auth LOGIN NOINHERIT;
CREATE ROLE safesession_ph_user NOLOGIN;
GRANT safesession_ph_user TO safesession_ph_auth;
CREATE FUNCTION ss_ph_set(name text, value text, local bool)
    RETURNS text LANGUAGE plpgsql AS $$
DECLARE r text;
BEGIN
    r := set_config(name, value, local);
    RETURN r;
END $$;
GRANT EXECUTE ON FUNCTION ss_ph_set(text, text, bool) TO PUBLIC;

-------------------------------------------------------------------------
-- Test 1: on a new connection, where pg_trgm is not loaded yet, the
-- pool sets pg_trgm.similarity_threshold before the switch, and the
-- request's similarity() call loads pg_trgm. The pool's change passes.
-------------------------------------------------------------------------
\c
SET pgedge_safesession.delegating_roles = 'safesession_ph_auth';
SET SESSION AUTHORIZATION safesession_ph_auth;
-- a call the plan reading cannot judge turns the look on for the session
BEGIN;
SELECT set_config('role', 'safesession_ph_user', true);
SELECT ss_ph_set('app.' || 'look', 'on', true) AS look;
COMMIT;
BEGIN;
SET pg_trgm.similarity_threshold = '0.5';
SELECT set_config('role', 'safesession_ph_user', true);
SELECT similarity('abc', 'abd') > 0 AS pg_trgm_loaded;
COMMIT;
SHOW pg_trgm.similarity_threshold;

-------------------------------------------------------------------------
-- Test 2: the same with a value the real setting rejects, after which
-- the request makes a new setting for the whole session with that value.
-- The new setting is not the pool's change, so it is refused.
-------------------------------------------------------------------------
\c
SET pgedge_safesession.delegating_roles = 'safesession_ph_auth';
SET SESSION AUTHORIZATION safesession_ph_auth;
BEGIN;
SELECT set_config('role', 'safesession_ph_user', true);
SELECT ss_ph_set('app.' || 'look', 'on', true) AS look;
COMMIT;
BEGIN;
SET pg_trgm.similarity_threshold = 'abc';
SELECT set_config('role', 'safesession_ph_user', true);
SELECT similarity('a', 'b') >= 0 AS pg_trgm_loaded;
SELECT ss_ph_set('zz.evil', 'abc', false);
COMMIT;
SELECT coalesce(current_setting('zz.evil', true), '') AS zz_evil;

-- Cleanup
\c
DROP FUNCTION ss_ph_set(text, text, bool);
DROP ROLE safesession_ph_auth;
DROP ROLE safesession_ph_user;
DROP EXTENSION pg_trgm;
