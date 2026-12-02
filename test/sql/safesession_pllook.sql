-------------------------------------------------------------------------
--
-- pgEdge SafeSession
--
-- Copyright (c) 2025 - 2026, pgEdge, Inc.
-- This software is released under The PostgreSQL License
--
-------------------------------------------------------------------------

-- A set_config() call that a later request runs without it being set up
-- again. PL/Perl keeps the input function of its result type for the
-- whole session, so a domain's CHECK set up in one request runs again in
-- the next one on the connection without reaching the hook. Once such a
-- call has been seen, every later request gets the look at COMMIT.
-- Skipped where PL/Perl is not installed (safesession_pllook_1.out).

SELECT EXISTS (SELECT FROM pg_available_extensions WHERE name = 'plperl')
    AS have_plperl \gset
\if :have_plperl
\else
\echo PL/Perl is not installed; skipped
\quit
\endif

-- Setup
RESET SESSION AUTHORIZATION;
CREATE EXTENSION IF NOT EXISTS plperl;
DROP FUNCTION IF EXISTS ss_pl_name_of(text);
DROP DOMAIN IF EXISTS ss_pl_name;
DROP ROLE IF EXISTS safesession_pl_auth;
DROP ROLE IF EXISTS safesession_pl_user;
CREATE ROLE safesession_pl_auth LOGIN NOINHERIT;
CREATE ROLE safesession_pl_user NOLOGIN;
GRANT safesession_pl_user TO safesession_pl_auth;
CREATE DOMAIN ss_pl_name AS text
    CHECK (VALUE = 'ok' OR set_config(VALUE, 'changed', false) IS NOT NULL);
CREATE FUNCTION ss_pl_name_of(t text) RETURNS ss_pl_name LANGUAGE plperl
    AS 'return $_[0];';
GRANT EXECUTE ON FUNCTION ss_pl_name_of(text) TO safesession_pl_user;
SET pgedge_safesession.delegating_roles = 'safesession_pl_auth';
SET SESSION AUTHORIZATION safesession_pl_auth;

-- Request 1 sets up the CHECK, which calls nothing for 'ok'.
BEGIN;
SELECT set_config('role', 'safesession_pl_user', true);
SELECT ss_pl_name_of('ok');
COMMIT;

-- Request 2 runs the same CHECK, which now changes application_name for
-- the whole session. It is refused, and nothing is left.
BEGIN;
SELECT set_config('role', 'safesession_pl_user', true);
SELECT ss_pl_name_of('application_name');
COMMIT;
SELECT current_setting('application_name') = 'changed' AS changed;

-- From now on every request gets the look. The pool's own change for the
-- whole session before the switch still works, but a request that changes
-- the same setting after the switch is refused.
BEGIN;
SET application_name = 'pool';
SELECT set_config('role', 'safesession_pl_user', true);
SELECT ss_pl_name_of('ok');
COMMIT;
SHOW application_name;
BEGIN;
SET application_name = 'pool2';
SELECT set_config('role', 'safesession_pl_user', true);
SELECT ss_pl_name_of('application_name');
COMMIT;
SHOW application_name;

-- Cleanup
RESET application_name;
RESET SESSION AUTHORIZATION;
RESET pgedge_safesession.delegating_roles;
DROP FUNCTION ss_pl_name_of(text);
DROP DOMAIN ss_pl_name;
DROP ROLE safesession_pl_auth;
DROP ROLE safesession_pl_user;
