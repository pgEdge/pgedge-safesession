EXTENSION = pgedge_safesession
MODULE_big = pgedge_safesession
OBJS = src/pgedge_safesession.o

DATA = $(wildcard sql/*.sql)

REGRESS = safesession_basic safesession_bypass safesession_functions \
          safesession_ddl safesession_copy safesession_ctas \
          safesession_secdef safesession_membership \
          safesession_advanced safesession_gucs safesession_abort \
          safesession_explain safesession_cte safesession_walker \
          safesession_prepared safesession_execparams \
          safesession_guctamper \
          safesession_rolescheck safesession_procedural \
          safesession_rolecache safesession_status \
          safesession_indexmaint safesession_xid \
          safesession_sqlbody \
          safesession_elevated safesession_plancache \
          safesession_coverage \
          safesession_views safesession_rls safesession_domains \
          safesession_domainexec safesession_sequences \
          safesession_xproto safesession_delegating \
          safesession_requirewhere safesession_rolelock \
          safesession_pllook safesession_placeholder safesession_leftovers
REGRESS_OPTS = --inputdir=test
TAP_TESTS = 1

PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

# Convenience aliases referenced by the contributor guide. "test" runs the
# regression suite against a running server (the extension must be in that
# server's shared_preload_libraries). "lint" is a clean rebuild, so the
# PGXS warning set is applied to every file.
.PHONY: test lint
test: installcheck

lint:
	$(MAKE) clean
	$(MAKE) all
