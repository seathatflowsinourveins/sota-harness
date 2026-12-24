-- Runs once, as the superuser postgres, in the empty database l10. The image never runs it a second time, so it is
-- one transaction: after an error or an interruption, nothing of it is left, and the health check fails.
\set ON_ERROR_STOP on
\set reader_password `cat /run/secrets/l10_reader_password`
BEGIN;
-- psql doesn't replace its variables inside $$. This setting ends with the transaction.
SET LOCAL l10.reader_password = :'reader_password';
-- Grafana expands $ inside the secret file, PostgreSQL doesn't. So only the generator's own format is accepted.
DO $$ BEGIN
  IF current_setting('l10.reader_password') !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'l10_reader_password must be the output of: openssl rand -hex 32';
  END IF;
END $$;
REVOKE ALL ON DATABASE l10 FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
-- By default, every role can connect to these two databases too. Grants don't limit the superuser.
REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC;
-- Table grants don't cover these two: large objects can be stored by any role, and DO blocks run PL/pgSQL code.
REVOKE EXECUTE ON FUNCTION lo_creat(integer), lo_create(oid), lo_from_bytea(oid, bytea), lo_put(oid, bigint, bytea),
  lo_open(oid, integer), lowrite(integer, bytea), lo_truncate(integer, integer), lo_truncate64(integer, bigint),
  lo_unlink(oid) FROM PUBLIC;
REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC;
-- l10_owner owns the schema and every table in it. Nobody can log in as l10_owner: the loader uses SET ROLE.
CREATE ROLE l10_owner NOLOGIN;
CREATE SCHEMA l10 AUTHORIZATION l10_owner;
CREATE ROLE grafana_ro LOGIN NOINHERIT CONNECTION LIMIT 10 PASSWORD :'reader_password';
GRANT CONNECT ON DATABASE l10 TO grafana_ro;
GRANT USAGE ON SCHEMA l10 TO grafana_ro;
-- The first grant covers tables that exist now, the second one only tables that l10_owner creates later.
GRANT SELECT ON ALL TABLES IN SCHEMA l10 TO grafana_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner IN SCHEMA l10 GRANT SELECT ON TABLES TO grafana_ro;
-- By default, every role can run a new function. With IN SCHEMA, this statement would have no effect.
ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER ROLE grafana_ro SET temp_file_limit = '1GB';
-- Defaults only: a visitor can store other ones for grafana_ro, change its secret, and use DROP OWNED to remove its
-- SELECT on tables that l10_owner creates later. That can lock Grafana out, but gives no right to change data.
-- ADR-0009 has the commands that restore the role.
ALTER ROLE grafana_ro SET default_transaction_read_only = on;
ALTER ROLE grafana_ro SET statement_timeout = '30s';
-- No TCP login as the superuser after this. The image trusts the Unix socket, which the health check uses.
ALTER ROLE postgres PASSWORD NULL;
COMMIT;
