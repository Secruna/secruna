-- Secruna Control — database roles (run once as a PostgreSQL superuser, before `secruna-control migrate up`).
-- psql variables: app_password, migrator_password, retention_password. With the compose file the three passwords
-- are read from /run/secrets by the wrapper below; with Helm, run this script against the customer's database.
\set app_password `cat /run/secrets/db_app`
\set migrator_password `cat /run/secrets/db_migrator`
\set retention_password `cat /run/secrets/db_retention`

CREATE ROLE secruna_migrator  LOGIN NOSUPERUSER NOBYPASSRLS CREATEROLE PASSWORD :'migrator_password';
CREATE ROLE secruna_app       LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD :'app_password';
CREATE ROLE secruna_retention LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD :'retention_password';
CREATE ROLE secruna_resolver  NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE secruna_platform  NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT secruna_resolver, secruna_platform TO secruna_migrator;     -- needed to hand function ownership over

ALTER DATABASE secruna OWNER TO secruna_migrator;
REVOKE ALL ON DATABASE secruna FROM PUBLIC;
GRANT CONNECT ON DATABASE secruna TO secruna_app, secruna_retention;
ALTER ROLE secruna_app SET statement_timeout = '30s';
ALTER ROLE secruna_app SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE secruna_retention SET statement_timeout = '15min';
