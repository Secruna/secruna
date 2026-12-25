-- +goose Up
-- The words SECURITY DEFINER in a comment are not a function attribute.
/* Nor in a block comment: SECURITY DEFINER */
CREATE TABLE public.notes (body text DEFAULT 'a semicolon; inside a string', "odd;name" int);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION auth.device_lookup(p_hash bytea)
  RETURNS uuid LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $body$
DECLARE
  v_org uuid;
BEGIN
  SELECT d.org_id INTO v_org FROM public.devices d WHERE d.key_hash = p_hash; -- a semicolon inside the body
  RETURN v_org;
END
$body$;
-- +goose StatementEnd

-- An invoker function needs no allow-list entry and no pinned search_path.
CREATE FUNCTION app.add_one(i integer) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT i + 1';

ALTER FUNCTION auth.device_lookup(bytea) OWNER TO secruna_resolver;
