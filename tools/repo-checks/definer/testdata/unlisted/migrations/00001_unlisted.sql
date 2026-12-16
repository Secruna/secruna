-- +goose Up
-- A new SECURITY DEFINER function that nobody has reviewed: it pins search_path but is not in the allow-list.
CREATE OR REPLACE FUNCTION auth.token_lookup(p_hash bytea)
  RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT org_id FROM api_tokens WHERE token_hash = p_hash
$$;
