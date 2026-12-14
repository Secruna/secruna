-- +goose Up
-- Listed, but the function does not pin search_path: an object of the caller's schema could shadow devices.
CREATE FUNCTION auth.device_lookup(p_hash bytea)
  RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT org_id FROM public.devices WHERE key_hash = p_hash
$$;
