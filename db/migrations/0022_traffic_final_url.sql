-- 0022_traffic_final_url.sql
--
-- Where a request ended up after redirects, when that differs from the URL it
-- asked for. A response served by another host is not proof about the host the
-- request named. NULL = the requested URL answered, or the row is older than
-- this migration.

ALTER TABLE engine.traffic_index
    ADD COLUMN IF NOT EXISTS final_url TEXT;
