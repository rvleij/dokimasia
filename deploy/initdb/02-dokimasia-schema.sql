-- Dokimasia PostgreSQL initdb bootstrap (runs once on a fresh PG data volume).
--
-- Creates the dedicated `dokimasia` product schema and sets the default role
-- search_path to `dokimasia, public` (`public` stays last so the pgvector
-- `vector` extension type in `public` resolves alongside `dokimasia.*` tables).
--
-- The full v1.0.0 schema, least-privilege roles (`dokimasia_cards`,
-- `dokimasia_research_ready`), grants, and ordered migrations (`001+`) are
-- applied automatically by `python -m dokimasia.migrate` (the `migrate` init
-- service in `compose.yaml`).
CREATE SCHEMA IF NOT EXISTS dokimasia;
ALTER ROLE CURRENT_USER SET search_path = dokimasia, public;
