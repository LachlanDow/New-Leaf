-- Pre-enable extensions required by our schema (trigram @handle search & case-insensitive handles)
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;
