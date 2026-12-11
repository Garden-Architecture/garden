-- A URL reference need not disclose or have a known media type or byte size.
-- Existing values and authoritative operations remain unchanged.
ALTER TABLE materials ALTER COLUMN media_type DROP NOT NULL;
ALTER TABLE materials ALTER COLUMN byte_size DROP NOT NULL;
