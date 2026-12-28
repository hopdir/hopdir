-- How a computer is shown on the other devices (ADR 0112), as its user chose;
-- NULL for the icon of its system.
ALTER TABLE devices ADD COLUMN icon TEXT;
