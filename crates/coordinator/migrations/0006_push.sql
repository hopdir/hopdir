-- Where Apple or Google reach a phone, to say that a new device waits to be
-- approved (ADR 0108). Set by the phone itself, once its user agrees.
ALTER TABLE devices ADD COLUMN push_token TEXT;
