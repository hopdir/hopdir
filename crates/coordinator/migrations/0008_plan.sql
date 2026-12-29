-- Which plan the subscription is for, as people read it, such as Personal
-- (ADR 0115); NULL if it was never said.
ALTER TABLE accounts ADD COLUMN plan TEXT;
