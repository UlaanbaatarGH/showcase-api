-- Showcase V0.6: SC 261222-1 Project panel > Field > Colour —
-- project colour, edited with a colour picker. Hex text, null = unset.
-- Idempotent: safe to re-run.

alter table project
  add column if not exists colour text;
