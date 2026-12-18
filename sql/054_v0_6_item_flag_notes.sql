-- Showcase V0.6: SC 261218-7 <item-flag-notes>.
-- Free text explaining why an item is flagged (comes with is_flagged, 046).
-- Idempotent: safe to re-run.

alter table folder add column if not exists flag_notes text not null default '';
