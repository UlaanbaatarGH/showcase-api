-- Showcase V0.6: SC 261217-3 <user-preferred-language>.
-- The language a user wants the app in, set in the User panel.
-- Null = app default language (EN). Cleared if the language is deleted.
-- Idempotent: safe to re-run.

alter table app_user
  add column if not exists preferred_language text
  references language(code) on delete set null;
