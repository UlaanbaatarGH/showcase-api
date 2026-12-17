-- Showcase V0.6: SC 261217-2 <panel-languages> active checkbox.
-- is_active marks a language as offered to users; existing languages
-- stay active. The Language panel moved from project Setup to the
-- Admin menu, so its own labels section is renamed in every language
-- row ('509. Setup panel/Language tab' -> '509. Languages panel').
-- Idempotent: safe to re-run.

alter table language add column if not exists is_active boolean not null default true;

update language
   set labels = (labels - '509. Setup panel/Language tab')
              || jsonb_build_object(
                   '509. Languages panel',
                   coalesce(labels->'509. Languages panel', '{}'::jsonb)
                   || (labels->'509. Setup panel/Language tab'))
 where labels ? '509. Setup panel/Language tab';
