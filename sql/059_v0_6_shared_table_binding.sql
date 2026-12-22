-- Showcase V0.6: Shared Table setup panel binding fields.
-- SC 261222-9 Binding item property: the property label, looked up in
-- each project of the table (properties belong to a project).
-- SC 261222-10 / SC 261222-11 Binding Table column1 / column2: column
-- names, so they survive a re-import that reorders columns.
-- Empty = unset. Idempotent: safe to re-run.

alter table shared_table
  add column if not exists binding_property text not null default '',
  add column if not exists binding_col1     text not null default '',
  add column if not exists binding_col2     text not null default '';
