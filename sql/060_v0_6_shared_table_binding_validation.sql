-- Showcase V0.6: SC 261222-19 Validate binding / SC 261222-20 Invalidate
-- binding of Shared table rows. A row is identified by its binding
-- column values (row_key), since its index changes on re-import.
-- state 'valid': items = the memorized binding, list of
-- [project-name, item-ref] (SC 261221-5 checks it is still the same);
-- state 'invalid': items empty (binding cleared, red cross kept).
-- RLS on, no policies (same posture as 048). Idempotent: safe to re-run.

create table if not exists shared_table_binding (
  id         bigserial primary key,
  table_id   bigint not null references shared_table(id) on delete cascade,
  row_key    text not null,
  state      text not null check (state in ('valid', 'invalid')),
  items      jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now(),
  unique (table_id, row_key)
);

alter table shared_table_binding enable row level security;
