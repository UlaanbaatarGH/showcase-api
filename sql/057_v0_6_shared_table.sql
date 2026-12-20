-- Showcase V0.6: SC 261219-6 Shared data table = an uploaded Google sheet.
-- SC 261219-7 url, SC 261219-9 the uploaded table (columns + rows as
-- jsonb, replaced on each Import, SC 261220-2). SC 261206-902 name =
-- the View name in projects, unique (case-insensitive).
-- SC 261220-1: projects the table is visible in as a view (0..N).
-- RLS on, no policies (see 048). Idempotent: safe to re-run.

create table if not exists shared_table (
    id           bigserial primary key,
    name         text not null,
    url          text not null default '',
    columns      jsonb not null default '[]'::jsonb,
    rows         jsonb not null default '[]'::jsonb,
    imported_at  timestamptz,
    sort_order   integer not null default 0
);
create unique index if not exists shared_table_name_uidx
    on shared_table (lower(name));

create table if not exists shared_table_project (
    table_id    bigint not null references shared_table(id) on delete cascade,
    project_id  bigint not null references project(id) on delete cascade,
    primary key (table_id, project_id)
);

alter table shared_table         enable row level security;
alter table shared_table_project enable row level security;
