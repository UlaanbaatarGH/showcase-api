-- Showcase V0.6: SC 261219-1 item Comment [user] -- one comment per
-- (item, rater). Separate from item_rating so a comment survives a
-- rating change. Idempotent: safe to re-run.

create table if not exists item_comment (
  id        serial primary key,
  folder_id bigint not null references folder(id) on delete cascade,
  user_id   uuid not null references app_user(id) on delete cascade,
  comment   text not null default '',
  unique (folder_id, user_id)
);

create index if not exists item_comment_folder_idx on item_comment(folder_id);

-- Same posture as 048: backend connects as owner, PostgREST denied.
alter table item_comment enable row level security;
