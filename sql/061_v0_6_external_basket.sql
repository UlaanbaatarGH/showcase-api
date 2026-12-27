-- Showcase V0.6: SC 261227-2 Admin/Baskets panel, SC 261227-14 Item
-- field External basket. One list of baskets common to all projects;
-- an Item belongs to 0 or 1 basket (none by default). Deleting a basket
-- only takes its Items out of it (on delete set null).
-- RLS on, no policies (same posture as 048). Idempotent: safe to re-run.

create table if not exists external_basket (
  id         bigserial primary key,
  name       text not null,
  shortname  text not null default '',
  shortcut   text not null default '',
  is_active  boolean not null default true,
  sort_order integer not null default 0
);
create unique index if not exists external_basket_name_uidx
  on external_basket (lower(name));

alter table external_basket enable row level security;

alter table folder add column if not exists external_basket_id bigint
  references external_basket(id) on delete set null;
create index if not exists folder_external_basket_idx
  on folder (external_basket_id) where external_basket_id is not null;

-- FIX509: French and Japanese labels of the new panel. Labels already
-- edited by an admin win over these.
update language l
set labels = jsonb_set(
  jsonb_set(
    coalesce(l.labels, '{}'::jsonb),
    '{410. Admin menu}',
    (n.labels->'410. Admin menu') || coalesce(l.labels->'410. Admin menu', '{}'::jsonb)
  ),
  '{410. External baskets panel}',
  (n.labels->'410. External baskets panel')
    || coalesce(l.labels->'410. External baskets panel', '{}'::jsonb)
)
from (values
  ('fr', $j${
    "410. Admin menu": {"External baskets": "Paniers externes"},
    "410. External baskets panel": {
      "External baskets": "Paniers externes",
      "List of external baskets": "Liste des paniers externes",
      "Active": "Actif",
      "Inactive": "Inactif",
      "Name": "Nom",
      "Shortname": "Nom court",
      "Key shortcut": "Raccourci clavier",
      "Press the keys": "Appuyez sur les touches",
      "Add basket": "Ajouter un panier",
      "Delete basket": "Supprimer le panier",
      "No basket yet.": "Aucun panier.",
      "Cancel": "Annuler",
      "Save": "Enregistrer",
      "Loading…": "Chargement…",
      "Every basket needs a name.": "Chaque panier doit avoir un nom.",
      "Two baskets cannot have the same name: {name}": "Deux paniers ne peuvent pas avoir le même nom : {name}",
      "Two baskets cannot have the same key shortcut: {key}": "Deux paniers ne peuvent pas avoir le même raccourci clavier : {key}",
      "{key} is already used by the app.": "{key} est déjà utilisé par l'application."
    }
  }$j$::jsonb),
  ('ja', $j${
    "410. Admin menu": {"External baskets": "外部バスケット"},
    "410. External baskets panel": {
      "External baskets": "外部バスケット",
      "List of external baskets": "外部バスケット一覧",
      "Active": "有効",
      "Inactive": "無効",
      "Name": "名前",
      "Shortname": "短縮名",
      "Key shortcut": "ショートカットキー",
      "Press the keys": "キーを押してください",
      "Add basket": "バスケットを追加",
      "Delete basket": "バスケットを削除",
      "No basket yet.": "バスケットはまだありません。",
      "Cancel": "キャンセル",
      "Save": "保存",
      "Loading…": "読み込み中…",
      "Every basket needs a name.": "すべてのバスケットに名前が必要です。",
      "Two baskets cannot have the same name: {name}": "同じ名前のバスケットは作成できません：{name}",
      "Two baskets cannot have the same key shortcut: {key}": "同じショートカットキーは使用できません：{key}",
      "{key} is already used by the app.": "{key} は既にアプリで使用されています。"
    }
  }$j$::jsonb)
) as n(code, labels)
where lower(l.code) = n.code;
