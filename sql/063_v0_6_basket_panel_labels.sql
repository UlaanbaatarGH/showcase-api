-- Showcase V0.6: French and Japanese labels (FIX509) of SC 261227-23, the
-- left panel of My basket: Other basket, Project, Location, Category.
-- Independent of 062 (either can run first). Labels already edited by an
-- admin win over these. Idempotent: safe to re-run.

update language l
set labels = coalesce(l.labels, '{}'::jsonb) || (
  select jsonb_object_agg(
    s.key, s.value || coalesce(l.labels->s.key, '{}'::jsonb)
  )
  from jsonb_each(n.labels) s
)
from (values
  ('fr', $j${
    "700. My ratings view": {
      "Other basket": "Autre panier",
      "Project": "Projet",
      "Location": "Lieu",
      "Category": "Catégorie"
    }
  }$j$::jsonb),
  ('ja', $j${
    "700. My ratings view": {
      "Other basket": "その他のバスケット",
      "Project": "プロジェクト",
      "Location": "場所",
      "Category": "カテゴリ"
    }
  }$j$::jsonb)
) as n(code, labels)
where lower(l.code) = n.code;
