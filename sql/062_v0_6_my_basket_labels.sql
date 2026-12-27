-- Showcase V0.6: French and Japanese labels (FIX509) of:
--   SC 261216-1 / SC 261221-2  My ratings renamed My basket
--   SC 261227-23               Other baskets, Projects
--   SC 261227-20               push to an External Basket refused
-- Labels already edited by an admin win over these. Idempotent: safe to
-- re-run.

update language l
set labels = coalesce(l.labels, '{}'::jsonb) || (
  select jsonb_object_agg(
    s.key, s.value || coalesce(l.labels->s.key, '{}'::jsonb)
  )
  from jsonb_each(n.labels) s
)
from (values
  ('fr', $j${
    "400. App home page": {"My basket": "Mon panier"},
    "503. Catalogue header panel": {"My basket": "Mon panier"},
    "700. My ratings view": {
      "My basket": "Mon panier",
      "Other baskets": "Autres paniers",
      "Projects": "Projets"
    },
    "502. Catalogue view": {
      "Not pushed: the Item has a rating other than a red cross.": "Non ajouté : l'objet a une note autre qu'une croix rouge."
    }
  }$j$::jsonb),
  ('ja', $j${
    "400. App home page": {"My basket": "マイバスケット"},
    "503. Catalogue header panel": {"My basket": "マイバスケット"},
    "700. My ratings view": {
      "My basket": "マイバスケット",
      "Other baskets": "その他のバスケット",
      "Projects": "プロジェクト"
    },
    "502. Catalogue view": {
      "Not pushed: the Item has a rating other than a red cross.": "追加できません：赤いバツ以外の評価があります。"
    }
  }$j$::jsonb)
) as n(code, labels)
where lower(l.code) = n.code;
