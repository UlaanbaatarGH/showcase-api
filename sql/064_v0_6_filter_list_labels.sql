-- Showcase V0.6: French and Japanese labels (FIX509) of SC 261227-66, the
-- filtering lists of My basket: All, (all).
-- Independent of 062 and 063. Labels already edited by an admin win over
-- these. Idempotent: safe to re-run.

update language l
set labels = coalesce(l.labels, '{}'::jsonb) || (
  select jsonb_object_agg(
    s.key, s.value || coalesce(l.labels->s.key, '{}'::jsonb)
  )
  from jsonb_each(n.labels) s
)
from (values
  ('fr', $j${"700. My ratings view": {"All": "Tous", "(all)": "(tous)"}}$j$::jsonb),
  ('ja', $j${"700. My ratings view": {"All": "すべて", "(all)": "（すべて）"}}$j$::jsonb)
) as n(code, labels)
where lower(l.code) = n.code;
