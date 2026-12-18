-- SC 261218-22: thumbnails of elongated images (side ratio > 1.3) now keep
-- the full longer side instead of a square centre crop. Existing thumbnails
-- are all square crops: clearing thumb_created_at makes the backend's
-- startup backfill (_backfill_thumbnails) regenerate every thumbnail with
-- the new rule on the next restart of the API (Render redeploy).
update image set thumb_created_at = null;
