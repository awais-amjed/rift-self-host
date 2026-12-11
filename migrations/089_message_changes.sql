-- ============================================================
-- Rift self-hosted server — 089: deleted messages are logged, so a device
-- that keeps a searchable copy can follow them
-- ============================================================
-- Message search runs on each device, over text it has decrypted and keeps in
-- an encrypted index (the app's `docs/message-search/DESIGN.md`, *Keeping it
-- true*). A delete used to remove the row and leave no trace, so a device that
-- was away when a sender or a moderator took a message back had no way to
-- learn of it, and the message stayed findable there. This adds:
--
--   * `message_tombstones`, written by a trigger on `messages` and
--     `dm_messages`: which message went, and when. Nothing else of it. Not
--     written for a retention or history-cap pass (`rift.retention`, which the
--     server purge sets too), for a channel being deleted (its messages go
--     with it, and devices see the channel leave the list), or for an
--     account's messages going with the account (cleanup, not someone taking
--     back what they said; devices keep those as "only on this device").
--     Swept after 90 days.
--   * `message_changes_since`: the deletes since a time in what the caller can
--     read, a page at a time, each conversation's oldest surviving id
--     (anything older that a device holds was removed by retention), and the
--     time to ask from next. A device asking for the first time, or after more
--     than 90 days away, is told it is stale and rechecks the ids it holds
--     with `message_ids_present`. For members only: a bot keeps no index, and
--     is refused, as is anyone banned or gone.
--   * `edited_messages_since` / `edited_dm_messages_since`: rows edited since
--     a time, under the read policies, paged by (edited_at, id).
--   * `servers.devices_follow_retention` and a channel override: whether
--     members' devices drop what retention removed instead of keeping it as
--     "only on this device". Returned with the server's details.
--
-- A server without this file answers PGRST202 for the RPCs, and the app
-- indexes nothing of it.

-- ── The log ─────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS message_tombstones (
  id         BIGSERIAL   PRIMARY KEY,
  channel_id UUID,
  dm_low     UUID,
  dm_high    UUID,
  message_id BIGINT      NOT NULL,
  deleted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT message_tombstones_one_place CHECK (
    (channel_id IS NOT NULL AND dm_low IS NULL AND dm_high IS NULL)
    OR (channel_id IS NULL AND dm_low IS NOT NULL AND dm_high IS NOT NULL
        AND dm_low < dm_high))
);

-- No foreign keys: a tombstone outlives its channel or its people on purpose,
-- for as long as the sweep lets it, and is read only by the functions below.
-- Read by where, then when: a member's channels and their own DMs.
CREATE INDEX IF NOT EXISTS idx_message_tombstones_channel
  ON message_tombstones (channel_id, deleted_at) WHERE channel_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_message_tombstones_dm_low
  ON message_tombstones (dm_low, deleted_at) WHERE dm_low IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_message_tombstones_dm_high
  ON message_tombstones (dm_high, deleted_at) WHERE dm_high IS NOT NULL;
-- And the sweep's.
CREATE INDEX IF NOT EXISTS idx_message_tombstones_deleted
  ON message_tombstones (deleted_at);

COMMENT ON TABLE message_tombstones IS
  'Messages a sender or a moderator deleted, for devices to drop from their '
  'search index. Read only through message_changes_since; swept after 90 days.';

-- One statement at a time, since a moderator may delete in bulk. A message
-- whose channel is gone, or whose sender (or either DM party) is gone, went
-- with them and is not logged: the join drops it. A server notice or a
-- webhook's has no sender and is logged. Button presses are never shown, and
-- an ephemeral reply is one person's, so neither is logged: the log is read
-- by everyone in the channel.
CREATE OR REPLACE FUNCTION app.log_deleted_messages() RETURNS TRIGGER
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF current_setting('rift.retention', true) = 'on' THEN
    RETURN NULL;
  END IF;
  IF TG_TABLE_NAME = 'messages' THEN
    INSERT INTO message_tombstones (channel_id, message_id)
    SELECT g.channel_id, g.id
      FROM gone g
      JOIN channels c ON c.id = g.channel_id
     WHERE NOT g.is_interaction
       AND g.ephemeral_for IS NULL
       AND (g.sender_id IS NULL
            OR EXISTS (SELECT 1 FROM users u WHERE u.id = g.sender_id));
  ELSE
    INSERT INTO message_tombstones (dm_low, dm_high, message_id)
    SELECT LEAST(g.sender_id, g.recipient_id), GREATEST(g.sender_id, g.recipient_id), g.id
      FROM gone g
     WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = g.sender_id)
       AND EXISTS (SELECT 1 FROM users u WHERE u.id = g.recipient_id);
  END IF;
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS messages_log_deleted ON messages;
CREATE TRIGGER messages_log_deleted AFTER DELETE ON messages
  REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION app.log_deleted_messages();

DROP TRIGGER IF EXISTS dm_messages_log_deleted ON dm_messages;
CREATE TRIGGER dm_messages_log_deleted AFTER DELETE ON dm_messages
  REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION app.log_deleted_messages();

-- Daily. A device away longer than the log is kept rechecks its ids instead.
CREATE OR REPLACE FUNCTION app.sweep_message_tombstones() RETURNS VOID
  LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  DELETE FROM message_tombstones WHERE deleted_at < now() - interval '90 days';
$$;

SELECT cron.unschedule('rift-tombstone-sweep')
  WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'rift-tombstone-sweep');
SELECT cron.schedule('rift-tombstone-sweep', '41 4 * * *',
  $$SELECT app.sweep_message_tombstones()$$);

-- ── Edits ───────────────────────────────────────────────────
-- Few rows are ever edited, so these stay small.

CREATE INDEX IF NOT EXISTS idx_messages_edited ON messages (edited_at, id)
  WHERE edited_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_dm_messages_edited ON dm_messages (edited_at, id)
  WHERE edited_at IS NOT NULL;

-- ── The owner's setting ─────────────────────────────────────
-- false, the default: members' devices keep their copies of what retention
-- or the history cap removed, marked as only on that device. true: they drop
-- them. A channel's NULL follows the server. Honoured by Rift's own apps.

ALTER TABLE servers  ADD COLUMN IF NOT EXISTS devices_follow_retention BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE channels ADD COLUMN IF NOT EXISTS devices_follow_retention BOOLEAN;

-- Beside the retention columns; who may write is still
-- `channels_update_managers`.
GRANT UPDATE (devices_follow_retention) ON channels TO authenticated;

-- ── What changed since ──────────────────────────────────────
-- The time to ask from next is a few minutes back from now: a delete stamped
-- just before this read but committed just after it is then still ahead of
-- the next ask. Seen twice, a delete is dropped twice, which costs nothing.
--
-- The deletes come a page at a time, in the log's order: `more` says there is
-- another, asked for with the same `p_since` and `p_after` set to `last`. So a
-- moderator removing a spammer's thousands of messages costs devices a few
-- pages, not a recheck of everything they hold.
--
-- `oldest` is each readable channel's oldest message a member sees (not a
-- button press, not an ephemeral reply), null for a channel with nothing left,
-- and each DM conversation's, but only on a server whose DMs have a retention
-- or a cap: without one, nothing in a DM goes but by its sender's hand. It
-- comes with the first page only.

CREATE OR REPLACE FUNCTION app.refuse_non_member() RETURNS VOID
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL OR app.server_id() IS NULL OR app.is_bot() THEN
    RAISE EXCEPTION 'not_a_member' USING ERRCODE = 'insufficient_privilege';
  END IF;
END $$;

CREATE OR REPLACE FUNCTION message_changes_since(
  p_since TIMESTAMPTZ,
  p_after BIGINT  DEFAULT 0,
  p_limit INTEGER DEFAULT 5000
) RETURNS JSONB
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  c_page    CONSTANT INTEGER := LEAST(GREATEST(COALESCE(p_limit, 5000), 1), 5000);
  v_me      UUID;
  v_chans   UUID[];
  v_stale   BOOLEAN := p_since IS NULL OR p_since < now() - interval '90 days';
  v_deleted JSONB := '[]'::jsonb;
  v_last    BIGINT := COALESCE(p_after, 0);
  v_more    BOOLEAN := false;
  v_oldest  JSONB := '[]'::jsonb;
  v_dm_kept BOOLEAN;
BEGIN
  PERFORM app.refuse_non_member();
  v_me := auth.uid();
  v_chans := app.visible_channels();

  IF NOT v_stale THEN
    WITH page AS (
      SELECT t.id, t.channel_id, t.dm_low, t.dm_high, t.message_id
        FROM message_tombstones t
       WHERE t.deleted_at >= p_since
         AND t.id > COALESCE(p_after, 0)
         AND (t.channel_id = ANY (v_chans) OR t.dm_low = v_me OR t.dm_high = v_me)
       ORDER BY t.id
       LIMIT c_page + 1
    )
    SELECT COALESCE(jsonb_agg(
             CASE WHEN p.channel_id IS NOT NULL
                  THEN jsonb_build_object('channel_id', p.channel_id, 'id', p.message_id)
                  ELSE jsonb_build_object(
                         'peer_id', CASE WHEN p.dm_low = v_me THEN p.dm_high ELSE p.dm_low END,
                         'id', p.message_id)
             END ORDER BY p.id) FILTER (WHERE p.n <= c_page), '[]'::jsonb),
           COALESCE(max(p.id) FILTER (WHERE p.n <= c_page), COALESCE(p_after, 0)),
           count(*) > c_page
      INTO v_deleted, v_last, v_more
      FROM (SELECT page.*, row_number() OVER (ORDER BY page.id) AS n FROM page) p;
  END IF;

  IF COALESCE(p_after, 0) = 0 THEN
    SELECT COALESCE(jsonb_agg(jsonb_build_object('channel_id', c.id,
             'id', (SELECT min(m.id) FROM messages m
                     WHERE m.channel_id = c.id
                       AND NOT m.is_interaction AND m.ephemeral_for IS NULL))),
             '[]'::jsonb)
      INTO v_oldest
      FROM (SELECT DISTINCT unnest(v_chans) AS id) c;

    SELECT COALESCE(s.dm_retention_days, s.message_retention_days) > 0
           OR COALESCE(s.dm_history_cap, s.message_history_cap) > 0
      INTO v_dm_kept
      FROM servers s WHERE s.id = app.server_id();
    IF v_dm_kept THEN
      -- One probe of the pair index per conversation the caller has.
      v_oldest := v_oldest || COALESCE((
        SELECT jsonb_agg(jsonb_build_object('peer_id', h.peer_id,
                 'id', (SELECT min(d.id) FROM dm_messages d
                         WHERE LEAST(d.sender_id, d.recipient_id) = LEAST(v_me, h.peer_id)
                           AND GREATEST(d.sender_id, d.recipient_id) = GREATEST(v_me, h.peer_id))))
          FROM dm_conversation_heads h
         WHERE h.user_id = v_me), '[]'::jsonb);
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'now',     now() - interval '5 minutes',
    'stale',   v_stale,
    'deleted', v_deleted,
    'more',    v_more,
    'last',    v_last,
    'oldest',  v_oldest);
END $$;

COMMENT ON FUNCTION message_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) IS
  'What a device''s search index must follow since p_since: deleted ids in '
  'what the caller can read (paged: more, last), each conversation''s oldest '
  'surviving id, and the time to ask from next. Stale when p_since is null or '
  'older than the log.';

-- Edited rows since a time, oldest edit first, paged by (edited_at, id): the
-- next page passes the last row's edited_at and id. `p_since` is the `now`
-- of `message_changes_since`, not an edited_at seen before: an edit stamped
-- earlier but committed later would fall behind that. Under
-- `messages_select` and `dm_messages_select`, so a member is given only what
-- they could read anyway. The comparison names the arguments bare, so it is
-- an index condition ahead of the policy.
CREATE OR REPLACE FUNCTION edited_messages_since(
  p_since    TIMESTAMPTZ,
  p_after_id BIGINT  DEFAULT 0,
  p_limit    INTEGER DEFAULT 500
) RETURNS SETOF messages
  LANGUAGE sql STABLE SECURITY INVOKER SET search_path = public AS $$
  SELECT m.* FROM messages m
   WHERE m.edited_at IS NOT NULL
     AND (m.edited_at, m.id) > (p_since, p_after_id)
   ORDER BY m.edited_at, m.id
   LIMIT LEAST(GREATEST(COALESCE(p_limit, 500), 1), 1000);
$$;

CREATE OR REPLACE FUNCTION edited_dm_messages_since(
  p_since    TIMESTAMPTZ,
  p_after_id BIGINT  DEFAULT 0,
  p_limit    INTEGER DEFAULT 500
) RETURNS SETOF dm_messages
  LANGUAGE sql STABLE SECURITY INVOKER SET search_path = public AS $$
  SELECT d.* FROM dm_messages d
   WHERE d.edited_at IS NOT NULL
     AND (d.edited_at, d.id) > (p_since, p_after_id)
   ORDER BY d.edited_at, d.id
   LIMIT LEAST(GREATEST(COALESCE(p_limit, 500), 1), 1000);
$$;

-- Which of up to 5000 ids still exist in one conversation the caller can
-- read: how a device away longer than the log rechecks what it holds. Ids,
-- not a range, since one sequence numbers every channel's messages and a
-- conversation's own are scattered through it. Only rows a member would see:
-- not a button press, not an ephemeral reply. A definer, so the access is
-- checked here, once.
CREATE OR REPLACE FUNCTION message_ids_present(
  p_channel UUID, p_peer UUID, p_ids BIGINT[]
) RETURNS BIGINT[]
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_me UUID;
BEGIN
  IF (p_channel IS NULL) = (p_peer IS NULL) THEN
    RAISE EXCEPTION 'name a channel or a peer'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF p_ids IS NULL OR cardinality(p_ids) > 5000 THEN
    RAISE EXCEPTION 'at most 5000 ids'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  PERFORM app.refuse_non_member();
  v_me := auth.uid();
  IF p_channel IS NOT NULL THEN
    IF NOT (p_channel = ANY (app.visible_channels())) THEN
      RETURN '{}'::bigint[];
    END IF;
    RETURN COALESCE((SELECT array_agg(m.id ORDER BY m.id) FROM messages m
                      WHERE m.id = ANY (p_ids) AND m.channel_id = p_channel
                        AND NOT m.is_interaction AND m.ephemeral_for IS NULL),
                    '{}'::bigint[]);
  END IF;
  RETURN COALESCE((SELECT array_agg(d.id ORDER BY d.id) FROM dm_messages d
                    WHERE d.id = ANY (p_ids)
                      AND LEAST(d.sender_id, d.recipient_id) = LEAST(v_me, p_peer)
                      AND GREATEST(d.sender_id, d.recipient_id) = GREATEST(v_me, p_peer)),
                  '{}'::bigint[]);
END $$;

-- ── The details ─────────────────────────────────────────────
-- As 058 left it, plus `devices_follow_retention` for the server and each
-- channel.

CREATE OR REPLACE FUNCTION public.get_server_details()
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $$
  WITH me AS (
    SELECT u.* FROM users u WHERE u.id = (SELECT auth.uid())
  ),
  srv AS (
    SELECT s.* FROM servers s LIMIT 1
  ),
  managed AS (
    SELECT cm.channel_id FROM channel_members cm
     WHERE cm.user_id = auth.uid() AND cm.can_manage
  ),
  -- Read once; each channel's overrides are applied to it below.
  mine AS (
    SELECT my_permissions() AS bits
  ),
  ovr AS (
    SELECT * FROM app.my_channel_overrides()
  ),
  chans AS (
    SELECT jsonb_agg(jsonb_build_object(
             'id',             c.id,
             'name',           c.name,
             'channel_type',   c.channel_type,
             'retention_days', c.retention_days,
             'history_cap',    c.history_cap,
             'devices_follow_retention', c.devices_follow_retention,
             'is_private',     c.is_private,
             'is_encrypted',   c.is_encrypted,
             'livekit_node_id', c.livekit_node_id,
             'voice_node_id',   (SELECT vr.node_id FROM voice_rooms vr
                                  WHERE vr.channel_id = c.id),
             'can_manage',     c.is_private
                                 AND EXISTS (SELECT 1 FROM managed m
                                              WHERE m.channel_id = c.id),
             'my_permissions', app.override_bits(
                                 (SELECT bits FROM mine),
                                 o.ev_allow, o.ev_deny, o.rl_allow, o.rl_deny))
             ORDER BY c.channel_type, c."position", c.name) AS rows
      FROM channels c
      LEFT JOIN ovr o ON o.channel_id = c.id
  ),
  nodes AS (
    SELECT jsonb_agg(jsonb_build_object(
             'id',         n.id,
             'label',      n.label,
             'url',        n.url,
             'is_default', n.is_default)
             ORDER BY n.is_default DESC, n.label) AS rows
      FROM livekit_nodes n
  )
  SELECT CASE
    WHEN NOT EXISTS (SELECT 1 FROM me) THEN NULL
    ELSE (jsonb_build_object('user', (
      SELECT jsonb_build_object(
        'id',              me.id,
        'username',        me.username,
        'display_name',    me.display_name,
        'avatar_path',     me.avatar_path,
        'chat_public_key', me.chat_public_key,
        'is_muted',        me.is_muted,
        'is_deafened',     me.is_deafened,
        'is_banned',       me.is_banned,
        'is_kicked',       me.kicked_at IS NOT NULL,
        'has_left',        me.left_at IS NOT NULL,
        'is_bot',          me.is_bot,
        'manifest',        me.manifest,
        'timed_out_until', me.timed_out_until,
        'dm_policy',       me.dm_policy,
        'permissions', jsonb_build_object(
          'is_server_admin',    me.is_server_admin,
          'is_channel_manager', me.is_channel_manager,
          'can_create_tokens',  me.can_create_tokens,
          'is_owner',           me.is_owner,
          'permission_bits',    (SELECT bits FROM mine)))
        FROM me))
      || CASE WHEN (SELECT me.is_banned FROM me)
              THEN jsonb_build_object('channels', '[]'::jsonb)
              ELSE jsonb_build_object(
                'server_id',   (SELECT srv.id          FROM srv),
                'name',        (SELECT srv.name        FROM srv),
                'icon_url',    (SELECT srv.icon_url    FROM srv),
                'livekit_url', (SELECT srv.livekit_url FROM srv),
                'channels',    COALESCE((SELECT rows FROM chans), '[]'::jsonb),
                'max_attachment_bytes',
                  (SELECT srv.max_attachment_bytes   FROM srv),
                'message_retention_days',
                  (SELECT srv.message_retention_days FROM srv),
                'message_history_cap',
                  (SELECT srv.message_history_cap    FROM srv),
                'dm_retention_days',
                  (SELECT srv.dm_retention_days      FROM srv),
                'dm_history_cap',
                  (SELECT srv.dm_history_cap         FROM srv),
                'devices_follow_retention',
                  (SELECT srv.devices_follow_retention FROM srv),
                'max_voice_participants',
                  (SELECT srv.max_voice_participants FROM srv),
                'max_share_mbps',
                  (SELECT srv.max_share_mbps         FROM srv),
                'max_members',
                  (SELECT srv.max_members            FROM srv),
                'max_storage_bytes',
                  (SELECT srv.max_storage_bytes      FROM srv),
                'dm_openings_per_hour',
                  (SELECT srv.dm_openings_per_hour   FROM srv),
                'storage_used', server_storage_used(),
                'max_file_bytes', max_file_bytes(),
                'livekit_nodes', COALESCE((SELECT rows FROM nodes), '[]'::jsonb),
                'console_update', app.console_update())
         END)
  END;
$$;

-- ── Grants ──────────────────────────────────────────────────

REVOKE ALL ON message_tombstones FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE message_tombstones_id_seq FROM PUBLIC, anon, authenticated;
ALTER TABLE message_tombstones ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON FUNCTION app.log_deleted_messages() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION app.sweep_message_tombstones() FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION app.refuse_non_member() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION message_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION message_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) TO authenticated;
REVOKE ALL ON FUNCTION edited_messages_since(TIMESTAMPTZ, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION edited_messages_since(TIMESTAMPTZ, BIGINT, INTEGER) TO authenticated;
REVOKE ALL ON FUNCTION edited_dm_messages_since(TIMESTAMPTZ, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION edited_dm_messages_since(TIMESTAMPTZ, BIGINT, INTEGER) TO authenticated;
REVOKE ALL ON FUNCTION message_ids_present(UUID, UUID, BIGINT[]) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION message_ids_present(UUID, UUID, BIGINT[]) TO authenticated;

REVOKE ALL ON FUNCTION get_server_details() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION get_server_details() TO authenticated;
