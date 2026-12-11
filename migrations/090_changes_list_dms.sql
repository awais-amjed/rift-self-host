-- ============================================================
-- Rift — 090: say whether a catch-up lists the caller's DM conversations
-- ============================================================
-- `message_changes_since` (089) gives each DM conversation's oldest surviving
-- id only on a server whose DMs have a retention or a cap. A conversation
-- that retention emptied has no head left (`app.forget_dm_head`), so it is
-- missing from that list, and a device could not tell it from a server that
-- lists no DMs at all. What retention removed then stayed findable on every
-- device as if it were still on the server, and was never removed where the
-- owner has members' devices follow retention.
--
-- This adds `dms_listed` to the answer: true when the DM conversations are
-- listed, so one a device holds that is missing has nothing left. Sent with
-- the first page, as `oldest` is. The body is otherwise 089's.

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
  v_dm_kept BOOLEAN := false;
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

    SELECT COALESCE(COALESCE(s.dm_retention_days, s.message_retention_days) > 0
             OR COALESCE(s.dm_history_cap, s.message_history_cap) > 0, false)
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
    'oldest',  v_oldest,
    'dms_listed', v_dm_kept);
END $$;

REVOKE ALL ON FUNCTION message_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION message_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) TO authenticated;

COMMENT ON FUNCTION message_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) IS
  'What a device''s search index must follow since p_since: deleted ids in '
  'what the caller can read (paged: more, last), each conversation''s oldest '
  'surviving id, whether the DM conversations are among them (dms_listed), '
  'and the time to ask from next. Stale when p_since is null or older than '
  'the log.';
