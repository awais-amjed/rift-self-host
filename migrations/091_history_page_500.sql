-- ============================================================
-- Rift — 091: a page of history may hold 500
-- ============================================================
-- `channel_messages` (003) and `dm_messages_page` (051) clamp a page at 101
-- rows: the 100 the chat could ever want, and the row past it that says
-- there is more. The clamp is there so no caller can ask for a whole history
-- at once, and that stays.
--
-- What changes is the size. A device's search index downloads older
-- messages in the background, a page at a time with a pause after each, and
-- at 100 a page that walk is mostly pauses. Measured Dec 12 2026 through
-- PostgREST, on a 20,000-message channel among 200,000: a page of 100 took
-- 2.7–3.4 ms and a page of 500 7.5–12.4 ms, so the server's whole walk
-- went from 0.5–0.7 s to 0.3–0.5 s, and the device's from about five
-- minutes of pauses to one. A reply of 500 is 0.4–0.8 MB. The chat still
-- asks for 51.
--
-- An app that asks a server from before this for 500 gets 101 back. It reads
-- a page of 101 or more as one that may have more after it, so it walks on
-- either way. Opening a DM (`dm_open`, 086) keeps its own clamp: it serves
-- the chat alone.
--
-- The bodies are 003's and 051's, with the clamp moved.

CREATE OR REPLACE FUNCTION channel_messages(
  p_channel UUID,
  p_before  BIGINT  DEFAULT NULL,
  p_after   BIGINT  DEFAULT NULL,
  p_limit   INTEGER DEFAULT 51
) RETURNS SETOF messages
  LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = public AS $$
DECLARE
  -- 500, and the row that proves there is another. A ceiling still, so a
  -- client asking for five thousand gets a page rather than an error.
  v_limit INTEGER := LEAST(GREATEST(COALESCE(p_limit, 51), 1), 501);
BEGIN
  IF p_after IS NOT NULL THEN
    RETURN QUERY
    SELECT m.* FROM app.channel_page_ids(p_channel, NULL, p_after, v_limit) AS p(id)
      JOIN messages m ON m.id = p.id
     ORDER BY m.id;
  ELSE
    RETURN QUERY
    SELECT m.* FROM app.channel_page_ids(p_channel, p_before, NULL, v_limit) AS p(id)
      JOIN messages m ON m.id = p.id
     ORDER BY m.id DESC;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION dm_messages_page(
  p_peer   UUID,
  p_before BIGINT  DEFAULT NULL,
  p_after  BIGINT  DEFAULT NULL,
  p_limit  INTEGER DEFAULT 51
) RETURNS SETOF dm_messages
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_me    UUID    := auth.uid();
  v_low   UUID    := LEAST(v_me, p_peer);
  v_high  UUID    := GREATEST(v_me, p_peer);
  -- The clamp `channel_messages` uses, for the same reason.
  v_limit INTEGER := LEAST(GREATEST(COALESCE(p_limit, 51), 1), 501);
BEGIN
  IF v_me IS NULL OR p_peer IS NULL THEN RETURN; END IF;

  IF p_after IS NOT NULL THEN
    RETURN QUERY
    SELECT d.* FROM dm_messages d
     WHERE LEAST(d.sender_id, d.recipient_id)    = v_low
       AND GREATEST(d.sender_id, d.recipient_id) = v_high
       AND d.id > p_after
     ORDER BY d.id LIMIT v_limit;
  ELSIF p_before IS NOT NULL THEN
    RETURN QUERY
    SELECT d.* FROM dm_messages d
     WHERE LEAST(d.sender_id, d.recipient_id)    = v_low
       AND GREATEST(d.sender_id, d.recipient_id) = v_high
       AND d.id < p_before
     ORDER BY d.id DESC LIMIT v_limit;
  ELSE
    RETURN QUERY
    SELECT d.* FROM dm_messages d
     WHERE LEAST(d.sender_id, d.recipient_id)    = v_low
       AND GREATEST(d.sender_id, d.recipient_id) = v_high
     ORDER BY d.id DESC LIMIT v_limit;
  END IF;
END $$;

REVOKE ALL ON FUNCTION channel_messages(UUID, BIGINT, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION channel_messages(UUID, BIGINT, BIGINT, INTEGER) TO authenticated;
REVOKE ALL ON FUNCTION dm_messages_page(UUID, BIGINT, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION dm_messages_page(UUID, BIGINT, BIGINT, INTEGER) TO authenticated;
