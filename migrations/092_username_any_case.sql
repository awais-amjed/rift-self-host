-- ============================================================
-- Rift — 092: a username is taken whatever its capitals
-- ============================================================
-- A member keeps the capitals they typed ("Benny"), but a mention matches a
-- name whatever its capitals (`members_by_usernames` compares lowercased), and
-- so does the member search. `UNIQUE (server_id, username)` and
-- `register_user` compared the name exactly, so "Sam" could join a server
-- that had a "sam": two people one `@sam` named at once, who looked like one
-- person to everybody else.
--
-- So a name is now one per server whatever its capitals: a unique index on
-- `(server_id, lower(username))`, and `register_user` answers
-- `username_taken` for a name that differs from a member's only in capitals.
-- The index takes `idx_users_username_prefix`'s place: the same columns and
-- `text_pattern_ops`, so the member search's prefix scans keep it, and one
-- index serves both.
--
-- A server may already hold such twins, and the index cannot be built over
-- them. The member who joined first keeps the name; each later one becomes
-- the name with `_2` (or `_3`, and so on, whatever is free) on the end, cut
-- to fit 32 characters. Banned and kicked members keep their rows, and their
-- names, so they count too. Checked Dec 14 2026 on a scratch database
-- migrated to 091 with "sam", "Sam" and "SAM" in one server and "Sam" in
-- another.
--
-- `register_user` is 044's, with the name compared lowercased.

-- ── Twins already here ───────────────────────────────────────
DO $$
DECLARE
  r     RECORD;
  v_n   INTEGER;
  v_new TEXT;
BEGIN
  FOR r IN
    SELECT t.id, t.server_id, t.username
      FROM (SELECT u.id, u.server_id, u.username,
                   row_number() OVER (PARTITION BY u.server_id, lower(u.username)
                                      ORDER BY u.created_at, u.id) AS n
              FROM users u) t
     WHERE t.n > 1
     ORDER BY t.server_id, lower(t.username), t.n
  LOOP
    v_n := 2;
    LOOP
      v_new := left(r.username, 31 - length(v_n::text)) || '_' || v_n;
      EXIT WHEN NOT EXISTS (
        SELECT 1 FROM users u
         WHERE u.server_id = r.server_id AND lower(u.username) = lower(v_new));
      v_n := v_n + 1;
    END LOOP;
    UPDATE users SET username = v_new WHERE id = r.id;
  END LOOP;
END $$;

-- ── One name per server, whatever its capitals ───────────────
CREATE UNIQUE INDEX IF NOT EXISTS users_username_any_case
  ON users (server_id, lower(username) text_pattern_ops);
DROP INDEX IF EXISTS idx_users_username_prefix;

-- ── Joining ──────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION register_user(
  p_invite_code  TEXT,
  p_user_id      UUID,
  p_public_key   TEXT,
  p_stable_id    TEXT,
  p_username     TEXT,
  p_display_name TEXT,
  p_account_tag  TEXT DEFAULT NULL
) RETURNS JSONB
  LANGUAGE plpgsql SET search_path = public AS $$
DECLARE
  v_invite  invites%ROWTYPE;
  v_max     INTEGER;
  v_members INTEGER;
  v_taking  UUID[] := '{}';
  v_tags    TEXT[];
BEGIN
  SELECT * INTO v_invite FROM invites WHERE code = p_invite_code FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('reason', 'not_found');
  END IF;
  IF v_invite.expires_at IS NOT NULL AND v_invite.expires_at <= now() THEN
    DELETE FROM invites WHERE id = v_invite.id;
    RETURN jsonb_build_object('reason', 'expired');
  END IF;
  IF v_invite.max_uses IS NOT NULL AND v_invite.uses >= v_invite.max_uses THEN
    RETURN jsonb_build_object('reason', 'exhausted');
  END IF;

  -- Everybody arriving on this server waits here for whoever came before,
  -- whichever link they used: the member cap is counted under it, and so is
  -- the account (one live identity each).
  SELECT s.max_members INTO v_max
    FROM servers s WHERE s.id = v_invite.server_id FOR NO KEY UPDATE;

  -- A banned account stays banned whichever identity it comes back as, and
  -- through whichever link: the tag is the account, not the link.
  IF p_account_tag IS NOT NULL AND EXISTS (
       SELECT 1 FROM banned_tags
        WHERE server_id = v_invite.server_id AND tag = p_account_tag) THEN
    RETURN jsonb_build_object('reason', 'user_banned');
  END IF;

  IF EXISTS (SELECT 1 FROM users WHERE id = p_user_id) THEN
    -- A kicked member coming back, or one who left (`leave_server` is a kick
    -- by their own hand). The cap applies, the invite's role is theirs, and
    -- the invite is counted. A person comes back through a person's invite
    -- and a bot through a bot invite, never the other way round. A member
    -- still in, or one banned, is the `register` edge function's to answer,
    -- and `already_registered` sends it there.
    IF EXISTS (
         SELECT 1 FROM users u
          WHERE u.id = p_user_id AND u.server_id = v_invite.server_id
            AND u.is_bot = v_invite.is_bot
            AND u.kicked_at IS NOT NULL) THEN
      -- The account behind it: the pass's, and the tag it kept.
      v_tags := ARRAY(
        SELECT DISTINCT x FROM unnest(
          array_append(ARRAY(SELECT t.tag FROM member_account_tags t
                              WHERE t.user_id = p_user_id), p_account_tag)) x
         WHERE x IS NOT NULL);
      v_taking := app.account_live_identities(v_invite.server_id, v_tags, p_user_id);
      IF v_taking IS NULL THEN
        RETURN jsonb_build_object('reason', 'account_in_use');
      END IF;
      -- Asked under the lock, so a ban of any identity of the account that
      -- landed meanwhile is seen.
      IF EXISTS (SELECT 1 FROM banned_tags
                  WHERE server_id = v_invite.server_id AND tag = ANY (v_tags)) THEN
        RETURN jsonb_build_object('reason', 'user_banned');
      END IF;
      -- The seed alone is not the account: the account moved to another
      -- identity, and only its pass moves it back.
      IF p_account_tag IS NULL AND cardinality(v_taking) > 0 THEN
        RETURN jsonb_build_object('reason', 'account_moved');
      END IF;

      IF COALESCE(v_max, 0) > 0 THEN
        SELECT count(*) INTO v_members
          FROM users u
         WHERE u.server_id = v_invite.server_id AND NOT u.is_banned;
        IF v_members - cardinality(v_taking) >= v_max THEN
          RETURN jsonb_build_object('reason', 'server_full');
        END IF;
      END IF;

      PERFORM app.leave_for_account(v_taking);
      UPDATE users SET is_banned = false, kicked_at = NULL WHERE id = p_user_id;
      IF p_account_tag IS NOT NULL THEN
        INSERT INTO member_account_tags (user_id, server_id, tag)
        VALUES (p_user_id, v_invite.server_id, p_account_tag)
        ON CONFLICT DO NOTHING;
      END IF;
      INSERT INTO member_roles (user_id, role_id)
      SELECT p_user_id, r.id
        FROM roles r
       WHERE r.server_id = v_invite.server_id
         AND r.id = v_invite.role_id
         AND app.may_hand_out(v_invite.created_by, r.id)
      ON CONFLICT DO NOTHING;

      UPDATE invites SET uses = uses + 1 WHERE id = v_invite.id;
      IF v_invite.max_uses IS NOT NULL AND v_invite.uses + 1 >= v_invite.max_uses THEN
        DELETE FROM invites WHERE id = v_invite.id;
      END IF;
      RETURN jsonb_build_object('reason', 'readmitted',
                                'server_id', v_invite.server_id,
                                'left', to_jsonb(v_taking));
    END IF;
    RETURN jsonb_build_object('reason', 'already_registered');
  END IF;

  -- A link that needs a Rift account lets in only somebody central vouched
  -- for (`register` checked the pass and hands over its tag).
  IF v_invite.needs_account AND p_account_tag IS NULL THEN
    RETURN jsonb_build_object('reason', 'account_required');
  END IF;
  IF EXISTS (SELECT 1 FROM users
              WHERE server_id = v_invite.server_id
                AND (public_key = p_public_key OR stable_id = p_stable_id)) THEN
    RETURN jsonb_build_object('reason', 'identity_taken');
  END IF;
  -- Taken whatever its capitals: `users_username_any_case` would refuse
  -- the row anyway, and this names the reason.
  IF EXISTS (SELECT 1 FROM users
              WHERE server_id = v_invite.server_id
                AND lower(username) = lower(p_username)) THEN
    RETURN jsonb_build_object('reason', 'username_taken');
  END IF;
  IF p_username !~ '^[A-Za-z0-9_.-]{2,32}$' THEN
    RETURN jsonb_build_object('reason', 'username_invalid');
  END IF;

  -- The same account arriving with a new identity (its seed was lost and made
  -- again) takes its membership over: the old identity leaves and this one
  -- joins. Never the owner's (`account_in_use`). Acted on below, after every
  -- refusal, so a join refused for any other reason leaves it as it was.
  IF p_account_tag IS NOT NULL THEN
    v_taking := app.account_live_identities(
      v_invite.server_id, ARRAY[p_account_tag], p_user_id);
    IF v_taking IS NULL THEN
      RETURN jsonb_build_object('reason', 'account_in_use');
    END IF;
    IF EXISTS (SELECT 1 FROM banned_tags
                WHERE server_id = v_invite.server_id AND tag = p_account_tag) THEN
      RETURN jsonb_build_object('reason', 'user_banned');
    END IF;
  END IF;

  -- The operator's ceiling on members, last: it is a fact about the server,
  -- and everything above is about the caller. Banned members hold no seat;
  -- bots do. A take-over gives the old membership's seat to the new one.
  IF COALESCE(v_max, 0) > 0 THEN
    SELECT count(*) INTO v_members
      FROM users u
     WHERE u.server_id = v_invite.server_id AND NOT u.is_banned;
    IF v_members - cardinality(v_taking) >= v_max THEN
      RETURN jsonb_build_object('reason', 'server_full');
    END IF;
  END IF;

  PERFORM app.leave_for_account(v_taking);

  INSERT INTO users (
    id, server_id, username, display_name, public_key, stable_id, is_bot
  ) VALUES (
    p_user_id, v_invite.server_id, p_username, p_display_name,
    p_public_key, p_stable_id, v_invite.is_bot
  );

  -- The role the invite names, if its maker may still give it. Nothing else:
  -- the baseline is not assigned, and there is no default role.
  INSERT INTO member_roles (user_id, role_id)
  SELECT p_user_id, r.id
    FROM roles r
   WHERE r.server_id = v_invite.server_id
     AND r.id = v_invite.role_id
     AND app.may_hand_out(v_invite.created_by, r.id)
  ON CONFLICT DO NOTHING;

  -- The first person in owns the place.
  IF NOT v_invite.is_bot AND NOT EXISTS (
       SELECT 1 FROM member_roles mr
         JOIN roles r ON r.id = mr.role_id
        WHERE r.server_id = v_invite.server_id AND r.is_owner) THEN
    INSERT INTO member_roles (user_id, role_id)
    SELECT p_user_id, r.id FROM roles r
     WHERE r.server_id = v_invite.server_id AND r.is_owner;
  END IF;

  IF p_account_tag IS NOT NULL THEN
    INSERT INTO member_account_tags (user_id, server_id, tag)
    VALUES (p_user_id, v_invite.server_id, p_account_tag);
  END IF;

  -- Read up to now in every channel they can see. A private channel's cursor
  -- is made when they are seated in it (`app.seed_seat_cursors`).
  INSERT INTO read_state (user_id, scope, scope_id, last_read_id)
  SELECT p_user_id, 'channel', c.id,
         COALESCE((SELECT max(m.id) FROM messages m WHERE m.channel_id = c.id), 0)
    FROM channels c
   WHERE c.server_id = v_invite.server_id
     AND NOT c.is_private;

  UPDATE invites SET uses = uses + 1 WHERE id = v_invite.id;
  IF v_invite.max_uses IS NOT NULL AND v_invite.uses + 1 >= v_invite.max_uses THEN
    DELETE FROM invites WHERE id = v_invite.id;
  END IF;

  RETURN jsonb_build_object(
    'reason', 'ok',
    'server_id', v_invite.server_id,
    'is_bot', v_invite.is_bot,
    'left', to_jsonb(v_taking)
  );
END; $$;
