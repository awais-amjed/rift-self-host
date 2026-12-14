-- ============================================================
-- Rift self-hosted server — policy tests
-- ============================================================
-- What this is for: the access rules moved out of TypeScript, where they had a
-- test suite around them, and into grants and policies, where they had none.
-- These are that suite. Every case here is something a policy edit could break
-- silently — most of all the ones that assert a *denial*, because a policy that
-- accidentally permits looks exactly like a working app.
--
-- Run against a database with 001–008 applied:
--
--   docker exec -i supabase-db psql -U postgres -v ON_ERROR_STOP=1 \
--     -f - < self_hosted_server_migrations/tests/policies_test.sql
--
-- Everything runs in one transaction that ends in ROLLBACK, so it writes
-- nothing — safe against a live database. A failure raises, which aborts the
-- transaction and makes psql exit non-zero.
--
-- Fixtures are created as the superuser, which bypasses RLS; each test then
-- switches to `authenticated` with a `sub` claim, which is exactly what
-- PostgREST does with a real JWT.

\set ON_ERROR_STOP on
BEGIN;

-- `channel_joinable_by` and `channel_visible_to` are the voice token gate, and
-- in production only an edge function on the service role ever asks them —
-- 008 grants them to nobody else. They take the user to ask about as an
-- argument and are SECURITY DEFINER, so the answer does not depend on who is
-- calling; the blocks below check them in the middle of a member's actions,
-- which needs the privilege and nothing more. Rolled back with everything else.
GRANT EXECUTE ON FUNCTION channel_joinable_by(UUID, UUID) TO authenticated;
GRANT EXECUTE ON FUNCTION channel_visible_to(UUID, UUID)  TO authenticated;

-- ── Fixtures ────────────────────────────────────────────────
-- Two servers, so "scoped to my server" is testable rather than assumed.
--   Alpha: alice (admin), bob (plain), carol (inviter, no chat key)
--   Beta:  mallory

INSERT INTO auth.users (id) VALUES
  ('11111111-aaaa-4aaa-8aaa-000000000001'),  -- alice
  ('11111111-aaaa-4aaa-8aaa-000000000002'),  -- bob
  ('11111111-aaaa-4aaa-8aaa-000000000003'),  -- carol
  ('22222222-bbbb-4bbb-8bbb-000000000001');  -- mallory

INSERT INTO servers (id, name, livekit_url) VALUES
  ('aaaa0000-0000-4000-8000-000000000001', 'Alpha', 'ws://lan.test:7880'),
  ('bbbb0000-0000-4000-8000-000000000001', 'Beta',  'ws://lan.test:7880');

INSERT INTO server_secrets VALUES
  ('aaaa0000-0000-4000-8000-000000000001', 'key-alpha', 'secret-alpha'),
  ('bbbb0000-0000-4000-8000-000000000001', 'key-beta',  'secret-beta');

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-000000000001', 'aaaa0000-0000-4000-8000-000000000001', 'general', 'text'),
  ('bbbb1111-0000-4000-8000-000000000001', 'bbbb0000-0000-4000-8000-000000000001', 'general', 'text');

INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_server_admin, is_channel_manager, can_create_tokens)
VALUES
  ('11111111-aaaa-4aaa-8aaa-000000000001', 'aaaa0000-0000-4000-8000-000000000001',
   'alice', 'Alice', 'pk-alice', 'sid-alice', 'chat-alice', true,  true,  true),
  ('11111111-aaaa-4aaa-8aaa-000000000002', 'aaaa0000-0000-4000-8000-000000000001',
   'bob', 'Bob', 'pk-bob', 'sid-bob', 'chat-bob', false, false, false),
  -- carol may invite but holds no other permission, and has never published a
  -- chat key — both of which are load-bearing below.
  ('11111111-aaaa-4aaa-8aaa-000000000003', 'aaaa0000-0000-4000-8000-000000000001',
   'carol', 'Carol', 'pk-carol', 'sid-carol', NULL, false, false, true),
  ('22222222-bbbb-4bbb-8bbb-000000000001', 'bbbb0000-0000-4000-8000-000000000001',
   'mallory', 'Mallory', 'pk-mal', 'sid-mal', 'chat-mal', false, false, false);

-- The four default roles arrive with each server (018's `seed_default_roles`).
-- Assigning them from the same three booleans is what `register_user` does, so
-- doing it here keeps the fixture honest: every later test sees a member whose
-- roles and whose cached booleans agree.
INSERT INTO member_roles (user_id, role_id)
SELECT u.id, r.id
  FROM users u
  JOIN roles r ON r.server_id = u.server_id
 -- Scoped to the two fixture servers. Without it this walks every user in the
 -- database the suite is being run against, which was harmless only for as
 -- long as nobody outside the fixtures held a role.
 WHERE u.server_id IN ('aaaa0000-0000-4000-8000-000000000001',
                       'bbbb0000-0000-4000-8000-000000000001')
   AND ((r.name = 'Admin'     AND u.is_server_admin)
     OR (r.name = 'Moderator' AND u.is_channel_manager))
ON CONFLICT DO NOTHING;

-- The booleans above are a cache of the roles (006), written by hand here
-- only so the fixture reads plainly. Recompute them the way the server does,
-- so a bit the baseline carries — inviting, since 016 — reaches everybody the
-- fixture never gave a role to.
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id IN ('aaaa0000-0000-4000-8000-000000000001',
                     'bbbb0000-0000-4000-8000-000000000001');

-- A member cannot choose a channel's id (008) — it is the LiveKit room name —
-- but the sections below create channels *as* members and then name them by
-- hand. So for the length of this transaction the column's default reads
-- `rift_test.channel_id` when a test has set it, and a test that needs a known
-- id sets it, inserts without one, and clears it. The member still sends no
-- id; the ROLLBACK at the end puts the real default back.
ALTER TABLE channels ALTER COLUMN id SET DEFAULT
  COALESCE(NULLIF(current_setting('rift_test.channel_id', true), '')::UUID,
           gen_random_uuid());

-- Put the sequences out of the fixtures' way, permanently.
--
-- The fixtures below name message ids by hand, in the 9000s, so later tests
-- can refer to them. Other tests insert without an id — one of them a whole
-- page over the unread cap — and a sequence is not rolled back with the
-- transaction it was used in. So every run of this suite walked the sequence
-- about a hundred values closer to the hard-coded ids, and after enough runs
-- it arrived: `duplicate key value violates unique constraint
-- "messages_pkey", Key (id)=(9001)`, on a fixture that had not changed in
-- months and a machine where it had always passed before.
--
-- Raising it here rather than lowering the fixtures, because the fixtures
-- are readable and the sequence is not: nothing reads an id out of it.
SELECT setval('messages_id_seq',    GREATEST((SELECT last_value FROM messages_id_seq),    100000));
SELECT setval('dm_messages_id_seq', GREATEST((SELECT last_value FROM dm_messages_id_seq), 100000));

-- `attest_message` stamps `sender_id := auth.uid()` on every insert, so a
-- fixture written as the superuser — who has no claim — came out with no sender
-- at all, and 013's `messages_one_origin` refuses a row that is neither a
-- person nor a webhook. Setting the claim per sender costs three lines and is
-- worth more than disabling the trigger would be: these rows are then written
-- exactly the way the app writes them, attestation included.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (9001, 'aaaa1111-0000-4000-8000-000000000001', 'alpha-from-bob', 'n', 's', 1);

INSERT INTO dm_messages (id, recipient_id, ciphertext, nonce, signature, key_version) VALUES
  (8001, '11111111-aaaa-4aaa-8aaa-000000000001', 'dm-bob-to-alice', 'n', 's', 1);

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;

INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (9002, 'bbbb1111-0000-4000-8000-000000000001', 'beta-from-mallory', 'n', 's', 1);

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (9003, 'aaaa1111-0000-4000-8000-000000000001', 'alpha-from-alice', 'n', 's', 1);

-- Section 1 is about somebody with no session at all, so the fixtures do not
-- get to leave one lying around.
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;

-- ============================================================
-- 1. The unauthenticated role
-- ============================================================
-- This is the case that was actually broken: `anon` held full DML on tables
-- whose migration forgot to enable RLS, and the anon key is public by design.
-- "Denied" here must mean the grant is gone, not that a policy filtered it —
-- an empty result would also pass a naive check.

SET LOCAL ROLE anon;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['servers','server_secrets','users','channels','invites',
                           'messages','dm_messages','message_reactions',
                           'dm_message_reactions','channel_keyring','read_state']
  LOOP
    BEGIN
      EXECUTE format('SELECT 1 FROM %I LIMIT 1', t);
      RAISE EXCEPTION 'FAIL: anon can SELECT %', t;
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
  END LOOP;
  RAISE NOTICE 'ok  anon cannot read any table';
END $$;

DO $$
BEGIN
  BEGIN
    DELETE FROM messages WHERE id = 9001;
    RAISE EXCEPTION 'FAIL: anon can DELETE messages';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE dm_messages SET ciphertext = 'x' WHERE id = 8001;
    RAISE EXCEPTION 'FAIL: anon can UPDATE dm_messages';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  anon cannot write messages or DMs';
END $$;

RESET ROLE;

-- ============================================================
-- 2. Server scoping
-- ============================================================

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF (SELECT count(*) FROM users) <> 3 THEN
    RAISE EXCEPTION 'FAIL: alice should see exactly her 3 co-members, saw %',
      (SELECT count(*) FROM users);
  END IF;
  IF (SELECT count(*) FROM servers) <> 1 THEN
    RAISE EXCEPTION 'FAIL: alice should see exactly her own server';
  END IF;
  IF (SELECT count(*) FROM channels) <> 1 THEN
    RAISE EXCEPTION 'FAIL: alice should see exactly her own channels';
  END IF;
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'beta-from-mallory') THEN
    RAISE EXCEPTION 'FAIL: alice can read another server''s messages';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'alpha-from-bob') THEN
    RAISE EXCEPTION 'FAIL: alice cannot read her own server''s messages';
  END IF;
  RAISE NOTICE 'ok  members see their own server and nothing else';
END $$;

DO $$
BEGIN
  BEGIN
    PERFORM 1 FROM server_secrets LIMIT 1;
    RAISE EXCEPTION 'FAIL: a member can read server_secrets';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  LiveKit credentials are unreachable by members';
END $$;

-- ============================================================
-- 3. Message writes and attestation
-- ============================================================

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_id BIGINT; v_sender UUID; v_at TIMESTAMPTZ;
BEGIN
  -- Bob claims to be Alice. The trigger overrules him.
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  VALUES ('aaaa1111-0000-4000-8000-000000000001',
          '11111111-aaaa-4aaa-8aaa-000000000001',
          'forged', 'n', 's', 1)
  RETURNING id, sender_id, created_at INTO v_id, v_sender, v_at;

  IF v_sender <> '11111111-aaaa-4aaa-8aaa-000000000002' THEN
    RAISE EXCEPTION 'FAIL: sender_id was not overwritten with the caller';
  END IF;
  IF v_at < now() - interval '1 minute' THEN
    RAISE EXCEPTION 'FAIL: created_at was accepted from the client';
  END IF;
  RAISE NOTICE 'ok  the server attests sender and timestamp';
END $$;

-- And the columns the server owns are not the client's to send at all: the
-- time, and the id — which is the order of the conversation, so a sender who
-- picked one could sit at the top of the channel forever, or squat the ids
-- just ahead of the sequence and make everybody else's sends collide.
DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, created_at, ciphertext, nonce, signature, key_version)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', '2020-01-01T00:00:00Z', 'x', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a message was backdated by its sender';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version)
    VALUES (9000000000000000000, 'aaaa1111-0000-4000-8000-000000000001', 'x', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a sender chose their message''s id';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO dm_messages (id, recipient_id, ciphertext, nonce, signature, key_version)
    VALUES (9000000000000000000, '11111111-aaaa-4aaa-8aaa-000000000001', 'x', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a sender chose their DM''s id';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  no sender chooses a message''s id or time';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', 'intruder', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a non-member can post into another server''s channel';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  posting is limited to your own server''s channels';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- Editing someone else's message matches no row rather than erroring; the
  -- distinction matters because the client reports "not found, or not yours"
  -- off an empty result.
  UPDATE messages SET ciphertext = 'hijacked' WHERE id = 9003;  -- alice's
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'hijacked') THEN
    RAISE EXCEPTION 'FAIL: a member edited a message that is not theirs';
  END IF;

  -- An edit may only touch the envelope. Moving a message to another channel
  -- is a column the grant does not cover.
  BEGIN
    UPDATE messages SET channel_id = 'bbbb1111-0000-4000-8000-000000000001' WHERE id = 9001;  -- his own
    RAISE EXCEPTION 'FAIL: a member can move a message between channels';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  edits are limited to the envelope, on your own messages';
END $$;

DO $$
DECLARE v_alice_msg BIGINT;
BEGIN
  SELECT id INTO v_alice_msg FROM messages WHERE ciphertext = 'forged';
  -- Bob owns 'forged' (his spoof was rewritten to him), so deleting it works.
  DELETE FROM messages WHERE id = v_alice_msg;
  IF EXISTS (SELECT 1 FROM messages WHERE id = v_alice_msg) THEN
    RAISE EXCEPTION 'FAIL: a member cannot delete their own message';
  END IF;
  RAISE NOTICE 'ok  a member can delete their own message';
END $$;

DO $$
BEGIN
  -- Bob is not a manager, so alice's message survives.
  DELETE FROM messages WHERE id = 9003;
  IF NOT EXISTS (SELECT 1 FROM messages WHERE id = 9003) THEN
    RAISE EXCEPTION 'FAIL: a plain member deleted someone else''s message';
  END IF;
  RAISE NOTICE 'ok  a plain member cannot delete other people''s messages';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  DELETE FROM messages WHERE id = 9003;  -- alice is an admin; bob could not
  IF EXISTS (SELECT 1 FROM messages WHERE id = 9003) THEN
    RAISE EXCEPTION 'FAIL: a moderator cannot delete a message';
  END IF;
  RAISE NOTICE 'ok  a moderator can delete anyone''s message';
END $$;

-- ============================================================
-- 4. Profile columns
-- ============================================================

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  UPDATE users SET display_name = 'Bobby' WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
  IF (SELECT display_name FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002') <> 'Bobby' THEN
    RAISE EXCEPTION 'FAIL: a member cannot rename themselves';
  END IF;

  -- The whole reason the split is a column grant and not a policy.
  BEGIN
    UPDATE users SET is_server_admin = true WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
    RAISE EXCEPTION 'FAIL: a member can promote themselves to admin';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE users SET is_banned = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
    RAISE EXCEPTION 'FAIL: a member can clear their own ban';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- The signing key is write-once, and that is load-bearing rather than
  -- incidental. Every message carries a signature but not the key that made
  -- it: readers verify against whatever `users.public_key` says *now*. So the
  -- moment this column becomes writable, changing it silently invalidates
  -- every message its owner has ever sent — and a failed signature is dropped
  -- without being rendered, so the history would simply disappear with no
  -- error anywhere. `chat_public_key` next door is deliberately writable,
  -- which is exactly why this needs saying out loud.
  BEGIN
    UPDATE users SET public_key = 'AAAA' WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
    RAISE EXCEPTION 'FAIL: a member can replace their own signing key';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  UPDATE users SET display_name = 'Pwned' WHERE id = '11111111-aaaa-4aaa-8aaa-000000000001';
  IF (SELECT display_name FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000001') = 'Pwned' THEN
    RAISE EXCEPTION 'FAIL: a member renamed someone else';
  END IF;
  RAISE NOTICE 'ok  a member owns their profile fields and nothing else';
END $$;

-- ============================================================
-- 5. Direct messages
-- ============================================================

DO $$
BEGIN
  INSERT INTO dm_messages (recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000001', 'hello-alice', 'n', 's', 1);

  -- Across servers: not a co-member.
  BEGIN
    INSERT INTO dm_messages (recipient_id, ciphertext, nonce, signature, key_version)
    VALUES ('22222222-bbbb-4bbb-8bbb-000000000001', 'hello-mallory', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a member can DM someone on another server';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Carol has published no chat key, so a message to her could never be opened.
  BEGIN
    INSERT INTO dm_messages (recipient_id, ciphertext, nonce, signature, key_version)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000003', 'hello-carol', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a DM was accepted for a member with no chat key';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  DMs require a co-member who can actually decrypt';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM dm_messages) THEN
    RAISE EXCEPTION 'FAIL: a third member can read a conversation they are not in';
  END IF;
  RAISE NOTICE 'ok  a conversation is visible only to its two participants';
END $$;

-- ============================================================
-- 6. Invites
-- ============================================================

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

-- Since 016 the baseline carries CREATE_INVITE: a plain member may bring a
-- friend. The permission is still a permission — take the bit off @everyone
-- and this insert is refused — but the default is open.
DO $$
BEGIN
  INSERT INTO invites (server_id, created_by)
  VALUES ('aaaa0000-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000002');
  DELETE FROM invites WHERE created_by = '11111111-aaaa-4aaa-8aaa-000000000002';
  RAISE NOTICE 'ok  a plain member may invite, by default';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_code TEXT;
BEGIN
  INSERT INTO invites (server_id, created_by)
  VALUES ('aaaa0000-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000003')
  RETURNING code INTO v_code;
  IF v_code IS NULL OR length(v_code) <> 10 THEN
    RAISE EXCEPTION 'FAIL: the invite code default did not produce a 10-char code (got %)', v_code;
  END IF;

  -- Carol may invite. She may not invite somebody straight into Admin, which
  -- since 025 is one rule instead of three: an invite may only name a role its
  -- maker could have handed out by hand.
  BEGIN
    INSERT INTO invites (server_id, created_by, role_id)
    VALUES ('aaaa0000-0000-4000-8000-000000000001',
            '11111111-aaaa-4aaa-8aaa-000000000003',
            (SELECT id FROM roles
              WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
                AND name = 'Admin'));
    RAISE EXCEPTION 'FAIL: an inviter granted a role they do not hold';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  invites generate a code and cannot grant what you lack';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- A code is a bearer token; members must not be able to read each other's.
  IF EXISTS (SELECT 1 FROM invites) THEN
    RAISE EXCEPTION 'FAIL: a member can read invite codes they did not create';
  END IF;
  RAISE NOTICE 'ok  invite codes are visible only to whoever minted them';
END $$;

-- ============================================================
-- 7. Channel keyring
-- ============================================================

DO $$
BEGIN
  -- Since 043 a member writes no keyring row directly, honest or not: every
  -- write is `post_channel_keys`, which holds the rules about versions. A
  -- member who could insert could mint version 2147483647 and stop the key
  -- ever rotating again.
  BEGIN
    INSERT INTO channel_keyring (channel_id, key_version, user_id, wrapped_by,
                                 ephemeral_public_key, ciphertext, nonce)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', 1,
            '11111111-aaaa-4aaa-8aaa-000000000001',
            '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');
    RAISE EXCEPTION 'FAIL: a member wrote a keyring row directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- The same row as the function writes it, for what follows.
  RESET ROLE;
  INSERT INTO channel_keyring (channel_id, key_version, user_id, wrapped_by,
                               ephemeral_public_key, ciphertext, nonce)
  VALUES ('aaaa1111-0000-4000-8000-000000000001', 1,
          '11111111-aaaa-4aaa-8aaa-000000000001',
          '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');

  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  the keyring is written only through its function';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM channel_keyring) THEN
    RAISE EXCEPTION 'FAIL: a non-member can read another server''s keyring';
  END IF;
  RAISE NOTICE 'ok  the keyring is scoped to the server it belongs to';
END $$;

-- ============================================================
-- 8. Read state and unread counts
-- ============================================================

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_n INT; v_cursor BIGINT;
BEGIN
  -- Alice has bob's 'alpha-from-bob' unread (9001 was deleted above, so use
  -- whatever bob has posted since).
  INSERT INTO read_state (user_id, scope, scope_id, last_read_id)
  VALUES (auth.uid(), 'channel', 'aaaa1111-0000-4000-8000-000000000001', 0)
  ON CONFLICT (user_id, scope, scope_id) DO UPDATE SET last_read_id = 0;

  RESET ROLE;  -- superuser: add a message from bob to count
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  VALUES ('aaaa1111-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000002',
          'unread-1', 'n', 's', 1);
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  VALUES ('aaaa1111-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000001',
          'mine-does-not-count', 'n', 's', 1);
  EXECUTE 'SET LOCAL ROLE authenticated';

  v_n := (unread_counts()->'channels'->>'aaaa1111-0000-4000-8000-000000000001')::INT;
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected 1 unread (own messages excluded), got %', v_n;
  END IF;

  v_cursor := mark_read('channel', 'aaaa1111-0000-4000-8000-000000000001');
  IF (unread_counts()->'channels') ? 'aaaa1111-0000-4000-8000-000000000001' THEN
    RAISE EXCEPTION 'FAIL: the channel is still unread after mark_read';
  END IF;

  -- A stale device must not be able to rewind what another device read.
  IF mark_read('channel', 'aaaa1111-0000-4000-8000-000000000001', 1) <> v_cursor THEN
    RAISE EXCEPTION 'FAIL: mark_read moved a cursor backwards';
  END IF;
  RAISE NOTICE 'ok  unread counts exclude your own, and cursors only move forward';
END $$;

DO $$
BEGIN
  -- Cursors are private: they are also what stops this being a read receipt.
  IF EXISTS (SELECT 1 FROM read_state WHERE user_id <> auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: a member can read someone else''s read cursors';
  END IF;
  BEGIN
    INSERT INTO read_state (user_id, scope, scope_id, last_read_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000002', 'dm', auth.uid(), 99);
    RAISE EXCEPTION 'FAIL: a member can write someone else''s read cursor';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  read cursors are private to their owner';
END $$;

-- ---------- 026: a read reaches the reader's other devices ----------
-- A cursor that moves is told to its owner's own topic, once per statement;
-- one that does not move says nothing, or every focus would ring every device.
RESET ROLE;
DO $$
DECLARE
  v_alice UUID := '11111111-aaaa-4aaa-8aaa-000000000001';
  v_chan  UUID := 'aaaa1111-0000-4000-8000-000000000001';
  v_n     INTEGER;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';

  PERFORM set_config('request.jwt.claims', '', true);
  UPDATE read_state SET last_read_id = 0
   WHERE user_id = v_alice AND scope = 'channel' AND scope_id = v_chan;
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  VALUES (v_chan, '11111111-aaaa-4aaa-8aaa-000000000002', 'read-me', 'n', 's', 1);
  IF EXISTS (SELECT 1 FROM pg_temp.said WHERE event = 'read') THEN
    RAISE EXCEPTION 'FAIL: a cursor moved backwards was announced as a read';
  END IF;

  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  PERFORM mark_read('channel', v_chan);
  SELECT count(*) INTO v_n FROM pg_temp.said WHERE event = 'read';
  IF v_n <> 1 OR NOT EXISTS (
       SELECT 1 FROM pg_temp.said
        WHERE event = 'read' AND topic = 'user:' || v_alice
          AND payload ->> 'scope' = 'channel'
          AND payload ->> 'scope_id' = v_chan::TEXT
          AND (payload ->> 'last_read_id')::BIGINT > 0) THEN
    RAISE EXCEPTION 'FAIL: a read was told % times, not once to its reader with the cursor', v_n;
  END IF;

  PERFORM mark_read('channel', v_chan);
  SELECT count(*) INTO v_n FROM pg_temp.said WHERE event = 'read';
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: reading what was already read was announced again';
  END IF;

  -- Mark all as read: a broadcast per statement, never a broadcast per channel.
  DELETE FROM pg_temp.said;
  PERFORM set_config('request.jwt.claims', '', true);
  UPDATE read_state SET last_read_id = 0 WHERE user_id = v_alice;
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  PERFORM mark_all_read();
  SELECT count(*) INTO v_n FROM pg_temp.said WHERE event = 'read';
  IF v_n = 0 OR v_n > 4 THEN
    RAISE EXCEPTION 'FAIL: mark all as read was told % times', v_n;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_temp.said
              WHERE event = 'read' AND topic <> 'user:' || v_alice) THEN
    RAISE EXCEPTION 'FAIL: a read was told to somebody other than its reader';
  END IF;

  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  RAISE NOTICE 'ok  a read is told to the reader''s devices once; a non-read is not';
END $$;

SET LOCAL ROLE authenticated;

-- ---------- 020: a badge that stops counting ----------
-- The count is capped because the badge is: "99+" is what a member sees above
-- ninety-nine either way, and an uncapped count is a walk of every message in
-- a channel nobody has opened — eleven seconds of it at two hundred thousand.

DO $$
DECLARE v_n INT; v_cap INT := unread_cap();
BEGIN
  RESET ROLE;
  INSERT INTO read_state (user_id, scope, scope_id, last_read_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000001', 'channel',
          'aaaa1111-0000-4000-8000-000000000001', 0)
  ON CONFLICT (user_id, scope, scope_id) DO UPDATE SET last_read_id = 0;

  -- `attest_message` stamps the sender from the JWT whenever there is one, so
  -- writing "from bob" while claiming to be alice quietly produces alice's own
  -- messages — which an unread count is right to ignore. No claim, no stamp.
  PERFORM set_config('request.jwt.claims', '', true);
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  SELECT 'aaaa1111-0000-4000-8000-000000000001',
         '11111111-aaaa-4aaa-8aaa-000000000002', 'over-the-cap', 'n', 's', 1
    FROM generate_series(1, v_cap + 5);
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  EXECUTE 'SET LOCAL ROLE authenticated';

  v_n := (unread_counts()->'channels'->>'aaaa1111-0000-4000-8000-000000000001')::INT;
  IF v_n <> v_cap THEN
    RAISE EXCEPTION 'FAIL: expected the count to stop at %, got %', v_cap, v_n;
  END IF;
  RAISE NOTICE 'ok  an unread count stops at the cap instead of at the table';
END $$;

-- ---------- 020: the levels come back with the counts ----------
-- 009 dropped the `prefs` key while rewriting this function, and nothing
-- failed: the client read null and fell back to the defaults, so a muted
-- channel un-muted itself on the next re-seed, on every device.

DO $$
DECLARE v_prefs JSONB;
BEGIN
  INSERT INTO notification_prefs (user_id, scope, scope_id, level)
  VALUES (auth.uid(), 'channel', 'aaaa1111-0000-4000-8000-000000000001', 'none')
  ON CONFLICT (user_id, scope, scope_id) DO UPDATE SET level = 'none';

  v_prefs := unread_counts()->'prefs';
  IF v_prefs IS NULL THEN
    RAISE EXCEPTION 'FAIL: unread_counts() answered without any prefs at all';
  END IF;
  IF v_prefs->'channels'->>'aaaa1111-0000-4000-8000-000000000001' <> 'none' THEN
    RAISE EXCEPTION 'FAIL: a channel muted on one device is not read back, got %',
      v_prefs->'channels';
  END IF;
  RAISE NOTICE 'ok  a notification level set here comes back with the badges';
END $$;

-- ---------- 020: no push, no roster walk ----------
-- The whole point of the reorder. `has_unread_before` is swapped for one that
-- raises: nothing but the two doorbells calls it, so reaching it at all means
-- the roster was priced for a push nobody asked for. The savepoint puts the
-- real one back whatever happens.

DO $$
DECLARE v_server UUID := 'aaaa0000-0000-4000-8000-000000000001';
BEGIN
  RESET ROLE;
  IF app.push_enabled(v_server) THEN
    RAISE EXCEPTION 'FAIL: the test server has push configured; this proves nothing';
  END IF;
END $$;

SAVEPOINT before_tripwire;

CREATE OR REPLACE FUNCTION has_unread_before(
  p_user_id UUID, p_scope read_scope, p_scope_id UUID, p_before BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = public AS $$
BEGIN
  RAISE EXCEPTION 'tripwire: the roster was walked with push turned off';
END $$;

DO $$
DECLARE v_ctx TEXT;
BEGIN
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  VALUES ('aaaa1111-0000-4000-8000-000000000001',
          '11111111-aaaa-4aaa-8aaa-000000000002', 'no-push-here', 'n', 's', 1);
  RAISE NOTICE 'ok  a message on a server without push never prices the doorbell';
EXCEPTION WHEN raise_exception THEN
  IF SQLERRM LIKE 'tripwire:%' THEN
    GET STACKED DIAGNOSTICS v_ctx = PG_EXCEPTION_CONTEXT;
    RAISE EXCEPTION 'FAIL: % / %', SQLERRM, v_ctx;
  END IF;
  RAISE;
END $$;

ROLLBACK TO SAVEPOINT before_tripwire;

DO $$ BEGIN
  IF has_unread_before('11111111-aaaa-4aaa-8aaa-000000000001', 'channel',
                       'aaaa1111-0000-4000-8000-000000000001', 1) IS NULL THEN
    RAISE EXCEPTION 'FAIL: the real has_unread_before did not come back';
  END IF;
  EXECUTE 'SET LOCAL ROLE authenticated';
END $$;

-- ============================================================
-- 9. Moderation and permission RPCs
-- ============================================================

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000003', true, NULL, NULL);
    RAISE EXCEPTION 'FAIL: a non-admin can moderate';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_authorized' THEN RAISE; END IF;
  END;
  -- 025 removed `set_user_permissions`; handing out a role is the only way to
  -- grant anything now, and it refuses on the row rather than in a function.
  BEGIN
    INSERT INTO member_roles (user_id, role_id)
    SELECT '11111111-aaaa-4aaa-8aaa-000000000003', id FROM roles
     WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Admin';
    RAISE EXCEPTION 'FAIL: a non-admin can grant permissions';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM register_user('x', auth.uid(), 'a', 'b', 'c', 'd');
    RAISE EXCEPTION 'FAIL: a member can call register_user';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  privileged RPCs refuse ordinary members';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000002', true, NULL, NULL);
  IF NOT (SELECT is_muted FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: an admin''s mute did not take';
  END IF;

  BEGIN
    PERFORM moderate_user('22222222-bbbb-4bbb-8bbb-000000000001', NULL, NULL, true);
    RAISE EXCEPTION 'FAIL: an admin moderated someone on another server';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'user_not_found' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM moderate_user(auth.uid(), NULL, NULL, true);
    RAISE EXCEPTION 'FAIL: an admin banned themselves';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_moderate_self' THEN RAISE; END IF;
  END;

  -- The last-admin lockout used to be a named refusal inside
  -- `set_user_permissions`. It is the position rule now, and it is stronger:
  -- nobody edits or hands out the role they are standing on, so an admin
  -- cannot take their own away by any route.
  BEGIN
    DELETE FROM member_roles
     WHERE user_id = auth.uid()
       AND role_id IN (SELECT id FROM roles
                        WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
                          AND name = 'Admin');
    IF NOT EXISTS (SELECT 1 FROM member_roles mr JOIN roles r ON r.id = mr.role_id
                    WHERE mr.user_id = auth.uid() AND r.name = 'Admin') THEN
      RAISE EXCEPTION 'FAIL: an admin demoted themselves (last-admin lockout)';
    END IF;
  END;
  RAISE NOTICE 'ok  moderation is admin-only, same-server, and never self-inflicted';
END $$;

-- ============================================================
-- 10. Ban takes effect immediately
-- ============================================================
-- The JWT stays valid until it expires, so revocation has to come from the
-- policies. Every `app.*` helper re-checks the ban for this reason.

RESET ROLE;
UPDATE users SET is_banned = true WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM messages) THEN
    RAISE EXCEPTION 'FAIL: a banned member can still read messages';
  END IF;
  -- Their own row, and only their own. `users_select_self` exists so that a
  -- ban can be *told* to the person it happened to: every other policy routes
  -- through app.server_id(), which is null once banned, so without this the
  -- client reads nothing at all and cannot tell being closed out from being
  -- broken. It must stay this narrow — one row, theirs.
  IF (SELECT count(*) FROM users) <> 1 THEN
    RAISE EXCEPTION 'FAIL: a banned member sees % user rows, expected only their own',
      (SELECT count(*) FROM users);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM users
                  WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002'
                    AND is_banned) THEN
    RAISE EXCEPTION 'FAIL: the one row a banned member reads is not their own ban';
  END IF;
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', 'after-ban', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a banned member can still post';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a ban applies from the next statement, not the next token';
END $$;

-- 022: and the one call the client makes says so, rather than saying the
-- server is gone. `app.server_id()` is null once banned, so the `servers` row
-- is invisible too — read as "not found" the client would drop the rail chip
-- and the member would have no way to see they were banned at all.
DO $$
DECLARE v JSONB;
BEGIN
  v := get_server_details();
  IF v IS NULL THEN
    RAISE EXCEPTION 'FAIL: a banned member reads their server as gone';
  END IF;
  IF (v->'user'->>'is_banned')::BOOLEAN IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: the answer does not carry the ban: %', v;
  END IF;
  IF v->'channels' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a banned member is still handed channels: %', v->'channels';
  END IF;
  -- What the client tests to tell this reply from a whole one. Sending the
  -- limits here would reset an operator's caps to the defaults.
  IF v ? 'max_attachment_bytes' THEN
    RAISE EXCEPTION 'FAIL: the banned reply carries limits it cannot have read';
  END IF;
  RAISE NOTICE 'ok  and the one call says "banned", not "no such server"';
END $$;
-- ============================================================
-- 11. Operator limits
-- ============================================================
-- Migration 007. Every limit defaults to 0 = off, so the cases that matter are
-- the ones that turn one on: a sweep that never runs proves nothing, and a
-- sweep that silently fails to apply looks exactly like a working app.
--
-- Fresh fixtures rather than the shared ones: earlier sections have been posting
-- as alice and bob all file, so their row counts are whatever those tests
-- happened to leave. A cap test that starts from an unknown number is a cap test
-- that passes for the wrong reason.

RESET ROLE;
UPDATE users SET is_banned = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';

-- Alpha keeps 30 days and at most 2 messages. Beta sets nothing, so "the limit
-- is this server's, not the schema's" stays testable.
UPDATE servers SET message_retention_days = 30, message_history_cap = 2
 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

--   #inherits   — takes both of Alpha's numbers
--   #strict     — its own cap of 1 and its own 7-day age
--   #forever    — 0 for both: opts out of a server-wide sweep entirely
INSERT INTO channels (id, server_id, name, channel_type, retention_days, history_cap) VALUES
  ('aaaa1111-0000-4000-8000-000000000002', 'aaaa0000-0000-4000-8000-000000000001',
   'inherits', 'text', NULL, NULL),
  ('aaaa1111-0000-4000-8000-000000000003', 'aaaa0000-0000-4000-8000-000000000001',
   'strict', 'text', 7, 1),
  ('aaaa1111-0000-4000-8000-000000000004', 'aaaa0000-0000-4000-8000-000000000001',
   'forever', 'text', 0, 0);

-- Four messages in each, so a cap of 2 and a cap of 1 are both visible.
INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
SELECT c.id, '11111111-aaaa-4aaa-8aaa-000000000002', 'm' || g, 'n', 's', 1
  FROM (VALUES ('aaaa1111-0000-4000-8000-000000000002'::UUID),
               ('aaaa1111-0000-4000-8000-000000000003'::UUID),
               ('aaaa1111-0000-4000-8000-000000000004'::UUID)) AS c(id),
       generate_series(1, 4) AS g;

DO $$
DECLARE n INT;
BEGIN
  PERFORM app.enforce_retention();

  SELECT count(*) INTO n FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000002';
  IF n <> 2 THEN
    RAISE EXCEPTION 'FAIL: a NULL cap should inherit the server''s 2, left %', n;
  END IF;

  SELECT count(*) INTO n FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000003';
  IF n <> 1 THEN
    RAISE EXCEPTION 'FAIL: a channel cap of 1 left % rows', n;
  END IF;

  SELECT count(*) INTO n FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000004';
  IF n <> 4 THEN
    RAISE EXCEPTION 'FAIL: a channel cap of 0 should opt out, left %', n;
  END IF;

  RAISE NOTICE 'ok  a channel cap overrides, inherits on NULL, opts out on 0';
END $$;

-- Age, and the same three-way override. Back-dating needs auth.uid() gone:
-- attest_message() re-pins created_at on every UPDATE.
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;
UPDATE messages SET created_at = now() - interval '10 days'
 WHERE channel_id IN ('aaaa1111-0000-4000-8000-000000000003',
                      'aaaa1111-0000-4000-8000-000000000004');

DO $$
DECLARE n INT;
BEGIN
  PERFORM app.enforce_retention();

  -- #strict keeps 7 days, so a 10-day-old message goes even though Alpha's
  -- own window of 30 days would have kept it.
  SELECT count(*) INTO n FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000003';
  IF n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a channel window of 7 days left % rows at 10 days', n;
  END IF;

  -- #forever set 0, which means keep — even past the server's 30 days.
  SELECT count(*) INTO n FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000004';
  IF n <> 4 THEN
    RAISE EXCEPTION 'FAIL: a channel window of 0 should keep everything, left %', n;
  END IF;

  -- Beta configured nothing, so a sweep that ran for Alpha must not touch it.
  IF NOT EXISTS (SELECT 1 FROM messages WHERE id = 9002) THEN
    RAISE EXCEPTION 'FAIL: retention crossed into a server that set none';
  END IF;

  RAISE NOTICE 'ok  a channel window overrides the server''s, per server';
END $$;

-- DMs have no per-channel equivalent, so they take the server's cap. It counts
-- both people together — a conversation is one bucket seen from either side.
INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES
  ('11111111-aaaa-4aaa-8aaa-000000000002', '11111111-aaaa-4aaa-8aaa-000000000001', 'd1', 'n', 's', 1),
  ('11111111-aaaa-4aaa-8aaa-000000000001', '11111111-aaaa-4aaa-8aaa-000000000002', 'd2', 'n', 's', 1),
  ('11111111-aaaa-4aaa-8aaa-000000000002', '11111111-aaaa-4aaa-8aaa-000000000001', 'd3', 'n', 's', 1);

DO $$
DECLARE n INT;
BEGIN
  PERFORM app.enforce_retention();
  SELECT count(*) INTO n FROM dm_messages
   WHERE LEAST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000001'
     AND GREATEST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000002';
  IF n <> 2 THEN
    RAISE EXCEPTION 'FAIL: a DM cap of 2 across both directions left % rows', n;
  END IF;
  RAISE NOTICE 'ok  the DM cap counts a conversation, not a sender';
END $$;

-- ── DMs get the channels' override ──────────────────────────
-- Migration 009. Same three-valued rule as a channel's columns, on `servers`
-- because a DM has no single row to hang a setting off — and because a
-- conversation belongs to two people, neither of whom should be deciding how
-- long the other's messages survive.

DO $$
DECLARE n INT;
BEGIN
  -- Alpha's server-wide cap is 2 and the pair currently sits at it. A DM cap of
  -- 1 has to win.
  UPDATE servers SET dm_history_cap = 1
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  PERFORM app.enforce_retention();

  SELECT count(*) INTO n FROM dm_messages
   WHERE LEAST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000001'
     AND GREATEST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000002';
  IF n <> 1 THEN
    RAISE EXCEPTION 'FAIL: a DM cap of 1 should beat the server''s 2, left %', n;
  END IF;

  -- And the channels must not have moved: overriding DMs overrides only DMs.
  SELECT count(*) INTO n FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000002';
  IF n <> 2 THEN
    RAISE EXCEPTION 'FAIL: a DM override changed a channel, left % rows', n;
  END IF;

  RAISE NOTICE 'ok  a DM cap overrides the server''s, and only for DMs';
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- 0 is the whole point of the feature: trim the channels, keep the DMs.
  UPDATE servers SET dm_history_cap = 0
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  SELECT '11111111-aaaa-4aaa-8aaa-000000000002', '11111111-aaaa-4aaa-8aaa-000000000001',
         'k' || g, 'n', 's', 1
    FROM generate_series(1, 3) AS g;
  PERFORM app.enforce_retention();

  SELECT count(*) INTO n FROM dm_messages
   WHERE LEAST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000001'
     AND GREATEST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000002';
  IF n <> 4 THEN
    RAISE EXCEPTION 'FAIL: a DM cap of 0 should opt out of the server''s 2, left %', n;
  END IF;
  RAISE NOTICE 'ok  a DM cap of 0 opts out of a server-wide cap';
END $$;

-- Age, and the same three-way override. Back-dating needs auth.uid() gone.
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;
UPDATE dm_messages SET created_at = now() - interval '10 days'
 WHERE LEAST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000001'
   AND GREATEST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000002';

DO $$
DECLARE n INT;
BEGIN
  -- Alpha's window is 30 days, so at 10 days these survive on the server's
  -- number. A DM window of 7 has to take them.
  UPDATE servers SET dm_retention_days = 7
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  PERFORM app.enforce_retention();

  SELECT count(*) INTO n FROM dm_messages
   WHERE LEAST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000001'
     AND GREATEST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000002';
  IF n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a DM window of 7 days left % rows at 10 days', n;
  END IF;
  RAISE NOTICE 'ok  a DM window overrides the server''s';
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- The mirror image, and the case an operator actually asks for: sweep the
  -- channels by age, exempt the DMs.
  UPDATE servers SET message_retention_days = 5, dm_retention_days = 0
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

  INSERT INTO dm_messages (created_at, sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES (now() - interval '10 days',
          '11111111-aaaa-4aaa-8aaa-000000000002', '11111111-aaaa-4aaa-8aaa-000000000001',
          'exempt', 'n', 's', 1);
  INSERT INTO messages (created_at, channel_id, sender_id, ciphertext, nonce, signature, key_version)
  VALUES (now() - interval '10 days', 'aaaa1111-0000-4000-8000-000000000002',
          '11111111-aaaa-4aaa-8aaa-000000000002', 'swept', 'n', 's', 1);

  PERFORM app.enforce_retention();

  SELECT count(*) INTO n FROM dm_messages WHERE ciphertext = 'exempt';
  IF n <> 1 THEN
    RAISE EXCEPTION 'FAIL: a DM window of 0 should exempt DMs from the server''s 5 days';
  END IF;

  SELECT count(*) INTO n FROM messages WHERE ciphertext = 'swept';
  IF n <> 0 THEN
    RAISE EXCEPTION 'FAIL: exempting DMs also exempted the channels';
  END IF;

  RAISE NOTICE 'ok  DMs opt out by age while the channels are still swept';
END $$;

-- Beta needs a second member before it can have a conversation of its own to
-- protect: the shared fixtures give it only mallory, and `sender_id <>
-- recipient_id` rules out talking to yourself.
INSERT INTO auth.users (id) VALUES ('22222222-bbbb-4bbb-8bbb-000000000002');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
VALUES ('22222222-bbbb-4bbb-8bbb-000000000002', 'bbbb0000-0000-4000-8000-000000000001',
        'niles', 'Niles', 'pk-niles', 'sid-niles', 'chat-niles');
INSERT INTO dm_messages (created_at, sender_id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES (now() - interval '10 days',
        '22222222-bbbb-4bbb-8bbb-000000000001', '22222222-bbbb-4bbb-8bbb-000000000002',
        'beta-dm', 'n', 's', 1);

DO $$
BEGIN
  PERFORM app.enforce_retention();

  -- Beta set none of this, and a column written on Alpha must stay on Alpha.
  IF EXISTS (SELECT 1 FROM servers
              WHERE id = 'bbbb0000-0000-4000-8000-000000000001'
                AND (dm_retention_days IS NOT NULL OR dm_history_cap IS NOT NULL)) THEN
    RAISE EXCEPTION 'FAIL: a DM override leaked onto another server';
  END IF;

  -- Ten days old, which Alpha's 5-day window would have taken. Beta configured
  -- nothing, so the same run must leave it standing.
  IF NOT EXISTS (SELECT 1 FROM dm_messages WHERE ciphertext = 'beta-dm') THEN
    RAISE EXCEPTION 'FAIL: a DM sweep crossed into a server that set none';
  END IF;

  RAISE NOTICE 'ok  a DM override belongs to one server';
END $$;

-- Back to inheriting, so the sections below see the 007 numbers they expect.
UPDATE servers SET message_retention_days = 30, dm_retention_days = NULL, dm_history_cap = NULL
 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

-- ── A bucket per server ─────────────────────────────────────
-- Migration 008. `file_size_limit` is a property of a bucket, so a shared one
-- could carry only a single number for the whole project — 007 mirrored the MAX
-- across servers and accepted that a stricter server's cap was client-enforced
-- only. A bucket each makes it exact, and the triggers are what keep it honest.

RESET ROLE;
DO $$
DECLARE lim BIGINT;
BEGIN
  -- Both fixture servers should have been given one on INSERT.
  SELECT file_size_limit INTO lim FROM storage.buckets
   WHERE id = 'chat-aaaa0000-0000-4000-8000-000000000001';
  IF lim IS NULL THEN
    RAISE EXCEPTION 'FAIL: a new server did not get its own bucket';
  END IF;
  RAISE NOTICE 'ok  creating a server mints its attachment bucket';
END $$;

DO $$
DECLARE alpha BIGINT; beta BIGINT;
BEGIN
  UPDATE servers SET max_attachment_bytes = 1048576
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

  SELECT file_size_limit INTO alpha FROM storage.buckets
   WHERE id = 'chat-aaaa0000-0000-4000-8000-000000000001';
  IF alpha <> 1048576 THEN
    RAISE EXCEPTION 'FAIL: the bucket did not follow the column, got %', alpha;
  END IF;

  -- The whole point: one server's cap is its own. Under the shared bucket this
  -- was impossible to express.
  SELECT file_size_limit INTO beta FROM storage.buckets
   WHERE id = 'chat-bbbb0000-0000-4000-8000-000000000001';
  IF beta = 1048576 THEN
    RAISE EXCEPTION 'FAIL: changing Alpha''s cap moved Beta''s bucket too';
  END IF;
  RAISE NOTICE 'ok  a cap change moves that server''s bucket and no other';
END $$;

-- ── Attachments the messages left behind ────────────────────
-- app.orphaned_attachments finds blobs with no message, without any linkage —
-- an object is named for the scope it was uploaded to, and anything older than
-- the oldest surviving message of that scope belonged to one that is gone.

INSERT INTO storage.objects (bucket_id, name, owner, created_at) VALUES
  -- Under #forever, which kept all four of its messages: this one predates
  -- them, so it belonged to something already deleted.
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000004/old.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002', now() - interval '40 days'),
  -- Under the same scope but newer than the surviving messages: keep.
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000004/live.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002', now() - interval '2 hours'),
  -- The case the margin exists for. An attachment is uploaded *before* the
  -- message that carries its key, so a blob belonging to the OLDEST surviving
  -- message is itself older than the watermark. Without the margin this is
  -- swept on every run, quietly emptying the oldest message in every channel.
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000004/watermark.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002',
   (SELECT MIN(created_at) - interval '4 seconds' FROM messages
     WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000004')),
  -- #strict has nothing left at all, so everything under it is orphaned.
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000003/gone.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002', now() - interval '3 hours'),
  -- A channel that no longer exists.
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'cccc1111-0000-4000-8000-000000000009/dead.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002', now() - interval '3 hours'),
  -- Uploaded moments ago: its message may still be in flight, so the grace
  -- period must protect it even though its scope has no messages.
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000003/inflight.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002', now() - interval '2 minutes');

DO $$
DECLARE found TEXT[];
BEGIN
  SELECT array_agg(object_name ORDER BY object_name)
    INTO found FROM app.orphaned_attachments();

  IF NOT ('aaaa1111-0000-4000-8000-000000000004/old.bin' = ANY(found)) THEN
    RAISE EXCEPTION 'FAIL: a blob older than every surviving message was kept';
  END IF;
  IF 'aaaa1111-0000-4000-8000-000000000004/live.bin' = ANY(found) THEN
    RAISE EXCEPTION 'FAIL: a blob newer than the surviving messages was swept';
  END IF;
  IF NOT ('aaaa1111-0000-4000-8000-000000000003/gone.bin' = ANY(found)) THEN
    RAISE EXCEPTION 'FAIL: a blob in an emptied channel was kept';
  END IF;
  IF NOT ('cccc1111-0000-4000-8000-000000000009/dead.bin' = ANY(found)) THEN
    RAISE EXCEPTION 'FAIL: a blob of a deleted channel was kept';
  END IF;
  IF 'aaaa1111-0000-4000-8000-000000000003/inflight.bin' = ANY(found) THEN
    RAISE EXCEPTION 'FAIL: the grace period did not protect an in-flight upload';
  END IF;
  IF 'aaaa1111-0000-4000-8000-000000000004/watermark.bin' = ANY(found) THEN
    RAISE EXCEPTION
      'FAIL: swept the attachment of the oldest surviving message — a blob is '
      'uploaded before its message, so the margin has to cover that';
  END IF;
  RAISE NOTICE 'ok  orphaned blobs are found without any message→blob linkage';
END $$;

-- A DM scope is the client's conversation context with colons swapped for
-- underscores. If this drifts from DmCubit.conversationContext, every DM
-- attachment silently reads as orphaned — which would delete live ones.
UPDATE dm_messages SET created_at = now() - interval '6 hours'
 WHERE LEAST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000001'
   AND GREATEST(sender_id, recipient_id) = '11111111-aaaa-4aaa-8aaa-000000000002';

INSERT INTO storage.objects (bucket_id, name, owner, created_at) VALUES
  ('chat-aaaa0000-0000-4000-8000-000000000001',
   'dm_11111111-aaaa-4aaa-8aaa-000000000001_11111111-aaaa-4aaa-8aaa-000000000002/live.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002', now() - interval '2 hours');

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM app.orphaned_attachments()
     WHERE object_name LIKE 'dm\_%live.bin'
  ) THEN
    RAISE EXCEPTION
      'FAIL: a live DM attachment read as orphaned — the scope format drifted '
      'from DmCubit.conversationContext';
  END IF;
  RAISE NOTICE 'ok  the DM scope format matches what the client uploads under';
END $$;

-- The sweep deletes history, so it must be unreachable from a member session —
-- both functions are in `app` precisely so PostgREST cannot expose them.
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM app.enforce_retention();
    RAISE EXCEPTION 'FAIL: a member can run the retention sweep';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM 1 FROM app.orphaned_attachments();
    RAISE EXCEPTION 'FAIL: a member can list orphaned attachments';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  -- This one *is* in `public`, so PostgREST exposes it. The grant is the only
  -- thing standing between a member and a history sweep.
  BEGIN
    PERFORM sweep_attachments();
    RAISE EXCEPTION 'FAIL: a member can call sweep_attachments';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  the sweep functions are out of a member''s reach';
END $$;

-- ── Who may delete an attachment ────────────────────────────
-- storage.protect_delete() refuses direct DELETE on storage.objects unless the
-- Storage API's GUC is set — so set it, exactly as the API does, and the RLS
-- policy underneath becomes testable.
SET LOCAL storage.allow_delete_query = 'true';

DO $$
BEGIN
  -- Bob uploaded these, so deleting his own message's files is his to do. He
  -- can see his own server's bucket, so his own view is a fair check here.
  IF NOT EXISTS (SELECT 1 FROM storage.objects
                  WHERE name = 'aaaa1111-0000-4000-8000-000000000004/live.bin') THEN
    RAISE EXCEPTION 'FAIL: a member cannot see their own server''s attachments';
  END IF;
  DELETE FROM storage.objects
   WHERE name = 'aaaa1111-0000-4000-8000-000000000004/live.bin';
  IF EXISTS (SELECT 1 FROM storage.objects
              WHERE name = 'aaaa1111-0000-4000-8000-000000000004/live.bin') THEN
    RAISE EXCEPTION 'FAIL: an uploader cannot delete their own attachment';
  END IF;
  RAISE NOTICE 'ok  an uploader can delete the files of a message they delete';
END $$;

-- Mallory is on Beta. Before 008 every authenticated caller could read every
-- object in the one shared bucket; now a bucket belongs to a server, so she can
-- neither see Alpha's attachments nor delete them. Checked from the superuser
-- afterwards, because her own view is exactly what is being denied — asking her
-- "is it still there?" would read her blindness as a successful delete.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM storage.objects
              WHERE name = 'aaaa1111-0000-4000-8000-000000000003/gone.bin') THEN
    RAISE EXCEPTION 'FAIL: a member of another server can read these objects';
  END IF;
  DELETE FROM storage.objects
   WHERE name = 'aaaa1111-0000-4000-8000-000000000003/gone.bin';
  RAISE NOTICE 'ok  another server''s attachments are invisible, not just undeletable';
END $$;

RESET ROLE;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM storage.objects
                  WHERE name = 'aaaa1111-0000-4000-8000-000000000003/gone.bin') THEN
    RAISE EXCEPTION 'FAIL: a stranger deleted someone else''s attachment';
  END IF;
  RAISE NOTICE 'ok  and the object really did survive the attempt';
END $$;
SET LOCAL ROLE authenticated;
SET LOCAL storage.allow_delete_query = 'true';

-- Alice manages channels. Since 040 that no longer lets her delete another
-- member's file directly: deleting the message frees its files instead.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  DELETE FROM storage.objects
   WHERE name = 'aaaa1111-0000-4000-8000-000000000003/gone.bin';
  IF NOT EXISTS (SELECT 1 FROM storage.objects
                  WHERE name = 'aaaa1111-0000-4000-8000-000000000003/gone.bin') THEN
    RAISE EXCEPTION 'FAIL: a channel manager deleted another member''s file (040)';
  END IF;
  RAISE NOTICE 'ok  only its uploader deletes a file directly (040)';
END $$;

-- ── A message names its own files (040) ─────────────────────
-- Bob uploads two files to #general and one to #forever; Alice one to
-- #general; Bob one to his conversation with Alice.
RESET ROLE;
INSERT INTO storage.objects (bucket_id, name, owner) VALUES
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000001/f40a.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002'),
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000001/f40b.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002'),
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000004/f40c.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002'),
  ('chat-aaaa0000-0000-4000-8000-000000000001', 'aaaa1111-0000-4000-8000-000000000001/alice40.bin',
   '11111111-aaaa-4aaa-8aaa-000000000001'),
  ('chat-aaaa0000-0000-4000-8000-000000000001',
   'dm_11111111-aaaa-4aaa-8aaa-000000000001_11111111-aaaa-4aaa-8aaa-000000000002/d40.bin',
   '11111111-aaaa-4aaa-8aaa-000000000002');
CREATE TEMP TABLE sent40 (tag TEXT, id BIGINT);
GRANT SELECT, INSERT ON sent40 TO authenticated;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
DO $$
DECLARE v_id BIGINT;
BEGIN
  -- His own files, in the channel they were uploaded to: taken. Twice for
  -- f40a, as a retried send can.
  INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, attachment_paths)
  VALUES ('aaaa1111-0000-4000-8000-000000000001', 'with-a', 'n', 's', 1,
          ARRAY['aaaa1111-0000-4000-8000-000000000001/f40a.bin'])
  RETURNING id INTO v_id;
  INSERT INTO sent40 VALUES ('a1', v_id);
  INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, attachment_paths)
  VALUES ('aaaa1111-0000-4000-8000-000000000001', 'with-a-again', 'n', 's', 1,
          ARRAY['aaaa1111-0000-4000-8000-000000000001/f40a.bin'])
  RETURNING id INTO v_id;
  INSERT INTO sent40 VALUES ('a2', v_id);
  INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, attachment_paths)
  VALUES ('aaaa1111-0000-4000-8000-000000000001', 'with-b', 'n', 's', 1,
          ARRAY['aaaa1111-0000-4000-8000-000000000001/f40b.bin'])
  RETURNING id INTO v_id;
  INSERT INTO sent40 VALUES ('b', v_id);
  INSERT INTO dm_messages (recipient_id, ciphertext, nonce, signature, key_version, attachment_paths)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000001', 'dm-with-d', 'n', 's', 1,
          ARRAY['dm_11111111-aaaa-4aaa-8aaa-000000000001_11111111-aaaa-4aaa-8aaa-000000000002/d40.bin'])
  RETURNING id INTO v_id;
  INSERT INTO sent40 VALUES ('d', v_id);

  -- Somebody else's file.
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, attachment_paths)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', 'x', 'n', 's', 1,
            ARRAY['aaaa1111-0000-4000-8000-000000000001/alice40.bin']);
    RAISE EXCEPTION 'FAIL: a message named another member''s file';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'attachment_not_yours' THEN RAISE; END IF;
  END;
  -- His own, but uploaded to another channel.
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, attachment_paths)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', 'x', 'n', 's', 1,
            ARRAY['aaaa1111-0000-4000-8000-000000000004/f40c.bin']);
    RAISE EXCEPTION 'FAIL: a message named a file of another channel';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'attachment_not_yours' THEN RAISE; END IF;
  END;
  -- A file that is not there.
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, attachment_paths)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', 'x', 'n', 's', 1,
            ARRAY['aaaa1111-0000-4000-8000-000000000001/nothing.bin']);
    RAISE EXCEPTION 'FAIL: a message named a file nobody uploaded';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'attachment_not_yours' THEN RAISE; END IF;
  END;
  -- A DM's file under the channel's folder.
  BEGIN
    INSERT INTO dm_messages (recipient_id, ciphertext, nonce, signature, key_version, attachment_paths)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000001', 'x', 'n', 's', 1,
            ARRAY['aaaa1111-0000-4000-8000-000000000001/f40b.bin']);
    RAISE EXCEPTION 'FAIL: a DM named a file of a channel';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'attachment_not_yours' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, attachment_paths)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', 'x', 'n', 's', 1,
            array_fill('aaaa1111-0000-4000-8000-000000000001/f40a.bin'::TEXT, ARRAY[65]));
    RAISE EXCEPTION 'FAIL: a message named 65 files';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'too_many_attachments' THEN RAISE; END IF;
  END;
  -- And never changed after.
  BEGIN
    UPDATE messages SET attachment_paths = '{}'
     WHERE id = (SELECT id FROM sent40 WHERE tag = 'b');
    RAISE EXCEPTION 'FAIL: a sender changed a message''s files';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a message names only its sender''s own files in that conversation (040)';
END $$;

-- Deleted by its sender, by a moderator or by anything else, a message's
-- files go to the trash, and the sweep takes them once no message names them.
DO $$
BEGIN
  DELETE FROM messages WHERE id IN (SELECT id FROM sent40 WHERE tag IN ('a1', 'b'));
  DELETE FROM dm_messages WHERE id = (SELECT id FROM sent40 WHERE tag = 'd');
END $$;
RESET ROLE;
DO $$
DECLARE found TEXT[];
BEGIN
  IF (SELECT count(*) FROM attachment_trash
       WHERE bucket = 'chat-aaaa0000-0000-4000-8000-000000000001'
         AND name IN ('aaaa1111-0000-4000-8000-000000000001/f40a.bin',
                      'aaaa1111-0000-4000-8000-000000000001/f40b.bin',
                      'dm_11111111-aaaa-4aaa-8aaa-000000000001_11111111-aaaa-4aaa-8aaa-000000000002/d40.bin')) <> 3 THEN
    RAISE EXCEPTION 'FAIL: a deleted message''s files did not go to the trash';
  END IF;
  SELECT array_agg(object_name) INTO found FROM app.orphaned_attachments();
  IF NOT ('aaaa1111-0000-4000-8000-000000000001/f40b.bin' = ANY(found)) THEN
    RAISE EXCEPTION 'FAIL: the sweep kept a deleted message''s file';
  END IF;
  IF NOT ('dm_11111111-aaaa-4aaa-8aaa-000000000001_11111111-aaaa-4aaa-8aaa-000000000002/d40.bin' = ANY(found)) THEN
    RAISE EXCEPTION 'FAIL: the sweep kept a deleted DM''s file';
  END IF;
  IF 'aaaa1111-0000-4000-8000-000000000001/f40a.bin' = ANY(found) THEN
    RAISE EXCEPTION 'FAIL: the sweep took a file another message still names';
  END IF;

  DELETE FROM messages WHERE id = (SELECT id FROM sent40 WHERE tag = 'a2');
  SELECT array_agg(object_name) INTO found FROM app.orphaned_attachments();
  IF NOT ('aaaa1111-0000-4000-8000-000000000001/f40a.bin' = ANY(found)) THEN
    RAISE EXCEPTION 'FAIL: the sweep kept a file once its last message went';
  END IF;
  RAISE NOTICE 'ok  a deleted message''s files are swept once nothing names them (040)';
END $$;

-- The sweep forgets a trashed file once it is gone. Run in a block that is
-- then undone.
SET LOCAL storage.allow_delete_query = 'true';
DO $$
DECLARE v_left TEXT;
BEGIN
  BEGIN
    DELETE FROM storage.objects
     WHERE name = 'aaaa1111-0000-4000-8000-000000000001/f40b.bin';
    PERFORM sweep_attachments();
    RAISE EXCEPTION USING ERRCODE = 'P0040', MESSAGE = (
      SELECT count(*)::TEXT FROM attachment_trash
       WHERE name = 'aaaa1111-0000-4000-8000-000000000001/f40b.bin');
  EXCEPTION WHEN SQLSTATE 'P0040' THEN v_left := SQLERRM;
  END;
  IF v_left <> '0' THEN
    RAISE EXCEPTION 'FAIL: the trash kept a file the sweep already removed';
  END IF;
  RAISE NOTICE 'ok  the trash forgets what the sweep removed (040)';
END $$;
SET LOCAL ROLE authenticated;
SET LOCAL storage.allow_delete_query = 'true';
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

-- ============================================================
-- 11b. What a call may cost the operator (028)
-- ============================================================
-- Two columns, both 0 = off. What they *do* is enforced in
-- `get_channel_token`, which is an edge function and outside this suite — so
-- what is testable here is the part the database owns: the defaults a server
-- that upgrades and is never touched reports, the constraint, and that a
-- member cannot set either of them on themselves.
--
-- That last one is the only security-shaped case of the three, and it is
-- worth having: a limit a member can raise is not a limit.

RESET ROLE;
DO $$
DECLARE v_voice INT; v_mbps INT;
BEGIN
  SELECT max_voice_participants, max_share_mbps INTO v_voice, v_mbps
    FROM servers WHERE id = 'bbbb0000-0000-4000-8000-000000000001';
  IF v_voice IS DISTINCT FROM 0 OR v_mbps IS DISTINCT FROM 0 THEN
    RAISE EXCEPTION 'FAIL: a server that set nothing reports a call limit: % / %',
      v_voice, v_mbps;
  END IF;
  RAISE NOTICE 'ok  a server nobody configured caps neither the call nor the share';
END $$;

DO $$
BEGIN
  BEGIN
    UPDATE servers SET max_voice_participants = -1
     WHERE id = 'bbbb0000-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: a negative participant cap was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    UPDATE servers SET max_share_mbps = -1
     WHERE id = 'bbbb0000-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: a negative share cap was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  neither call limit can be set below zero';
END $$;

-- Alpha caps its calls. The number has to survive being set, because an
-- operator typing it and it not sticking is the failure nobody would notice
-- until the bandwidth bill.
UPDATE servers SET max_voice_participants = 25, max_share_mbps = 3
 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

DO $$
DECLARE v_voice INT; v_mbps INT;
BEGIN
  SELECT max_voice_participants, max_share_mbps INTO v_voice, v_mbps
    FROM servers WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  IF v_voice <> 25 OR v_mbps <> 3 THEN
    RAISE EXCEPTION 'FAIL: the call limits did not stick: % / %', v_voice, v_mbps;
  END IF;
  SELECT max_voice_participants INTO v_voice
    FROM servers WHERE id = 'bbbb0000-0000-4000-8000-000000000001';
  IF v_voice <> 0 THEN
    RAISE EXCEPTION 'FAIL: one server''s call cap reached another';
  END IF;
  RAISE NOTICE 'ok  a call cap belongs to the server that set it';
END $$;

-- A member reads the caps — the client needs the share budget — and cannot
-- move them. Two different things could stop them, the grant or a policy, and
-- this does not care which: what it asserts is that the numbers do not move.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_mbps INT; v_rows INT;
BEGIN
  SELECT max_share_mbps INTO v_mbps
    FROM servers WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  IF v_mbps IS DISTINCT FROM 3 THEN
    RAISE EXCEPTION 'FAIL: a member cannot read the share budget they must keep to: %', v_mbps;
  END IF;

  BEGIN
    UPDATE servers SET max_voice_participants = 5000, max_share_mbps = 500
     WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 0 THEN
      RAISE EXCEPTION 'FAIL: a member raised the call limits on themselves';
    END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;  -- refused outright: also no
  END;
  RAISE NOTICE 'ok  a member reads the call limits and cannot raise them';
END $$;

RESET ROLE;
UPDATE servers SET max_voice_participants = 0, max_share_mbps = 0
 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

-- ============================================================
-- 11c. How many people, and how much disk (029)
-- ============================================================
-- Both of these are walls rather than budgets, so both are testable here:
-- the member cap lives in `register_user` and the storage cap in a trigger
-- on `storage.objects`, and neither needs a client to co-operate.

RESET ROLE;
DO $$
DECLARE v_members INT; v_storage BIGINT;
BEGIN
  SELECT max_members, max_storage_bytes INTO v_members, v_storage
    FROM servers WHERE id = 'bbbb0000-0000-4000-8000-000000000001';
  IF v_members IS DISTINCT FROM 0 OR v_storage IS DISTINCT FROM 0 THEN
    RAISE EXCEPTION 'FAIL: a server that set nothing caps its size: % / %',
      v_members, v_storage;
  END IF;
  RAISE NOTICE 'ok  a server nobody configured caps neither members nor disk';
END $$;

-- ── the member cap ──────────────────────────────────────────────────────
-- Alpha is capped at exactly the number of people already in it, so the next
-- arrival is the interesting one.

DO $$
DECLARE v_now INT; v_reason TEXT; v_id UUID;
BEGIN
  SELECT count(*) INTO v_now FROM users
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND NOT is_banned;
  UPDATE servers SET max_members = v_now
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

  -- A bot invite, for two reasons. Bots count towards the cap — that is the
  -- documented rule and this pins it — and `register_user` hands the owner
  -- role to the first *person* through when a server has none, which Alpha
  -- does not have yet at this point in the file. Registering people here
  -- would quietly make one of them the owner and break section 30.
  INSERT INTO invites (server_id, code, max_uses, is_bot)
  VALUES ('aaaa0000-0000-4000-8000-000000000001', 'fulltest', 9, true);

  v_id := '11119999-0000-4000-8000-00000000f001';
  INSERT INTO auth.users (id, instance_id, aud, role, created_at, updated_at)
  VALUES (v_id, '00000000-0000-0000-0000-000000000000',
          'authenticated', 'authenticated', now(), now());

  v_reason := register_user('fulltest', v_id, 'pk-f1', 'sid-f1', 'f1', 'F1')
                ->> 'reason';
  IF v_reason IS DISTINCT FROM 'server_full' THEN
    RAISE EXCEPTION 'FAIL: a full server let somebody in: %', v_reason;
  END IF;
  RAISE NOTICE 'ok  a full server turns the next member away';
END $$;

DO $$
DECLARE v_reason TEXT; v_id UUID := '11119999-0000-4000-8000-00000000f002';
BEGIN
  -- One more seat, one more member, and then full again.
  UPDATE servers SET max_members = max_members + 1
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  INSERT INTO auth.users (id, instance_id, aud, role, created_at, updated_at)
  VALUES (v_id, '00000000-0000-0000-0000-000000000000',
          'authenticated', 'authenticated', now(), now());
  v_reason := register_user('fulltest', v_id, 'pk-f2', 'sid-f2', 'f2', 'F2')
                ->> 'reason';
  IF v_reason IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: a seat was freed and nobody could take it: %', v_reason;
  END IF;
  RAISE NOTICE 'ok  raising the cap by one admits exactly one';
END $$;

DO $$
DECLARE v_reason TEXT; v_id UUID := '11119999-0000-4000-8000-00000000f003';
BEGIN
  INSERT INTO auth.users (id, instance_id, aud, role, created_at, updated_at)
  VALUES (v_id, '00000000-0000-0000-0000-000000000000',
          'authenticated', 'authenticated', now(), now());

  -- Banning somebody gives their place back. An operator who has decided
  -- someone is not part of the server should not still be paying for them.
  UPDATE users SET is_banned = true
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND username = 'f2';

  v_reason := register_user('fulltest', v_id, 'pk-f3', 'sid-f3', 'f3', 'F3')
                ->> 'reason';
  IF v_reason IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: a ban did not free the seat: %', v_reason;
  END IF;
  RAISE NOTICE 'ok  a ban gives the seat back';
END $$;

RESET ROLE;
DO $$
DECLARE v_bots INT;
BEGIN
  SELECT count(*) INTO v_bots FROM users
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_bot;
  IF v_bots < 2 THEN
    RAISE EXCEPTION 'FAIL: the bots that filled the server are not members';
  END IF;
  RAISE NOTICE 'ok  a bot holds a seat like anybody else';
END $$;

DELETE FROM users WHERE id IN (
  '11119999-0000-4000-8000-00000000f002', '11119999-0000-4000-8000-00000000f003');
DELETE FROM auth.users WHERE id IN (
  '11119999-0000-4000-8000-00000000f001',
  '11119999-0000-4000-8000-00000000f002',
  '11119999-0000-4000-8000-00000000f003');
DELETE FROM invites WHERE code = 'fulltest';
UPDATE servers SET max_members = 0
 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

-- ── the storage cap ─────────────────────────────────────────────────────
-- The running total is the whole design: if it did not follow every write,
-- the cap would drift and eventually refuse a server with room or admit one
-- without. So the tests are about the total keeping up, not only about the
-- refusal.

DO $$
DECLARE v_bucket TEXT := 'chat-aaaa0000-0000-4000-8000-000000000001';
        v_bytes BIGINT;
BEGIN
  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  VALUES (v_bucket, 'sz/a.bin', '11111111-aaaa-4aaa-8aaa-000000000001',
          jsonb_build_object('size', 1000));
  SELECT bytes INTO v_bytes FROM app.bucket_usage WHERE bucket_id = v_bucket;
  IF v_bytes IS DISTINCT FROM 1000 THEN
    RAISE EXCEPTION 'FAIL: an upload did not reach the total: %', v_bytes;
  END IF;

  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  VALUES (v_bucket, 'sz/b.bin', '11111111-aaaa-4aaa-8aaa-000000000001',
          jsonb_build_object('size', 500));
  SELECT bytes INTO v_bytes FROM app.bucket_usage WHERE bucket_id = v_bucket;
  IF v_bytes IS DISTINCT FROM 1500 THEN
    RAISE EXCEPTION 'FAIL: the total does not add up: %', v_bytes;
  END IF;

  DELETE FROM storage.objects WHERE bucket_id = v_bucket AND name = 'sz/b.bin';
  SELECT bytes INTO v_bytes FROM app.bucket_usage WHERE bucket_id = v_bucket;
  IF v_bytes IS DISTINCT FROM 1000 THEN
    RAISE EXCEPTION 'FAIL: deleting a file did not give the space back: %', v_bytes;
  END IF;
  RAISE NOTICE 'ok  the running total follows every upload and every delete';
END $$;

DO $$
DECLARE v_bucket TEXT := 'chat-aaaa0000-0000-4000-8000-000000000001';
BEGIN
  -- 1,000 bytes held, 1,200 allowed.
  UPDATE servers SET max_storage_bytes = 1200
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner, metadata)
    VALUES (v_bucket, 'sz/toobig.bin', '11111111-aaaa-4aaa-8aaa-000000000001',
            jsonb_build_object('size', 500));
    RAISE EXCEPTION 'FAIL: an upload past the cap was accepted';
  EXCEPTION WHEN disk_full THEN NULL;
  END;

  -- And the one that does fit still goes in: a cap is not an outage.
  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  VALUES (v_bucket, 'sz/fits.bin', '11111111-aaaa-4aaa-8aaa-000000000001',
          jsonb_build_object('size', 200));
  RAISE NOTICE 'ok  the upload that would go over is refused, the one that fits is not';
END $$;

-- The cap is exact, not approximate, and that rests on the check holding the
-- bucket's row rather than glancing at it. Two uploads landing together
-- against a stale figure both fit and together do not: 950 KB under a 1 MB
-- cap admitted two 40 KB files and finished at 1,030 KB, which is how this
-- was found. A single-transaction suite cannot race anything, so what is
-- pinned here is the lock itself — drop it and the arithmetic still passes
-- every other test in this file.
DO $$
DECLARE v_src TEXT;
BEGIN
  SELECT pg_get_functiondef(oid) INTO v_src
    FROM pg_proc WHERE proname = 'enforce_storage_cap';
  IF v_src !~* 'FOR UPDATE' THEN
    RAISE EXCEPTION 'FAIL: the storage cap reads the running total without locking it';
  END IF;
  IF v_src !~* 'ON CONFLICT \(bucket_id\) DO NOTHING' THEN
    RAISE EXCEPTION 'FAIL: nothing guarantees a row to lock on a bucket''s first upload';
  END IF;
  RAISE NOTICE 'ok  the cap locks the running total it measures against';
END $$;

DO $$
DECLARE v_other TEXT := 'chat-bbbb0000-0000-4000-8000-000000000001';
BEGIN
  -- Beta has no cap and is not affected by Alpha's.
  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  VALUES (v_other, 'sz/free.bin', '22222222-bbbb-4bbb-8bbb-000000000001',
          jsonb_build_object('size', 999999));
  RAISE NOTICE 'ok  one server''s disk limit is not another''s';
END $$;

-- What a member is told about it, which is what the composer warns from.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_used BIGINT; v_details JSONB;
BEGIN
  v_used := server_storage_used();
  IF v_used IS DISTINCT FROM 1200 THEN
    RAISE EXCEPTION 'FAIL: the server reports the wrong usage: %', v_used;
  END IF;
  v_details := get_server_details();
  IF (v_details->>'storage_used')::BIGINT IS DISTINCT FROM 1200 THEN
    RAISE EXCEPTION 'FAIL: usage is missing from the one call a client makes';
  END IF;
  -- 028's two came late to this function and were missing for a while; a
  -- limit the client cannot read is a limit the client ignores.
  IF NOT (v_details ? 'max_share_mbps' AND v_details ? 'max_voice_participants'
          AND v_details ? 'max_members' AND v_details ? 'max_storage_bytes') THEN
    RAISE EXCEPTION 'FAIL: a limit is missing from get_server_details: %', v_details;
  END IF;
  RAISE NOTICE 'ok  a member can read how full the server is, and every limit';
END $$;

RESET ROLE;
UPDATE servers SET max_storage_bytes = 0
 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
DELETE FROM storage.objects WHERE name LIKE 'sz/%';

-- ============================================================
-- 12. Roles and granular permissions (018)
-- ============================================================
-- The three booleans are now a cache of three bits. Every test here guards a
-- way that cache, or the delegation rules that feed it, could go wrong while
-- the app still looked fine.

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

-- The backfill has to reproduce exactly what the booleans meant. If it does
-- not, every policy in this file is now testing a different server than the one
-- that shipped.
DO $$
BEGIN
  IF NOT app.has_perm('MANAGE_CHANNELS') THEN
    RAISE EXCEPTION 'FAIL: alice lost channel management in the backfill';
  END IF;
  -- She never held the bit. `ADMINISTRATOR` is what answers, and folding it
  -- into the mask rather than branching is the only reason that is true
  -- everywhere at once.
  IF NOT app.has_perm('BAN_MEMBERS') THEN
    RAISE EXCEPTION 'FAIL: ADMINISTRATOR does not imply BAN_MEMBERS';
  END IF;
  RAISE NOTICE 'ok  an administrator holds every bit without being given one';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- Bob holds no roles at all, so everything he can do comes from @everyone.
  IF NOT app.has_perm('SEND_MESSAGES') THEN
    RAISE EXCEPTION 'FAIL: @everyone is not being folded in for a member with no roles';
  END IF;
  IF NOT app.has_perm('CREATE_INVITE') THEN
    RAISE EXCEPTION 'FAIL: the baseline stopped carrying CREATE_INVITE (016)';
  END IF;
  IF app.has_perm('MANAGE_ROLES') THEN
    RAISE EXCEPTION 'FAIL: a plain member can manage roles';
  END IF;
  RAISE NOTICE 'ok  @everyone is implicit, and grants only what it says';
END $$;

-- A misspelled permission must not read as "denied". A policy that quietly
-- denies everything looks like a working policy until it is the only thing
-- between somebody and a room.
DO $$
BEGIN
  BEGIN
    PERFORM app.has_perm('MANAGE_CHANELS');
    RAISE EXCEPTION 'FAIL: an unknown permission name was accepted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  an unknown permission name raises rather than denying';
END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO roles (server_id, name, position, permissions)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'Bobs Role', 1, 0);
    RAISE EXCEPTION 'FAIL: a member who is not an administrator created a role';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  creating a role needs ADMINISTRATOR';
END $$;

-- ---------- delegation ----------
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_role UUID;
BEGIN
  INSERT INTO roles (server_id, name, position, permissions)
  VALUES ('aaaa0000-0000-4000-8000-000000000001', 'Helper', 1,
          app.perm('MANAGE_MESSAGES'))
  RETURNING id INTO v_role;
  IF v_role IS NULL THEN
    RAISE EXCEPTION 'FAIL: an admin could not create a role below her';
  END IF;

  -- Alice's own rank is Admin's, which 024 moved to 300 to leave room on the
  -- ladder. Strictly-below applies to her too: nobody edits the role they are
  -- standing on, or promotes one up to it.
  BEGIN
    INSERT INTO roles (server_id, name, position, permissions)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'Peer', 300, 0);
    RAISE EXCEPTION 'FAIL: an admin created a role at her own rank';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  roles are created strictly below the creator';
END $$;

-- The baseline is not a role you can hand out or remove. Two answers to "what
-- can everyone do" would drift, and the drift would be silent.
DO $$
DECLARE v_everyone UUID;
BEGIN
  SELECT id INTO v_everyone FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_everyone;

  BEGIN
    INSERT INTO member_roles (user_id, role_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000002', v_everyone);
    RAISE EXCEPTION 'FAIL: @everyone was assigned to somebody';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;

  BEGIN
    DELETE FROM roles WHERE id = v_everyone;
    RAISE EXCEPTION 'FAIL: @everyone was deleted';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  @everyone cannot be assigned or deleted';
END $$;

-- ---------- the cache ----------
-- This is the one that keeps every *other* policy in this file working: the
-- three columns are no longer written by anything, so if the trigger stops
-- firing, authority silently drains out of the server.
DO $$
DECLARE v_moderator UUID;
BEGIN
  SELECT id INTO v_moderator FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
     AND name = 'Moderator';

  INSERT INTO member_roles (user_id, role_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000002', v_moderator);

  IF NOT (SELECT is_channel_manager FROM users
           WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: granting Moderator did not reach is_channel_manager';
  END IF;

  DELETE FROM member_roles
   WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000002'
     AND role_id = v_moderator;

  IF (SELECT is_channel_manager FROM users
       WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: removing Moderator left is_channel_manager set';
  END IF;
  RAISE NOTICE 'ok  the boolean cache follows role membership both ways';
END $$;

-- Editing a role moves everybody holding it, not just whoever is next to log
-- in. Without this the cache is correct only at the moment it is written.
DO $$
DECLARE v_helper UUID;
BEGIN
  SELECT id INTO v_helper FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Helper';
  INSERT INTO member_roles (user_id, role_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000002', v_helper);

  UPDATE roles SET permissions = permissions | app.perm('MANAGE_CHANNELS')
   WHERE id = v_helper;

  IF NOT (SELECT is_channel_manager FROM users
           WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: editing a role did not resync its holders';
  END IF;
  RAISE NOTICE 'ok  editing a role resyncs everybody holding it';
END $$;

-- ---------- the bit that used to open the editor ----------
-- `MANAGE_ROLES` did, until 015. A role carrying it is still a role — the
-- editor is an administrator's now, and nothing below that rank reshapes
-- the ladder, whatever bits it holds.
DO $$
DECLARE v_staff UUID;
BEGIN
  INSERT INTO roles (server_id, name, position, permissions)
  VALUES ('aaaa0000-0000-4000-8000-000000000001', 'Staff', 2,
          app.perm('MANAGE_ROLES') | app.perm('CREATE_INVITE'))
  RETURNING id INTO v_staff;
  INSERT INTO member_roles (user_id, role_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000003', v_staff);
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT app.has_perm('MANAGE_ROLES') THEN
    RAISE EXCEPTION 'FAIL: carol did not receive MANAGE_ROLES';
  END IF;
  BEGIN
    INSERT INTO roles (server_id, name, position, permissions)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'Greeter', 1,
            app.perm('CREATE_INVITE'));
    RAISE EXCEPTION 'FAIL: MANAGE_ROLES alone still opens the roles editor';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  the roles editor is an administrator''s, whatever bits you hold';
END $$;

-- Rank is checked on the role being handed out, not on the person handing it.
DO $$
DECLARE v_admin UUID;
BEGIN
  SELECT id INTO v_admin FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Admin';
  BEGIN
    INSERT INTO member_roles (user_id, role_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000003', v_admin);
    RAISE EXCEPTION 'FAIL: somebody granted themselves a role above their rank';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  nobody hands out a role they do not outrank';
END $$;

-- The other direction, and the one 018 got wrong. Administrators are exempt
-- from the position rule when *handing out* a role, so that the only admin on
-- a server can make a second one — and the exemption applied to removals too,
-- which let an admin take Admin off themselves and leave a server with no
-- administrator and no way to appoint one (026).
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_admin UUID;
BEGIN
  SELECT id INTO v_admin FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Admin';

  DELETE FROM member_roles WHERE user_id = auth.uid() AND role_id = v_admin;
  IF NOT EXISTS (SELECT 1 FROM member_roles
                  WHERE user_id = auth.uid() AND role_id = v_admin) THEN
    RAISE EXCEPTION 'FAIL: an admin took their own Admin role off';
  END IF;

  -- ...but a role she genuinely stands above is hers to drop.
  INSERT INTO member_roles (user_id, role_id)
  SELECT auth.uid(), id FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Moderator'
  ON CONFLICT DO NOTHING;
  DELETE FROM member_roles
   WHERE user_id = auth.uid()
     AND role_id IN (SELECT id FROM roles
                      WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
                        AND name = 'Moderator');
  IF EXISTS (SELECT 1 FROM member_roles mr JOIN roles r ON r.id = mr.role_id
              WHERE mr.user_id = auth.uid() AND r.name = 'Moderator') THEN
    RAISE EXCEPTION 'FAIL: a role below her own could not be dropped';
  END IF;
  RAISE NOTICE 'ok  nobody demotes themselves out of the server';
END $$;

-- ---------- granting a role reaches the cache ----------
-- The three columns on `users` are what every policy written before 018 reads,
-- and nothing writes them by hand any more. If the trigger stops firing,
-- authority drains out of the server silently — the roles look right and none
-- of them do anything.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  INSERT INTO member_roles (user_id, role_id)
  SELECT '11111111-aaaa-4aaa-8aaa-000000000003', id FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
     AND name = 'Moderator';

  IF NOT (SELECT is_channel_manager FROM users
           WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003') THEN
    RAISE EXCEPTION 'FAIL: granting a role did not reach the cached column';
  END IF;
  RAISE NOTICE 'ok  a role granted by hand reads back through the old columns';
END $$;

-- Registration is the service role's, and `register_user` is not SECURITY
-- DEFINER — it runs as whoever called it. Every other test in this file speaks
-- as `authenticated`, so the one path that does not was the one 018 broke: it
-- gave the function a dependency on the `app` schema, which 002 had granted to
-- `authenticated` alone. Nobody could join a server.
RESET ROLE;

INSERT INTO invites (server_id, code, max_uses)
VALUES ('aaaa0000-0000-4000-8000-000000000001', 'TESTINV0001', 5);
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-00000000000a');
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-00000000000b');
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-00000000000d');
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-00000000000e');
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-00000000000c');

-- A username is what `@`-mentions resolve against, so one the parser cannot
-- express is a member nobody can reach. `users_username_shape` is what a
-- write that never goes through the RPC runs into — checked here, as the
-- owner, so only the constraint can be what refuses it.
DO $$
BEGIN
  BEGIN
    INSERT INTO users (id, server_id, username, display_name, public_key,
                       stable_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-00000000000c',
            'aaaa0000-0000-4000-8000-000000000001',
            'Benny Smith!', 'Benny', 'pk-sp2', 'sid-sp2');
    RAISE EXCEPTION 'FAIL: the column took a username with a space';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
  RAISE NOTICE 'ok  users_username_shape holds the line at the column';
END $$;

SET LOCAL ROLE service_role;

DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := register_user('TESTINV0001',
                            '11111111-aaaa-4aaa-8aaa-00000000000a',
                            'pk-dave', 'sid-dave', 'dave', 'Dave');
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: registration returned %', v_result;
  END IF;
  -- The invite named no role, so dave holds none (016 dropped the default
  -- one); what he can do is the baseline, and that is the whole point.
  IF NOT EXISTS (SELECT 1 FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-00000000000a') THEN
    RAISE EXCEPTION 'FAIL: a new member has no row';
  END IF;
  RAISE NOTICE 'ok  somebody can still join a server';
END $$;

-- The client refuses this shape at the keystroke; this is the half a bot
-- joining through the SDK cannot go round. Named rather than left to the
-- constraint, so the caller gets a reason instead of a check violation.
DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := register_user('TESTINV0001',
                            '11111111-aaaa-4aaa-8aaa-00000000000b',
                            'pk-sp', 'sid-sp', 'Benny Smith!', 'Benny');
  IF v_result->>'reason' <> 'username_invalid' THEN
    RAISE EXCEPTION 'FAIL: a username with a space registered: %', v_result;
  END IF;
  RAISE NOTICE 'ok  a username mentions cannot express is refused by name';
END $$;

-- A mention matches a name whatever its capitals (`members_by_usernames`), so
-- "DAVE" beside "dave" would be two people one `@dave` names at once. Each
-- keeps the capitals they typed; the name is taken whatever capitals it has
-- (092).
DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := register_user('TESTINV0001',
                            '11111111-aaaa-4aaa-8aaa-00000000000d',
                            'pk-dave2', 'sid-dave2', 'DAVE', 'Dave Two');
  IF v_result->>'reason' IS DISTINCT FROM 'username_taken' THEN
    RAISE EXCEPTION 'FAIL: "DAVE" joined beside "dave": %', v_result;
  END IF;
  RAISE NOTICE 'ok  a name differing from a member''s only in capitals is taken (092)';
END $$;

RESET ROLE;
DO $$
BEGIN
  BEGIN
    INSERT INTO users (id, server_id, username, display_name, public_key,
                       stable_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-00000000000e',
            'aaaa0000-0000-4000-8000-000000000001',
            'Dave', 'Dave Three', 'pk-dave3', 'sid-dave3');
    RAISE EXCEPTION 'FAIL: the column took "Dave" beside "dave"';
  EXCEPTION WHEN unique_violation THEN
    NULL;
  END;
  RAISE NOTICE 'ok  the column holds a name unique whatever its capitals (092)';
END $$;
SET LOCAL ROLE service_role;

SET LOCAL ROLE authenticated;

-- ============================================================
-- 13. Private channels (020)
-- ============================================================
-- The tests that matter here are the denials, and one of them is unusual: an
-- administrator is denied. That is the design — an admin holds no key either
-- way, so an override would be a promise the crypto cannot keep — and it is
-- exactly the rule a later "just for moderation" patch would quietly undo.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

-- Bob holds no roles, and since 014 the baseline does not include making a
-- private room: that is a moderator's by default, and a bit like any other.
DO $$
BEGIN
  BEGIN
    INSERT INTO channels (server_id, name, channel_type, is_private)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'too-soon', 'text', true);
    RAISE EXCEPTION 'FAIL: a plain member made a private channel';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  making a private channel is a permission, not a birthright';
END $$;

-- Only that bit, so bob's three cached booleans stay false and the tests
-- below that lean on him being a plain member still mean what they say.
RESET ROLE;
INSERT INTO roles (id, server_id, name, position, permissions)
VALUES ('aaaa2222-0000-4000-8000-000000000001',
        'aaaa0000-0000-4000-8000-000000000001', 'Room makers', 50,
        app.perm('CREATE_PRIVATE_CHANNEL'));
INSERT INTO member_roles (user_id, role_id)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000002', 'aaaa2222-0000-4000-8000-000000000001');
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM set_config('rift_test.channel_id', 'aaaa1111-0000-4000-8000-00000000ffff', true);
  INSERT INTO channels (server_id, name, channel_type, is_private)
  VALUES ('aaaa0000-0000-4000-8000-000000000001', 'secret', 'text', true);
  PERFORM set_config('rift_test.channel_id', '', true);

  -- Born with somebody able to run it. Without this it is orphaned from the
  -- first statement, and section 8's tidy-up would delete it on the first
  -- membership change.
  IF NOT EXISTS (SELECT 1 FROM channel_members
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff'
                    AND user_id = '11111111-aaaa-4aaa-8aaa-000000000002'
                    AND can_manage) THEN
    RAISE EXCEPTION 'FAIL: creating a private channel did not seat its creator';
  END IF;
  RAISE NOTICE 'ok  whoever makes a private channel can run it';
END $$;

-- A key, so there is something for the rotation marker to point past later.
-- Written as `post_channel_keys` writes it, on the service role (043).
DO $$
BEGIN
  RESET ROLE;
  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES ('aaaa1111-0000-4000-8000-00000000ffff', 1,
          '11111111-aaaa-4aaa-8aaa-000000000002',
          '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');
  EXECUTE 'SET LOCAL ROLE authenticated';

  INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
  VALUES ('aaaa1111-0000-4000-8000-00000000ffff', 'secret-from-bob', 'n', 's', 1);
END $$;

-- Making one is a single statement, and it has to be. `INSERT ... RETURNING`
-- applies the *select* policy to the row it hands back, and a private channel's
-- select policy asks whether the caller is in it — which they are not until the
-- after-insert trigger seats them, which has not run yet. The insert worked and
-- reading its own row did not, and Postgres reported it as a WITH CHECK
-- violation naming the wrong policy. Found by clicking the button (022).
DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := create_channel('rls-returning', 'text', true,
                             ARRAY['11111111-aaaa-4aaa-8aaa-000000000003']::UUID[]);
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: creating a private channel returned %', v_result;
  END IF;
  IF (v_result->>'is_private')::BOOLEAN IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: the row it handed back was not the row it made';
  END IF;

  -- The creator is seated by the function, so a caller who forgot to name
  -- themselves does not create a channel and destroy it in one statement.
  IF NOT EXISTS (SELECT 1 FROM channel_members
                  WHERE channel_id = (v_result->>'id')::UUID
                    AND user_id = '11111111-aaaa-4aaa-8aaa-000000000002'
                    AND can_manage) THEN
    RAISE EXCEPTION 'FAIL: the creator was not seated';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM channel_members
                  WHERE channel_id = (v_result->>'id')::UUID
                    AND user_id = '11111111-aaaa-4aaa-8aaa-000000000003') THEN
    RAISE EXCEPTION 'FAIL: the people it was made for were not seated';
  END IF;
  RAISE NOTICE 'ok  a private channel can be made and read back in one go';
END $$;

-- ---------- the administrator ----------
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM channels
              WHERE id = 'aaaa1111-0000-4000-8000-00000000ffff') THEN
    RAISE EXCEPTION 'FAIL: an admin can see a private channel she is not in';
  END IF;
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'secret-from-bob') THEN
    RAISE EXCEPTION 'FAIL: an admin can read a private channel''s messages';
  END IF;
  IF EXISTS (SELECT 1 FROM channel_keyring
              WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff') THEN
    RAISE EXCEPTION 'FAIL: an admin can read a private channel''s keyring';
  END IF;
  IF EXISTS (SELECT 1 FROM channel_members
              WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff') THEN
    RAISE EXCEPTION 'FAIL: an admin can see who is in a private channel';
  END IF;
  RAISE NOTICE 'ok  an administrator is outside a room she was not invited to';
END $$;

-- The one that is arithmetic rather than a rule. Everything above is a policy
-- somebody could widen; this is the row refusing to exist, because a wrapped
-- key *is* read access and no later policy edit can take one back.
DO $$
BEGIN
  RESET ROLE;  -- the only role that writes it since 043
  BEGIN
    INSERT INTO channel_keyring
      (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES ('aaaa1111-0000-4000-8000-00000000ffff', 1,
            '11111111-aaaa-4aaa-8aaa-000000000001',
            '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');
    RAISE EXCEPTION 'FAIL: a key was wrapped for somebody outside the room';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_channel_member' THEN RAISE; END IF;
  END;
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  a key cannot be wrapped for a non-member';
END $$;

-- And the other end of the same row. The rule above is about who a key is
-- *for*; this is about who said what it contains.
--
-- It is tested on the service role on purpose, because that is where it was
-- broken. `post_channel_keys` writes the keyring with the service key, so
-- `channel_keyring_insert` — the policy that asks `app.can_see_channel` —
-- never runs on the path a client actually takes. Alice could name a private
-- channel she had never been in, seal version n+1 to Bob, and win: the insert
-- carries no ON CONFLICT and nobody holds DELETE here, so Bob's room had a
-- current key he could not open and could not replace.
--
-- The function asks now, and so does the row, which is the half that survives
-- the next endpoint.
DO $$
BEGIN
  RESET ROLE;  -- the service role: RLS is not what stops this
  BEGIN
    INSERT INTO channel_keyring
      (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES ('aaaa1111-0000-4000-8000-00000000ffff', 2,
            '11111111-aaaa-4aaa-8aaa-000000000002',   -- for Bob, who is in it
            '11111111-aaaa-4aaa-8aaa-000000000001',   -- by Alice, who is not
            'eph', 'attacker-chosen', 'n');
    RAISE EXCEPTION 'FAIL: an outsider sealed a key into a private channel';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
    IF SQLERRM <> 'wrapper_not_a_channel_member' THEN
      RAISE EXCEPTION 'FAIL: refused, but for the wrong reason: %', SQLERRM;
    END IF;
  END;
  -- The version the members hold is still the one a member wrapped.
  IF EXISTS (SELECT 1 FROM channel_keyring
              WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff'
                AND key_version > 1) THEN
    RAISE EXCEPTION 'FAIL: the outsider''s version landed anyway';
  END IF;
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  and cannot be wrapped BY one, even off the policy path';
END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
    VALUES ('aaaa1111-0000-4000-8000-00000000ffff', 'intruder', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a non-member posted into a private channel';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM set_channel_members('aaaa1111-0000-4000-8000-00000000ffff',
                                ARRAY['11111111-aaaa-4aaa-8aaa-000000000001']::UUID[]);
    RAISE EXCEPTION 'FAIL: a non-member added herself to a private channel';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  nobody talks their way in from outside';
END $$;

-- ---------- being let in ----------
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM set_channel_members('aaaa1111-0000-4000-8000-00000000ffff',
    ARRAY['11111111-aaaa-4aaa-8aaa-000000000002',
          '11111111-aaaa-4aaa-8aaa-000000000003']::UUID[]);
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM channels
                  WHERE id = 'aaaa1111-0000-4000-8000-00000000ffff') THEN
    RAISE EXCEPTION 'FAIL: a member cannot see the channel she was added to';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'secret-from-bob') THEN
    RAISE EXCEPTION 'FAIL: a member cannot read the channel she was added to';
  END IF;
  RAISE NOTICE 'ok  being added is being able to see it';
END $$;

-- Access by role, resolved through to the people: adding a role means whoever
-- holds it, including whoever is given it tomorrow.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_admin UUID;
BEGIN
  SELECT id INTO v_admin FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Admin';
  PERFORM set_channel_role_access('aaaa1111-0000-4000-8000-00000000ffff',
                                  v_admin, true);
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM channels
                  WHERE id = 'aaaa1111-0000-4000-8000-00000000ffff') THEN
    RAISE EXCEPTION 'FAIL: a role grant did not reach the people holding it';
  END IF;
  -- ...and now the keyring will take her, which is the whole difference
  -- between being allowed in and being able to read. Written as the function
  -- writes it (043).
  RESET ROLE;
  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES ('aaaa1111-0000-4000-8000-00000000ffff', 1,
          '11111111-aaaa-4aaa-8aaa-000000000001',
          '11111111-aaaa-4aaa-8aaa-000000000001', 'eph', 'ct', 'n');
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  access by role reaches the keyring, not just the policy';
END $$;

-- ---------- opening it back up ----------
-- The marker is the whole of private → public. Without it, flipping the flag
-- hands the next person to join the server the key the private conversation is
-- still being written under.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_mark INTEGER;
BEGIN
  PERFORM set_channel_private('aaaa1111-0000-4000-8000-00000000ffff', false);
  SELECT rotate_from_key_version INTO v_mark FROM channels
   WHERE id = 'aaaa1111-0000-4000-8000-00000000ffff';
  IF v_mark IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'FAIL: opening a channel left no rotation mark, got %', v_mark;
  END IF;
  RAISE NOTICE 'ok  opening a channel leaves a rotation to do first';
END $$;

-- And it cannot be done the quiet way. A plain UPDATE would skip the mark, and
-- the channel would hand its private history to the next arrival.
DO $$
BEGIN
  BEGIN
    UPDATE channels SET is_private = true
     WHERE id = 'aaaa1111-0000-4000-8000-00000000ffff';
    RAISE EXCEPTION 'FAIL: is_private was writable by hand';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  privacy changes only through the function that knows why';
END $$;

-- ---------- the last person out ----------
DO $$
BEGIN
  PERFORM set_channel_private('aaaa1111-0000-4000-8000-00000000ffff', true);
  -- Closing seats everybody who was there, and the closer can run it.
  IF NOT EXISTS (SELECT 1 FROM channel_members
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff'
                    AND user_id = '11111111-aaaa-4aaa-8aaa-000000000001') THEN
    RAISE EXCEPTION 'FAIL: closing a channel dropped somebody who was in it';
  END IF;

  -- Bob hands it to carol by leaving. Longest-serving wins, and carol was
  -- added before alice.
  PERFORM set_channel_members('aaaa1111-0000-4000-8000-00000000ffff',
    ARRAY['11111111-aaaa-4aaa-8aaa-000000000003',
          '11111111-aaaa-4aaa-8aaa-000000000001']::UUID[]);
END $$;

-- Asked from inside, deliberately. Bob has just removed himself, and to him the
-- room no longer exists — so a check made as bob would have passed whether the
-- manage bit moved or not, and would have passed if the channel had been
-- deleted outright.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM channel_members
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff'
                    AND user_id = '11111111-aaaa-4aaa-8aaa-000000000003'
                    AND can_manage) THEN
    RAISE EXCEPTION 'FAIL: the manage bit did not move to the longest-serving member';
  END IF;
  IF EXISTS (SELECT 1 FROM channel_members
              WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff'
                AND user_id = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: bob is still in a room he left';
  END IF;
  RAISE NOTICE 'ok  a room without a manager promotes whoever has been there longest';
END $$;

DO $$
BEGIN
  PERFORM set_channel_members('aaaa1111-0000-4000-8000-00000000ffff',
                              ARRAY[]::UUID[]);
END $$;

-- And this one has to be asked from outside the policies altogether. To every
-- member left alive, a deleted private channel and a hidden one look exactly
-- the same — and they are not the same at all, so the assertion is made as the
-- superuser, where RLS is not answering.
RESET ROLE;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM channels
              WHERE id = 'aaaa1111-0000-4000-8000-00000000ffff') THEN
    RAISE EXCEPTION 'FAIL: an empty private channel survived';
  END IF;
  -- Nobody could have seen it and nobody could have read it, so there is
  -- nothing to keep and nobody left who could ask for it back.
  IF EXISTS (SELECT 1 FROM messages
              WHERE channel_id = 'aaaa1111-0000-4000-8000-00000000ffff') THEN
    RAISE EXCEPTION 'FAIL: the messages outlived the channel';
  END IF;
  RAISE NOTICE 'ok  the last person out takes the room with them';
END $$;

SET LOCAL ROLE authenticated;

-- ---------- walking out ----------
-- Leaving is not a manager's act. `set_channel_members` needs the manage bit,
-- which is the right answer for who *else* is in a room and the wrong one for
-- whether you are — so somebody added to a private channel could not get out of
-- it without asking the person who put them there (023).
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_channel UUID; v_result JSONB;
BEGIN
  v_channel := (create_channel('exit-row', 'text', true,
                  ARRAY['11111111-aaaa-4aaa-8aaa-000000000003']::UUID[])
                ->>'id')::UUID;

  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true);

  -- Carol holds no manage bit here, which is the whole point of the test.
  IF EXISTS (SELECT 1 FROM channel_members
              WHERE channel_id = v_channel
                AND user_id = '11111111-aaaa-4aaa-8aaa-000000000003'
                AND can_manage) THEN
    RAISE EXCEPTION 'FAIL: the fixture gave the leaver the manage bit';
  END IF;

  v_result := leave_channel(v_channel);
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a member could not leave: %', v_result;
  END IF;
  IF EXISTS (SELECT 1 FROM channels WHERE id = v_channel) THEN
    RAISE EXCEPTION 'FAIL: the room is still visible to somebody who left it';
  END IF;
  RAISE NOTICE 'ok  leaving needs nobody''s permission';
END $$;

-- Access through a role is not yours to give up: deleting your own row would
-- leave you in the room and the button looking broken, and dropping the role
-- grant would take everybody holding that role out with you.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_channel UUID; v_role UUID; v_result JSONB;
BEGIN
  v_channel := (create_channel('role-room', 'text', true, ARRAY[]::UUID[])
                ->>'id')::UUID;
  SELECT id INTO v_role FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
     AND name = 'Moderator';
  PERFORM set_channel_role_access(v_channel, v_role, true);

  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true);

  IF NOT EXISTS (SELECT 1 FROM channels WHERE id = v_channel) THEN
    RAISE EXCEPTION 'FAIL: a role grant did not let its holder in';
  END IF;

  v_result := leave_channel(v_channel);
  IF v_result->>'reason' <> 'in_by_role' THEN
    RAISE EXCEPTION 'FAIL: leaving a role-granted channel returned %', v_result;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM channels WHERE id = v_channel) THEN
    RAISE EXCEPTION 'FAIL: the refusal removed them anyway';
  END IF;
  RAISE NOTICE 'ok  you cannot walk out of a room a role put you in';
END $$;

-- ============================================================
-- 14. The bot key grant (017, 028)
-- ============================================================
-- The one grant that spends the trust model. Everything else a bot can do was
-- arranged so it never needs a key; this hands one over, and the four rules in
-- BOTS.md §6 are what make it something you can offer rather than regret.

RESET ROLE;

INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-0000000000b0');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES ('11111111-aaaa-4aaa-8aaa-0000000000b0',
        'aaaa0000-0000-4000-8000-000000000001',
        'modbot', 'ModBot', 'pk-bot', 'sid-bot', 'chat-bot', true);

-- A bot's new command list is news to every open channel there: what a typed
-- `/` turns into is decided from the lists read when the channel opened, so a
-- verb published since went out as sealed text the bot could not read. A mute
-- is not news, though it writes the same row — `bots` would ring through every
-- call. This database has never run Realtime, so a recorder stands in for it.
DO $$
DECLARE
  v_bot  UUID := '11111111-aaaa-4aaa-8aaa-0000000000b0';
  v_told INTEGER;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($2, $3)';

  UPDATE users SET manifest = '{"commands":[{"name":"ping"}]}' WHERE id = v_bot;
  UPDATE users SET is_muted = true WHERE id = v_bot;
  UPDATE users SET is_muted = true WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';

  SELECT count(*) INTO v_told FROM pg_temp.said WHERE event = 'bots';
  IF v_told <> 1 OR NOT EXISTS (
       SELECT 1 FROM pg_temp.said
        WHERE event = 'bots' AND topic = 'server:aaaa0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a new command list rang `bots` % times, not once on its server', v_told;
  END IF;

  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  UPDATE users SET manifest = NULL, is_muted = false WHERE id = v_bot;
  UPDATE users SET is_muted = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
  RAISE NOTICE 'ok  a bot''s new command list rings its server; a mute does not';
END $$;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF grant_bot_channel_key('11111111-aaaa-4aaa-8aaa-0000000000b0',
                           'aaaa1111-0000-4000-8000-000000000001')->>'reason'
     <> 'forbidden' THEN
    RAISE EXCEPTION 'FAIL: a plain member handed a bot a channel key';
  END IF;
  RAISE NOTICE 'ok  handing a bot a key needs MANAGE_BOTS';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
-- Counted rather than compared by id: the fixtures above insert messages with
-- explicit ids in the 9000s, which are far above the sequence, so a row this
-- function really writes comes out *below* them.
DECLARE v_result JSONB; v_before INT;
BEGIN
  SELECT count(*) INTO v_before FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000001'
     AND origin_name = 'Rift';

  v_result := grant_bot_channel_key('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                    'aaaa1111-0000-4000-8000-000000000001');
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an admin could not grant: %', v_result;
  END IF;

  -- Forward-only. The channel has no keyring in this fixture, so the floor is
  -- 1 — the version its first member will bootstrap, with no history behind it.
  IF (v_result->>'from_key_version')::INT < 1 THEN
    RAISE EXCEPTION 'FAIL: the grant reaches back before it was made';
  END IF;

  -- Rule 4, the half a header chip cannot do: the people already in the room
  -- when it happened.
  IF (SELECT count(*) FROM messages
       WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000001'
         AND origin_name = 'Rift'
         AND key_version = 0
         AND ciphertext LIKE '%ModBot%') <> v_before + 1 THEN
    RAISE EXCEPTION 'FAIL: the grant left no trace in the channel';
  END IF;
  RAISE NOTICE 'ok  a grant says so in the channel it was made in';
END $$;

-- The system message is written with the claim dropped, so `attest_message`
-- leaves it alone. If that restore ever stopped happening, everything after it
-- in the same transaction would be running as nobody.
DO $$
BEGIN
  IF app.server_id() IS DISTINCT FROM 'aaaa0000-0000-4000-8000-000000000001' THEN
    RAISE EXCEPTION 'FAIL: the session was left without a claim';
  END IF;
  RAISE NOTICE 'ok  the caller gets their session back afterwards';
END $$;

DO $$
DECLARE v_before INT;
BEGIN
  SELECT count(*) INTO v_before FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000001'
     AND origin_name = 'Rift';

  PERFORM revoke_bot_channel_key('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                 'aaaa1111-0000-4000-8000-000000000001');
  IF EXISTS (SELECT 1 FROM bot_channel_keys
              WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: the grant survived being revoked';
  END IF;
  IF (SELECT count(*) FROM messages
       WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000001'
         AND origin_name = 'Rift') <> v_before + 1 THEN
    RAISE EXCEPTION 'FAIL: taking it away was quieter than giving it';
  END IF;
  RAISE NOTICE 'ok  and says so again when it is taken away';
END $$;

-- ============================================================
-- 15. The server-wide bot grant (030)
-- ============================================================
-- The rule that keeps per-channel granting honest rather than merely strict:
-- an admin who has to tick thirty boxes will ask for one button, and the button
-- somebody eventually builds without thinking about it is the dangerous one.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000c1',
   'aaaa0000-0000-4000-8000-000000000001', 'lobby', 'text'),
  ('aaaa1111-0000-4000-8000-0000000000c2',
   'aaaa0000-0000-4000-8000-000000000001', 'shed', 'text');

INSERT INTO channel_members (channel_id, user_id, can_manage)
VALUES ('aaaa1111-0000-4000-8000-0000000000c2',
        '11111111-aaaa-4aaa-8aaa-000000000001', true);
UPDATE channels SET is_private = true
 WHERE id = 'aaaa1111-0000-4000-8000-0000000000c2';

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

-- ---------- 022: the whole server, in one question ----------
-- Five selects run one after another became one RPC. It answers under the
-- same policies, so what is asserted here is that nothing was dropped on the
-- way — including the two columns the old select never listed.

DO $$
DECLARE v JSONB; v_chan JSONB;
BEGIN
  RESET ROLE;
  UPDATE servers SET dm_retention_days = 7, dm_history_cap = 40
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  EXECUTE 'SET LOCAL ROLE authenticated';

  v := get_server_details();

  IF v->>'server_id' <> 'aaaa0000-0000-4000-8000-000000000001'
     OR v->>'name' IS NULL THEN
    RAISE EXCEPTION 'FAIL: the answer does not identify the server: %', v;
  END IF;

  -- The caller's own row, with the bits `my_permissions()` used to be a
  -- separate round trip for.
  IF v->'user'->>'id' <> '11111111-aaaa-4aaa-8aaa-000000000001' THEN
    RAISE EXCEPTION 'FAIL: the answer carries somebody else''s row: %', v->'user';
  END IF;
  IF NOT (v->'user'->'permissions' ? 'permission_bits') THEN
    RAISE EXCEPTION 'FAIL: the permission bits did not come with the row';
  END IF;
  IF (v->'user'->'permissions'->>'permission_bits')::BIGINT
       IS DISTINCT FROM my_permissions() THEN
    RAISE EXCEPTION 'FAIL: the bits in the answer are not the caller''s';
  END IF;

  -- The two the old select never asked for. The DM settings dialog writes
  -- them through update_server and read them back as null every time, so an
  -- operator who capped DMs watched the dialog forget it on every refresh.
  IF (v->>'dm_retention_days')::INT <> 7 OR (v->>'dm_history_cap')::INT <> 40 THEN
    RAISE EXCEPTION 'FAIL: the DM limits are missing from the answer: %', v;
  END IF;
  IF NOT (v ? 'max_attachment_bytes') THEN
    RAISE EXCEPTION 'FAIL: the operator limits are missing from the answer';
  END IF;

  -- The manage seat, which used to be a sixth read of `channel_members`.
  -- Alice holds it on the private `shed` and on nothing else.
  SELECT c INTO v_chan FROM jsonb_array_elements(v->'channels') c
   WHERE c->>'id' = 'aaaa1111-0000-4000-8000-0000000000c2';
  IF v_chan IS NULL OR (v_chan->>'can_manage')::BOOLEAN IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: the private channel alice manages says %', v_chan;
  END IF;
  SELECT c INTO v_chan FROM jsonb_array_elements(v->'channels') c
   WHERE c->>'id' = 'aaaa1111-0000-4000-8000-0000000000c1';
  IF (v_chan->>'can_manage')::BOOLEAN IS NOT FALSE THEN
    RAISE EXCEPTION 'FAIL: a public channel came back as managed: %', v_chan;
  END IF;

  -- Whatever `channels_select` allows, and nothing besides.
  IF jsonb_array_length(v->'channels') <> (SELECT count(*) FROM channels) THEN
    RAISE EXCEPTION 'FAIL: the answer lists % channels where the policy allows %',
      jsonb_array_length(v->'channels'), (SELECT count(*) FROM channels);
  END IF;

  RESET ROLE;
  UPDATE servers SET dm_retention_days = NULL, dm_history_cap = NULL
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  one call carries the server, its limits, its channels and you';
END $$;

-- Nobody's row, nothing to refresh. The client turns this into dropping the
-- server rather than showing an empty one.
DO $$
DECLARE v JSONB;
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"99999999-9999-4999-8999-999999999999","role":"authenticated"}', true);
  v := get_server_details();
  IF v IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a stranger was answered with %', v;
  END IF;
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  RAISE NOTICE 'ok  and answers nothing at all to somebody with no row here';
END $$;

-- ── 029: a console update, told to admins only ───────────────────
-- The scratch database never had a console, so there is no rift_console
-- schema yet: the details still answer, with nothing to tell.
-- Alice is an admin here; Bob is made a plain member for it and put back.
RESET ROLE;
CREATE TEMP TABLE console_bob AS
  SELECT is_server_admin, is_banned FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
UPDATE users SET is_server_admin = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE v JSONB;
BEGIN
  v := get_server_details();
  IF v IS NULL THEN
    RAISE EXCEPTION 'FAIL: the details did not answer the admin';
  END IF;
  IF NOT (v ? 'console_update') OR v->'console_update' <> 'null'::jsonb THEN
    RAISE EXCEPTION 'FAIL: with no console the details should say null: %', v->'console_update';
  END IF;
  RAISE NOTICE 'ok  no console schema: console_update is null';
END $$;
RESET ROLE;

-- The console tells the admins of the server it set up, the first on the
-- database (044). Alpha stands for it here.
UPDATE servers SET created_at = '2000-01-01'
 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

-- What the console keeps (console_schema.ts), made here as it would be.
CREATE SCHEMA IF NOT EXISTS rift_console;
REVOKE ALL ON SCHEMA rift_console FROM PUBLIC, anon, authenticated;
CREATE TABLE IF NOT EXISTS rift_console.state (
  key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
REVOKE ALL ON rift_console.state FROM PUBLIC, anon, authenticated;
INSERT INTO rift_console.state (key, value) VALUES ('update_available',
  '{"version":"9.9.9","url":"https://example.test/9.9.9","notes":"new things"}')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;

SET LOCAL ROLE authenticated;
DO $$
DECLARE v JSONB;
BEGIN
  v := get_server_details();
  IF v->'console_update'->>'version' IS DISTINCT FROM '9.9.9'
     OR v->'console_update'->>'notes' IS DISTINCT FROM 'new things' THEN
    RAISE EXCEPTION 'FAIL: an admin was not told of the console update: %', v->'console_update';
  END IF;
  RAISE NOTICE 'ok  an admin is told of the console update';
END $$;
RESET ROLE;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE v JSONB;
BEGIN
  v := get_server_details();
  IF v IS NULL OR NOT (v ? 'console_update') OR v->'console_update' <> 'null'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a member who is not an admin was told: %', v->'console_update';
  END IF;
  IF app.console_update() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: app.console_update answered a member who is not an admin';
  END IF;
  RAISE NOTICE 'ok  a member who is not an admin is told nothing';
END $$;
DO $$
BEGIN
  PERFORM value FROM rift_console.state;
  RAISE EXCEPTION 'FAIL: a member read the console''s own table';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  the console''s table stays out of reach';
END $$;
DO $$
BEGIN
  PERFORM app.announce_console_update();
  RAISE EXCEPTION 'FAIL: a member could ring the admins about a console update';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  only the console rings the admins';
END $$;
RESET ROLE;

-- A banned admin is told nothing.
UPDATE users SET is_server_admin = true, is_banned = true
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  IF app.console_update() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a banned admin was told of the console update';
  END IF;
  RAISE NOTICE 'ok  a banned admin is told nothing';
END $$;
RESET ROLE;

-- Whatever is wrong with what is stored, the details still answer: a value
-- Postgres will not hold as jsonb (a NUL escape) reads as nothing to tell.
UPDATE rift_console.state SET value = '{"version":"9.9.9","notes":"\u0000"}'
 WHERE key = 'update_available';
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE v JSONB;
BEGIN
  v := get_server_details();
  IF v IS NULL OR v->'console_update' <> 'null'::jsonb THEN
    RAISE EXCEPTION 'FAIL: an unreadable stored value broke the details: %', v->'console_update';
  END IF;
  RAISE NOTICE 'ok  an unreadable stored value reads as nothing to tell';
END $$;
RESET ROLE;

-- The console rings the admins after it writes; with no Realtime here it
-- simply has nobody to tell. It must not lean on `announce_to_member`,
-- which a stack set up by hand can hold under another owner than the
-- console's role (the laptop's did, Nov 16 2026): taken away here.
REVOKE EXECUTE ON FUNCTION app.announce_to_member(UUID, TEXT) FROM postgres;
DO $$ BEGIN PERFORM app.announce_console_update(); RAISE NOTICE 'ok  the console can ring the admins'; END $$;
GRANT EXECUTE ON FUNCTION app.announce_to_member(UUID, TEXT) TO postgres;

UPDATE users SET is_server_admin = (SELECT is_server_admin FROM console_bob),
                 is_banned = (SELECT is_banned FROM console_bob)
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
DROP TABLE console_bob;
DELETE FROM rift_console.state WHERE key = 'update_available';
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := grant_bot_server_key('11111111-aaaa-4aaa-8aaa-0000000000b0');
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an admin could not grant the server: %', v_result;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM bot_channel_keys
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000c1') THEN
    RAISE EXCEPTION 'FAIL: a public channel was left out of a server grant';
  END IF;

  -- The carve-out, and the whole reason 020 wrote `is_private` before there
  -- were private channels to write it for.
  IF EXISTS (SELECT 1 FROM bot_channel_keys
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000c2') THEN
    RAISE EXCEPTION 'FAIL: a server-wide grant reached into a private channel';
  END IF;
  RAISE NOTICE 'ok  a server grant covers the public channels and no others';
END $$;

-- Intent, not a snapshot: a channel made afterwards is covered, or an admin
-- grants a bot the server, adds a channel, and the bot silently does not work
-- there.
DO $$
DECLARE v_new UUID;
BEGIN
  v_new := (create_channel('added-later', 'text', false, ARRAY[]::UUID[])
            ->>'id')::UUID;
  IF NOT EXISTS (SELECT 1 FROM bot_channel_keys WHERE channel_id = v_new) THEN
    RAISE EXCEPTION 'FAIL: a channel made after the grant was not covered';
  END IF;

  -- ...and one made private is not, for the same reason as the first.
  v_new := (create_channel('added-private', 'text', true, ARRAY[]::UUID[])
            ->>'id')::UUID;
  IF EXISTS (SELECT 1 FROM bot_channel_keys WHERE channel_id = v_new) THEN
    RAISE EXCEPTION 'FAIL: a private channel made after the grant was covered';
  END IF;
  RAISE NOTICE 'ok  a channel made later is covered, unless it is private';
END $$;

-- Closing a channel takes it out of the grant without cancelling the grant.
-- This is the case a trigger on `bot_channel_keys` got wrong: every deletion
-- looks the same to a row, and only one of them is somebody deciding.
DO $$
BEGIN
  PERFORM set_channel_private('aaaa1111-0000-4000-8000-0000000000c1', true);

  IF EXISTS (SELECT 1 FROM bot_channel_keys
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000c1') THEN
    RAISE EXCEPTION 'FAIL: a closed channel kept its server-wide grant';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM bot_server_grants
                  WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: closing one channel cancelled the whole grant';
  END IF;
  RAISE NOTICE 'ok  closing a channel drops it from the grant, not the grant';
END $$;

-- Revoking one *is* somebody deciding, and it means "not the whole server any
-- more". The channels it already covers keep their rows.
DO $$
DECLARE v_covered INT;
BEGIN
  SELECT count(*) INTO v_covered FROM bot_channel_keys
    JOIN channels c ON c.id = bot_channel_keys.channel_id
   WHERE c.server_id = 'aaaa0000-0000-4000-8000-000000000001';

  PERFORM revoke_bot_channel_key('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                 'aaaa1111-0000-4000-8000-000000000001');

  IF EXISTS (SELECT 1 FROM bot_server_grants
              WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: naming one channel left the grant server-wide';
  END IF;
  IF (SELECT count(*) FROM bot_channel_keys
        JOIN channels c ON c.id = bot_channel_keys.channel_id
       WHERE c.server_id = 'aaaa0000-0000-4000-8000-000000000001')
     <> v_covered - 1 THEN
    RAISE EXCEPTION 'FAIL: downgrading took more than the one channel named';
  END IF;
  RAISE NOTICE 'ok  revoking one channel downgrades rather than cancels';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF grant_bot_server_key('11111111-aaaa-4aaa-8aaa-0000000000b0')->>'reason'
     <> 'forbidden' THEN
    RAISE EXCEPTION 'FAIL: a plain member granted a bot the whole server';
  END IF;
  RAISE NOTICE 'ok  granting the server needs MANAGE_BOTS too';
END $$;

-- ============================================================
-- 16. What a bot may hear (031)
-- ============================================================
-- Voice was the one place BOTS.md's rule was simply false: `get_channel_token`
-- never asked what the caller was, `@everyone` carries CONNECT and SPEAK, and
-- the token said `canSubscribe`. A bot could sit in a call and receive
-- everybody's audio with nothing shown in the room.
--
-- The table below is what the edge function reads to decide. These tests are
-- about who may write it — the mint itself is TypeScript and out of reach from
-- here, which is exactly why the row has to be the thing that is hard to get.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000d1',
   'aaaa0000-0000-4000-8000-000000000001', 'stage', 'voice');

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF grant_bot_voice_listen('11111111-aaaa-4aaa-8aaa-0000000000b0',
                            'aaaa1111-0000-4000-8000-0000000000d1')->>'reason'
     <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an admin could not let a bot listen';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM bot_voice_grants
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d1'
                    AND bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: the grant was not recorded';
  END IF;
  RAISE NOTICE 'ok  an admin can let a bot hear a voice channel';
END $$;

-- The marker every member reads. A grant nobody in the room can see is the one
-- thing this design does not allow (BOTS.md §6, rule 4).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM voice_listeners
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d1'
                    AND bot_name = 'ModBot') THEN
    RAISE EXCEPTION 'FAIL: the channel does not say who is listening';
  END IF;
  RAISE NOTICE 'ok  the channel says which bot can hear it, by name';
END $$;

-- A text channel has no call to hear, and a grant on one would be a row the
-- token mint never reads — a switch that looks like it does something.
DO $$
BEGIN
  IF grant_bot_voice_listen('11111111-aaaa-4aaa-8aaa-0000000000b0',
                            'aaaa1111-0000-4000-8000-000000000001')->>'reason'
     <> 'not_a_voice_channel' THEN
    RAISE EXCEPTION 'FAIL: a text channel accepted a voice grant';
  END IF;
  RAISE NOTICE 'ok  only a voice channel can be listened to';
END $$;

-- Closing a channel re-asks the question. Whoever allowed this was looking at a
-- room the whole server could walk into.
DO $$
BEGIN
  PERFORM set_channel_private('aaaa1111-0000-4000-8000-0000000000d1', true);
  IF EXISTS (SELECT 1 FROM bot_voice_grants
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d1') THEN
    RAISE EXCEPTION 'FAIL: a channel made private kept its listener';
  END IF;
  RAISE NOTICE 'ok  making a channel private takes the listener out of it';
END $$;

-- And a plain member cannot put one back, in a channel they are now in.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF grant_bot_voice_listen('11111111-aaaa-4aaa-8aaa-0000000000b0',
                            'aaaa1111-0000-4000-8000-0000000000d1')->>'reason'
     = 'ok' THEN
    RAISE EXCEPTION 'FAIL: a plain member let a bot into a call';
  END IF;
  RAISE NOTICE 'ok  letting a bot listen needs MANAGE_BOTS';
END $$;

-- Nobody writes the table directly. Every rule above is in the function, and a
-- client that could insert its own row would have none of them applied.
--
-- `SET LOCAL ROLE` and not merely a claim: the checks above run as the owner
-- with a JWT claim set, which is enough for `app.has_perm` and not for a column
-- grant. A test for a grant has to actually be the role. New public tables
-- arrive writable by `authenticated` on Supabase, so this is the assertion that
-- 031's REVOKE was not forgotten.
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  BEGIN
    INSERT INTO bot_voice_grants (channel_id, bot_id)
    VALUES ('aaaa1111-0000-4000-8000-0000000000d1',
            '11111111-aaaa-4aaa-8aaa-0000000000b0');
    RAISE EXCEPTION 'FAIL: a member inserted a voice grant directly';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  the grant table takes no writes from anybody';
END $$;

-- ============================================================
-- 17. The key a bot speaks with (032)
-- ============================================================
-- End-to-end encrypted calls took away the mechanism 031 had just built: a bot
-- has to encrypt to be audible, and with one key per room the key that encrypts
-- also decrypts. The fix is two keys — members use the channel key, a bot uses
-- HMAC(channelKey, 'voicebot:v1:<botId>') — and this table is where the second
-- one is put, sealed by a member.
--
-- The bytes are opaque here. What the database decides is *who may write one*
-- and *which of the two kinds it claims to be*.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000e1',
   'aaaa0000-0000-4000-8000-000000000001', 'booth', 'voice');

-- Version 1 of the room's key, held by alice and bob: a bot's key is sealed at
-- the version the room is on, by somebody who holds it (061).
INSERT INTO channel_keyring
  (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
VALUES ('aaaa1111-0000-4000-8000-0000000000e1', 1,
        '11111111-aaaa-4aaa-8aaa-000000000001',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'eph', 'ct', 'n'),
       ('aaaa1111-0000-4000-8000-0000000000e1', 1,
        '11111111-aaaa-4aaa-8aaa-000000000002',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'eph', 'ct', 'n');

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

-- A plain member seals the publish key. No grant needed and none consulted:
-- speaking was never the half that had to be allowed.
DO $$
BEGIN
  INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key,
                              wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES ('aaaa1111-0000-4000-8000-0000000000e1',
          '11111111-aaaa-4aaa-8aaa-0000000000b0', 1, false,
          '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');
  RAISE NOTICE 'ok  any member can seal a bot the key it speaks with';
END $$;

-- Only at the version the room is on. The bot takes its newest row, so a row
-- sealed ahead of the room, with anything in it, is the one it would speak
-- with, and nobody in the call could hear it from then on.
DO $$
BEGIN
  BEGIN
    INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key,
                                wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES ('aaaa1111-0000-4000-8000-0000000000e1',
            '11111111-aaaa-4aaa-8aaa-0000000000b0', 99, false,
            '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'junk', 'n');
    RAISE EXCEPTION 'FAIL: a member sealed a bot a key ahead of the room (061)';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a bot''s key is sealed only at the room''s version (061)';
END $$;

-- And only by somebody who holds that version. Carol can see the room but was
-- never sealed its key, so whatever she wrote could not be the bot's key.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF NOT app.can_see_channel('aaaa1111-0000-4000-8000-0000000000e1') THEN
    RAISE EXCEPTION 'FAIL: fixture: carol cannot see the booth, so this proves nothing';
  END IF;
  BEGIN
    INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key,
                                wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES ('aaaa1111-0000-4000-8000-0000000000e1',
            '11111111-aaaa-4aaa-8aaa-0000000000b0', 1, false,
            '11111111-aaaa-4aaa-8aaa-000000000003', 'eph', 'junk', 'n');
    RAISE EXCEPTION 'FAIL: a member without the room''s key sealed a bot one (061)';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  and only by somebody who holds that version (061)';
END $$;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

-- But not the channel key. Claiming to hand over the real thing is the one
-- claim the server can check, and it checks it against the grant.
DO $$
BEGIN
  BEGIN
    INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key,
                                wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES ('aaaa1111-0000-4000-8000-0000000000e1',
            '11111111-aaaa-4aaa-8aaa-0000000000b0', 1, true,
            '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');
    RAISE EXCEPTION 'FAIL: a member handed a bot the channel key with no grant';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  the channel key needs a listening grant to be sealed';
END $$;

RESET ROLE;

-- Granting drops what was sealed before it. Otherwise the bot keeps encrypting
-- with a key nobody looks for and stays inaudible after being promoted.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM grant_bot_voice_listen('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                 'aaaa1111-0000-4000-8000-0000000000e1');
  IF EXISTS (SELECT 1 FROM bot_voice_keys
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000e1') THEN
    RAISE EXCEPTION 'FAIL: granting left the old publish key in place';
  END IF;
  RAISE NOTICE 'ok  changing a grant clears the key sealed under the old one';
END $$;

-- And now the channel key is allowed, because the grant says so.
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key,
                              wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES ('aaaa1111-0000-4000-8000-0000000000e1',
          '11111111-aaaa-4aaa-8aaa-0000000000b0', 1, true,
          '11111111-aaaa-4aaa-8aaa-000000000001', 'eph', 'ct', 'n');
  RAISE NOTICE 'ok  a granted bot may be sealed the channel key itself';
END $$;

RESET ROLE;

-- A bot writes nothing here. It has no channel key to derive from, so a row
-- from a bot is either nonsense or one bot handing another something it was
-- never given.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000b0","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  BEGIN
    INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key,
                                wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES ('aaaa1111-0000-4000-8000-0000000000e1',
            '11111111-aaaa-4aaa-8aaa-0000000000b0', 1, false,
            '11111111-aaaa-4aaa-8aaa-0000000000b0', 'eph', 'ct', 'n');
    RAISE EXCEPTION 'FAIL: a bot sealed itself a voice key';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a bot cannot write its own key material';
END $$;

-- It can read the one sealed for it, which is the whole point of the table.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM bot_voice_keys
                  WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a bot cannot read the key sealed to it';
  END IF;
  RAISE NOTICE 'ok  and can read the one a member sealed for it';
END $$;

-- ============================================================
-- 18. Who a message can reach (034, asked through 039)
-- ============================================================
-- The question the composer asks so its `@` and `/` menus stop offering names
-- the trigger will strip. Three things have to hold or it is worse than the
-- roster it replaced: it resolves roles, it excludes outsiders, and an outsider
-- asking gets nothing rather than a membership list.
--
-- 034 answered it as a whole set (`channel_audience`); 039 answers it as a
-- filter on `list_members`, which is the same predicate asked a page at a time.
-- The cases below are 034's, moved onto the call that replaced it — the
-- coverage is about the rule, not about which function carries it.

RESET ROLE;

INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-0000000000a1');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key)
VALUES ('11111111-aaaa-4aaa-8aaa-0000000000a1',
        'aaaa0000-0000-4000-8000-000000000001',
        'dana', 'Dana', 'pk-dana', 'sid-dana', 'chat-dana');

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

-- Bob's room. Carol is in it by name; alice will get in by role; dana never
-- does; the bot is eligible, because it can hold a key.
DO $$
DECLARE v_role UUID;
BEGIN
  PERFORM set_config('rift_test.channel_id', 'aaaa1111-0000-4000-8000-0000000000a0', true);
  INSERT INTO channels (server_id, name, channel_type, is_private)
  VALUES ('aaaa0000-0000-4000-8000-000000000001', 'audience', 'text', true);
  PERFORM set_config('rift_test.channel_id', '', true);
  PERFORM set_channel_members('aaaa1111-0000-4000-8000-0000000000a0',
    ARRAY['11111111-aaaa-4aaa-8aaa-000000000002',
          '11111111-aaaa-4aaa-8aaa-000000000003',
          '11111111-aaaa-4aaa-8aaa-0000000000b0']::UUID[]);

  SELECT id INTO v_role FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Admin';
  PERFORM set_channel_role_access('aaaa1111-0000-4000-8000-0000000000a0',
                                  v_role, true);
END $$;

DO $$
DECLARE v_seen UUID[];
BEGIN
  SELECT array_agg(id ORDER BY id) INTO v_seen
    FROM list_members(p_channel => 'aaaa1111-0000-4000-8000-0000000000a0',
                      p_limit => 100);

  IF NOT ('11111111-aaaa-4aaa-8aaa-000000000003' = ANY(v_seen)) THEN
    RAISE EXCEPTION 'FAIL: somebody seated by name is not in the audience';
  END IF;
  -- The one a client could not work out for itself without re-implementing
  -- `in_channel`: alice is nowhere in `channel_members`.
  IF NOT ('11111111-aaaa-4aaa-8aaa-000000000001' = ANY(v_seen)) THEN
    RAISE EXCEPTION 'FAIL: a role grant did not resolve into the audience';
  END IF;
  IF '11111111-aaaa-4aaa-8aaa-0000000000a1' = ANY(v_seen) THEN
    RAISE EXCEPTION 'FAIL: somebody outside the room is in its audience';
  END IF;
  -- Not the bot: `set_channel_members` refuses to seat one by name, so it was
  -- never in. This is also the answer to who a `/` command reaches here —
  -- `messages_select` asks `can_see_channel` before it asks `to_bot`, so a
  -- command to a bot outside the room is a plaintext row nobody collects.
  IF '11111111-aaaa-4aaa-8aaa-0000000000b0' = ANY(v_seen) THEN
    RAISE EXCEPTION 'FAIL: a bot was seated in a private channel';
  END IF;
  RAISE NOTICE 'ok  the audience is everybody in the room, by name or by role';
END $$;

-- A role is the bot's one door, and it is a real one: the composer's `/` menu
-- reads this list, so a bot let in this way is offered and a bot outside is
-- not. Without it the command goes out in the clear addressed to somebody
-- `messages_select` will never hand it to.
RESET ROLE;
INSERT INTO member_roles (user_id, role_id)
SELECT '11111111-aaaa-4aaa-8aaa-0000000000b0', id FROM roles
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Admin'
ON CONFLICT DO NOTHING;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF NOT EXISTS (
       SELECT 1 FROM list_members(
                       p_channel => 'aaaa1111-0000-4000-8000-0000000000a0',
                       p_bots => true, p_limit => 100)
        WHERE id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a role did not let a bot into a private channel';
  END IF;
  -- And that is not a formality: it is exactly what `messages_select` asks
  -- before it asks `to_bot`, so this bot can now be sent a `/` command here.
  IF NOT EXISTS (SELECT 1 FROM channel_members
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000a0'
                    AND user_id = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: the room emptied out from under this test';
  END IF;
  RAISE NOTICE 'ok  and a role is the one way a bot gets into one';
END $$;

RESET ROLE;
DELETE FROM member_roles
 WHERE user_id = '11111111-aaaa-4aaa-8aaa-0000000000b0'
   AND role_id = (SELECT id FROM roles
                   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
                     AND name = 'Admin');
SET LOCAL ROLE authenticated;

-- The same question a banned member's presence answers differently. A ban is
-- exactly where "still in the list" and "may still read" come apart, and the
-- menu must not offer somebody whose mention the trigger will drop. Carol
-- stays seated throughout — that is the point.
RESET ROLE;
UPDATE users SET is_banned = true WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003';
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM channel_members
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000a0'
                    AND user_id = '11111111-aaaa-4aaa-8aaa-000000000003') THEN
    RAISE EXCEPTION 'FAIL: the ban removed her seat, so this proves nothing';
  END IF;
  IF EXISTS (
       SELECT 1 FROM list_members(
                       p_channel => 'aaaa1111-0000-4000-8000-0000000000a0',
                       p_limit => 100)
        WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003') THEN
    RAISE EXCEPTION 'FAIL: a banned member is still in the audience';
  END IF;
  RAISE NOTICE 'ok  a ban takes somebody out of it without taking their seat';
END $$;

RESET ROLE;
UPDATE users SET is_banned = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003';
SET LOCAL ROLE authenticated;

-- And the denial that makes the rest safe to expose: asking about a room you
-- are not in tells you nothing, rather than telling you who is in it.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000a1","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM list_members(
                      p_channel => 'aaaa1111-0000-4000-8000-0000000000a0',
                      p_limit => 100)) THEN
    RAISE EXCEPTION 'FAIL: an outsider read a private channel''s audience';
  END IF;
  RAISE NOTICE 'ok  an outsider asking gets an empty answer, not a roster';
END $$;

-- The set itself, which the answers above are now made of.
--
-- `app.channel_audience` is what a private channel's membership costs when it
-- is gathered once instead of asked per member, and it carries the whole
-- distinction the callers rely on: NULL is "no restriction", an empty array is
-- "nobody". Collapse those two and a private channel with no members becomes
-- one everybody can see the roster of.
RESET ROLE;
DO $$
DECLARE v_pub UUID[]; v_priv UUID[]; v_empty UUID[]; v_none UUID[];
BEGIN
  v_pub  := app.channel_audience('aaaa1111-0000-4000-8000-000000000001');
  v_priv := app.channel_audience('aaaa1111-0000-4000-8000-0000000000a0');
  v_none := app.channel_audience(NULL);

  IF v_pub IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a public channel came back with an audience';
  END IF;
  IF v_none IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: no channel came back with an audience';
  END IF;
  IF v_priv IS NULL THEN
    RAISE EXCEPTION 'FAIL: a private channel came back as unrestricted';
  END IF;
  -- Carol is seated by name, alice only by role: the resolution is the part
  -- a caller could not do for itself.
  IF NOT ('11111111-aaaa-4aaa-8aaa-000000000003' = ANY(v_priv))
     OR NOT ('11111111-aaaa-4aaa-8aaa-000000000001' = ANY(v_priv)) THEN
    RAISE EXCEPTION 'FAIL: the audience missed a member or a role grant';
  END IF;
  IF '11111111-aaaa-4aaa-8aaa-0000000000a1' = ANY(v_priv) THEN
    RAISE EXCEPTION 'FAIL: an outsider is in the audience';
  END IF;

  -- The empty case is not reachable and that is the schema's doing, not
  -- luck: `channel_members_reassign` closes a private channel the moment its
  -- last member leaves, so there is no private channel with nobody in it to
  -- ask about. Emptying one here deleted the channel, which is why this
  -- asserts the ceiling rather than the floor — the COALESCE in
  -- `channel_audience` is there so that if that rule ever changes, "nobody"
  -- arrives as an empty array and not as "no restriction".
  v_empty := app.channel_audience('00000000-0000-4000-8000-00000000dead');
  IF v_empty IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a channel that does not exist has an audience';
  END IF;

  RAISE NOTICE 'ok  the audience is a set, and a public channel has none';
END $$;
SET LOCAL ROLE authenticated;

-- ============================================================
-- 18b. A page of a channel
-- ============================================================
-- `channel_messages` is split in two so the index can be used: a definer
-- half that answers in ids and checks only that the channel is open to the
-- caller, and an invoker half that fetches the rows with `messages_select`
-- in force. The split is only safe if the second half really is still
-- deciding, so that is what these check — including the case the first half
-- deliberately does not filter.

-- Written as the superuser with bob's claim set, the way the fixtures at the
-- top of this file are: `attest_message` still stamps the sender, and an
-- ephemeral row is one only a bot may insert under the policy.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (9210, 'aaaa1111-0000-4000-8000-000000000001', 'page-one',   'n', 's', 1),
  (9211, 'aaaa1111-0000-4000-8000-000000000001', 'page-two',   'n', 's', 1),
  (9212, 'aaaa1111-0000-4000-8000-000000000001', 'page-three', 'n', 's', 1);
-- Alice's, and only carol may see it — so bob, who reads below, is neither
-- its sender nor its recipient. The id half returns this id to anybody in
-- the channel; the policy is what stops the row coming back.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version,
                      ephemeral_for)
  VALUES (9213, 'aaaa1111-0000-4000-8000-000000000001', 'just-for-carol',
          'n', 's', 1, '11111111-aaaa-4aaa-8aaa-000000000003');
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

SET LOCAL ROLE authenticated;

DO $$
DECLARE v_ids BIGINT[];
BEGIN
  -- Newest first, and it really is the newest: other sections of this file
  -- write to this channel too, and the sequence was pushed past the
  -- hand-numbered fixtures at the top, so this asks what the channel's own
  -- newest is rather than assuming it is one of these three.
  SELECT array_agg(id) INTO v_ids
    FROM channel_messages('aaaa1111-0000-4000-8000-000000000001', p_limit => 4);
  IF v_ids IS NULL OR cardinality(v_ids) = 0 THEN
    RAISE EXCEPTION 'FAIL: the newest page was empty';
  END IF;
  IF v_ids[1] <> (SELECT max(m.id) FROM messages m
                   WHERE m.channel_id = 'aaaa1111-0000-4000-8000-000000000001'
                     AND m.ephemeral_for IS NULL) THEN
    RAISE EXCEPTION 'FAIL: the newest page did not start at the newest message';
  END IF;
  IF cardinality(v_ids) > 1 AND v_ids[1] < v_ids[2] THEN
    RAISE EXCEPTION 'FAIL: the newest page came back oldest first';
  END IF;

  -- Paging: everything before 9212, and 9212 itself is not in it.
  SELECT array_agg(id) INTO v_ids
    FROM channel_messages('aaaa1111-0000-4000-8000-000000000001', p_before => 9212);
  IF 9212 = ANY(v_ids) THEN
    RAISE EXCEPTION 'FAIL: p_before returned the row it was told to stop at';
  END IF;
  IF NOT (9211 = ANY(v_ids)) THEN
    RAISE EXCEPTION 'FAIL: p_before skipped the row before it';
  END IF;

  -- Catching up: only what arrived after, oldest first, because that is the
  -- order a client appends in.
  SELECT array_agg(id ORDER BY id) INTO v_ids
    FROM channel_messages('aaaa1111-0000-4000-8000-000000000001', p_after => 9210);
  IF 9210 = ANY(v_ids) OR NOT (9211 = ANY(v_ids)) THEN
    RAISE EXCEPTION 'FAIL: p_after returned the wrong side of the cursor';
  END IF;
  IF (SELECT id FROM channel_messages('aaaa1111-0000-4000-8000-000000000001',
                                      p_after => 9210) LIMIT 1) <> 9211 THEN
    RAISE EXCEPTION 'FAIL: catching up came back newest first';
  END IF;

  RAISE NOTICE 'ok  a page of a channel, in both directions';
END $$;

-- The one the split exists to get right: bob is in the channel, and 9213 is
-- an ephemeral message for somebody else. Since 087 the id half leaves it
-- out too, so a page is not spent on it, but `messages_select` still
-- decides on its own: read directly, the row is not there either.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM channel_messages(
                         'aaaa1111-0000-4000-8000-000000000001', p_limit => 50)
              WHERE id = 9213) THEN
    RAISE EXCEPTION 'FAIL: an ephemeral message for somebody else came back';
  END IF;
  IF 9213 = ANY(ARRAY(SELECT app.channel_page_ids(
            'aaaa1111-0000-4000-8000-000000000001', NULL, NULL, 50))) THEN
    RAISE EXCEPTION 'FAIL: the id half spent a page on a row its reader cannot see';
  END IF;
  IF EXISTS (SELECT 1 FROM messages WHERE id = 9213) THEN
    RAISE EXCEPTION 'FAIL: messages_select showed an ephemeral message for somebody else';
  END IF;
  RAISE NOTICE 'ok  the policy still decides, one row at a time';
END $$;

-- And its own gate: a channel you cannot open answers with nothing, in
-- either half. Dana is in the server and outside the private room.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000a1","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM channel_messages(
                         'aaaa1111-0000-4000-8000-0000000000a0', p_limit => 50)) THEN
    RAISE EXCEPTION 'FAIL: an outsider read a private channel''s page';
  END IF;
  IF EXISTS (SELECT 1 FROM app.channel_page_ids(
                         'aaaa1111-0000-4000-8000-0000000000a0', NULL, NULL, 50)) THEN
    RAISE EXCEPTION 'FAIL: an outsider read a private channel''s message ids';
  END IF;
  RAISE NOTICE 'ok  a channel you cannot open has no page, and no ids either';
END $$;

RESET ROLE;
DELETE FROM messages WHERE id IN (9210, 9211, 9212, 9213);
SET LOCAL ROLE authenticated;

-- A page holds up to 500, and the row past it that says there is more
-- (091): a device's search index walks whole histories in pages that size.
-- Asking for more is still clamped, for the reason above.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
SELECT 'aaaa1111-0000-4000-8000-000000000001', 'bulk-' || g, 'n', 's', 1
  FROM generate_series(1, 600) g;
INSERT INTO dm_messages (recipient_id, ciphertext, nonce, signature, key_version)
SELECT '11111111-aaaa-4aaa-8aaa-000000000001', 'bulk-dm-' || g, 'n', 's', 1
  FROM generate_series(1, 600) g;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF (SELECT count(*) FROM channel_messages(
        'aaaa1111-0000-4000-8000-000000000001', p_limit => 501)) <> 501 THEN
    RAISE EXCEPTION 'FAIL: a channel page did not hold 500 and the row past it';
  END IF;
  IF (SELECT count(*) FROM channel_messages(
        'aaaa1111-0000-4000-8000-000000000001', p_limit => 5000)) <> 501 THEN
    RAISE EXCEPTION 'FAIL: a channel page was not clamped at 501';
  END IF;
  IF (SELECT count(*) FROM dm_messages_page(
        '11111111-aaaa-4aaa-8aaa-000000000001', p_limit => 501)) <> 501 THEN
    RAISE EXCEPTION 'FAIL: a DM page did not hold 500 and the row past it';
  END IF;
  IF (SELECT count(*) FROM dm_messages_page(
        '11111111-aaaa-4aaa-8aaa-000000000001', p_limit => 5000)) <> 501 THEN
    RAISE EXCEPTION 'FAIL: a DM page was not clamped at 501';
  END IF;
  RAISE NOTICE 'ok  a page holds 500 and the row past it, and no more';
END $$;

RESET ROLE;
DELETE FROM messages WHERE channel_id = 'aaaa1111-0000-4000-8000-000000000001'
                       AND ciphertext LIKE 'bulk-%';
DELETE FROM dm_messages WHERE ciphertext LIKE 'bulk-dm-%';
SET LOCAL ROLE authenticated;

-- ============================================================
-- 18d. What is live in a channel (022)
-- ============================================================
-- The bar above a channel's message box holds its open polls and a bot's live
-- panel, however far back in the chat they were posted. `channel_live_messages`
-- finds them; the policy still decides each row, as it does for a page.

RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version, poll) VALUES
  (9701, 'aaaa1111-0000-4000-8000-000000000001', 'open-poll', 'n', 's', 1,
   jsonb_build_object('options', 2, 'multiple', false,
                      'closes_at', (now() + interval '1 day')::TEXT)),
  (9702, 'aaaa1111-0000-4000-8000-000000000001', 'closed-poll', 'n', 's', 1,
   jsonb_build_object('options', 2, 'multiple', false,
                      'closes_at', (now() + interval '1 day')::TEXT));
-- Closed by hand, as the superuser: a poll cannot be posted already over.
UPDATE messages
   SET poll = jsonb_set(poll, '{closes_at}', to_jsonb((now() - interval '1 hour')::TEXT))
 WHERE id = 9702;

INSERT INTO messages (id, channel_id, ciphertext, key_version, blocks) VALUES
  (9703, 'aaaa1111-0000-4000-8000-000000000001', '', 0,
   '{"v":1,"live":true,"blocks":[{"type":"text","text":"Now playing"}]}'),
  (9704, 'aaaa1111-0000-4000-8000-000000000001', '', 0,
   '{"v":1,"blocks":[{"type":"text","text":"Left the call"}]}'),
  (9705, 'aaaa1111-0000-4000-8000-000000000001', '', 0,
   '{"v":1,"live":"true","blocks":[{"type":"text","text":"not a boolean"}]}');
-- Alice's, so bob is neither its sender nor the one it is for.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, key_version, blocks, ephemeral_for) VALUES
  (9706, 'aaaa1111-0000-4000-8000-000000000001', '', 0,
   '{"v":1,"live":true,"blocks":[{"type":"text","text":"for carol"}]}',
   '11111111-aaaa-4aaa-8aaa-000000000003');
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

SET LOCAL ROLE authenticated;

DO $$
DECLARE v_ids BIGINT[];
BEGIN
  SELECT array_agg(id) INTO v_ids
    FROM channel_live_messages('aaaa1111-0000-4000-8000-000000000001');
  IF v_ids IS NULL OR NOT (9701 = ANY(v_ids) AND 9703 = ANY(v_ids)) THEN
    RAISE EXCEPTION 'FAIL: an open poll or a live panel did not come back: %', v_ids;
  END IF;
  IF 9702 = ANY(v_ids) OR 9704 = ANY(v_ids) OR 9705 = ANY(v_ids) THEN
    RAISE EXCEPTION 'FAIL: a closed poll or a panel that is not live came back: %', v_ids;
  END IF;
  IF v_ids[1] < v_ids[cardinality(v_ids)] THEN
    RAISE EXCEPTION 'FAIL: what is live came back oldest first';
  END IF;
  RAISE NOTICE 'ok  open polls and live panels come back, newest first, and nothing else';

  IF 9706 = ANY(v_ids) THEN
    RAISE EXCEPTION 'FAIL: a live panel shown only to carol came back to bob';
  END IF;
  IF NOT (9706 = ANY(ARRAY(SELECT app.channel_live_ids(
            'aaaa1111-0000-4000-8000-000000000001')))) THEN
    RAISE EXCEPTION 'FAIL: the id half is filtering, so this proves nothing';
  END IF;
  RAISE NOTICE 'ok  the policy still decides each live row';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM channel_live_messages('aaaa1111-0000-4000-8000-000000000001')) THEN
    RAISE EXCEPTION 'FAIL: somebody outside the channel read what is live in it';
  END IF;
  RAISE NOTICE 'ok  outside the channel nothing is live';
END $$;

RESET ROLE;
SET LOCAL ROLE anon;
DO $$
BEGIN
  BEGIN
    PERFORM channel_live_messages('aaaa1111-0000-4000-8000-000000000001');
    RAISE EXCEPTION 'FAIL: anon read what is live in a channel';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  anon cannot ask what is live';
END $$;

RESET ROLE;
DELETE FROM messages WHERE id BETWEEN 9701 AND 9706;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000a1","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

-- ============================================================
-- 19. What a granted bot actually reads (035)
-- ============================================================
-- 017 built the key half of the moderation grant and it was correct. It never
-- let the bot read a message: `messages_select` restricted every bot to what it
-- was addressed and what it wrote, and no later migration touched that. The
-- grant machinery was complete and the feature did nothing.
--
-- These are the tests that would have caught it, and the ones that keep the
-- boundary a number rather than a promise.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000c5',
   'aaaa0000-0000-4000-8000-000000000001', 'watched', 'text');

-- Three versions of history and a plaintext row, then a grant that starts at 3.
INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
VALUES ('aaaa1111-0000-4000-8000-0000000000c5',
        '11111111-aaaa-4aaa-8aaa-000000000002', 'said-before', 'n', 's', 1),
       ('aaaa1111-0000-4000-8000-0000000000c5',
        '11111111-aaaa-4aaa-8aaa-000000000002', 'said-after',  'n', 's', 3),
       ('aaaa1111-0000-4000-8000-0000000000c5',
        '11111111-aaaa-4aaa-8aaa-000000000002', 'in-the-clear', 'n', 's', 0);

-- Somebody else's ephemeral, sent after the grant starts. A grant is permission
-- to read the channel's conversation, not a reply one person was shown.
INSERT INTO messages (channel_id, sender_id, ephemeral_for, ciphertext, nonce, signature, key_version)
VALUES ('aaaa1111-0000-4000-8000-0000000000c5',
        '11111111-aaaa-4aaa-8aaa-000000000003',
        '11111111-aaaa-4aaa-8aaa-000000000002', 'for-bob-alone', 'n', 's', 3);

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000b0","role":"authenticated"}', true); END $$;

-- Before the grant: the state 017 shipped and 035 fixes.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'said-after') THEN
    RAISE EXCEPTION 'FAIL: an ungranted bot read a member''s message';
  END IF;
  RAISE NOTICE 'ok  a bot with no grant reads nothing but its own post';
END $$;

RESET ROLE;
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
VALUES ('aaaa1111-0000-4000-8000-0000000000c5',
        '11111111-aaaa-4aaa-8aaa-0000000000b0',
        '11111111-aaaa-4aaa-8aaa-000000000001', 3);
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'said-after') THEN
    RAISE EXCEPTION 'FAIL: a granted bot still cannot read the channel';
  END IF;
  RAISE NOTICE 'ok  a granted bot reads what was said after the grant';
END $$;

DO $$
BEGIN
  -- The whole point of `from_key_version`, now read on the way out with the
  -- same number `refuse_ineligible_keyring` enforces on the way in.
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'said-before') THEN
    RAISE EXCEPTION 'FAIL: the grant reached back before it was made';
  END IF;
  -- A plaintext row was never sealed under any version, so no grant covers it.
  -- Being strict here is what keeps another bot''s `/ask` out of this one.
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'in-the-clear') THEN
    RAISE EXCEPTION 'FAIL: a granted bot read a key_version 0 row';
  END IF;
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'for-bob-alone') THEN
    RAISE EXCEPTION 'FAIL: a granted bot read somebody else''s ephemeral';
  END IF;
  RAISE NOTICE 'ok  and nothing before it, in the clear, or meant for one person';
END $$;

-- Revoking stops it in the same statement. "It keeps what it already saw" is
-- about what has been unwrapped, not about a database it still gets to query.
RESET ROLE;
DELETE FROM bot_channel_keys
 WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000c5'
   AND bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0';
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'said-after') THEN
    RAISE EXCEPTION 'FAIL: a revoked bot is still reading';
  END IF;
  RAISE NOTICE 'ok  revoking stops the reading, not just the sealing';
END $$;

-- ---------- a private channel ----------
-- Allowed per-channel (BOTS.md §6: it is the *bulk* grant that never covers
-- one), and inert before this: `can_see_channel` asks about membership and
-- `set_channel_members` will not seat a bot, so the grant bought neither the
-- messages nor the bot's own wrapped key.

RESET ROLE;
INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
VALUES ('aaaa1111-0000-4000-8000-0000000000a0',
        '11111111-aaaa-4aaa-8aaa-000000000002', 'behind-a-door', 'n', 's', 4);
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
VALUES ('aaaa1111-0000-4000-8000-0000000000a0',
        '11111111-aaaa-4aaa-8aaa-0000000000b0',
        '11111111-aaaa-4aaa-8aaa-000000000002', 4);
INSERT INTO channel_keyring
  (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
VALUES ('aaaa1111-0000-4000-8000-0000000000a0', 4,
        '11111111-aaaa-4aaa-8aaa-0000000000b0',
        '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'behind-a-door') THEN
    RAISE EXCEPTION 'FAIL: a private-channel grant reads nothing';
  END IF;
  -- Reading a sealed message is no use without the thing that opens it.
  IF NOT EXISTS (SELECT 1 FROM channel_keyring
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000a0'
                    AND user_id = auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: the bot cannot reach its own wrapped key';
  END IF;
  RAISE NOTICE 'ok  a private channel can be granted, key and all';
END $$;

-- And it is a reader, not a member. Reading was the exception being made; the
-- rest of what membership means is not part of it.
DO $$
BEGIN
  IF app.can_see_channel('aaaa1111-0000-4000-8000-0000000000a0') THEN
    RAISE EXCEPTION 'FAIL: a grant made the bot a member of a private channel';
  END IF;
  IF EXISTS (SELECT 1 FROM channels
              WHERE id = 'aaaa1111-0000-4000-8000-0000000000a0') THEN
    RAISE EXCEPTION 'FAIL: a granted bot can see the private channel itself';
  END IF;
  -- The keyring is other people's wrapped keys as well as its own, and that is
  -- a list of who holds a key to this room.
  IF EXISTS (SELECT 1 FROM channel_keyring
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000a0'
                AND user_id <> auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: a granted bot read somebody else''s keyring row';
  END IF;
  RAISE NOTICE 'ok  and a reader is all it is — not the room, not the roster';
END $$;

-- ============================================================
-- 20. Bots are three permissions, not one (036)
-- ============================================================
-- `MANAGE_BOTS` was carrying jobs of very different weight: handing over a
-- channel key, bringing a program into the server, and asking the music bot to
-- play something. The last of those has to be a thing every member can do, and
-- it was sitting behind the first.

DO $$
BEGIN
  IF app.perm('ADD_BOTS') = 0 OR app.perm('SUMMON_BOTS') = 0 THEN
    RAISE EXCEPTION 'FAIL: the new bits are not in perm_bit';
  END IF;
  -- A bit outside `perm_all` is one no role can ever be given: the role editor
  -- masks against it. Forgetting to widen it is the quiet way to ship a
  -- permission that cannot be granted.
  IF (app.perm_all() & app.perm('SUMMON_BOTS')) = 0 THEN
    RAISE EXCEPTION 'FAIL: SUMMON_BOTS is outside perm_all';
  END IF;
  RAISE NOTICE 'ok  the two new bits exist and are grantable';
END $$;

-- Every server gets summoning, including the ones that already existed. A
-- permission nobody holds looks exactly like a feature that is broken.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM roles
              WHERE is_everyone
                AND (permissions & app.perm('SUMMON_BOTS')) = 0) THEN
    RAISE EXCEPTION 'FAIL: an @everyone role did not get SUMMON_BOTS';
  END IF;
  RAISE NOTICE 'ok  summoning is on by default, on old servers too';
END $$;

-- ...and adding one is not. This is the half that is a real change: creating a
-- bot invite used to need nothing but CREATE_INVITE, the same bit as inviting
-- a friend.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM roles
              WHERE is_everyone
                AND (permissions & app.perm('ADD_BOTS')) <> 0) THEN
    RAISE EXCEPTION 'FAIL: ADD_BOTS was handed to everybody';
  END IF;
  RAISE NOTICE 'ok  and adding a bot is not';
END $$;

-- Somebody who may invite and holds nothing else, which is exactly the member
-- this bit was split out for — since 016 that is anybody holding no role at
-- all, because the baseline carries CREATE_INVITE. Carol will not do: she is
-- a Moderator by now, and Moderator is one of the roles that hold `ADD_BOTS`.
-- This member was inserted by hand above, so their cache is recomputed the way
-- registration would have.
RESET ROLE;
SELECT app.sync_permission_cache('11111111-aaaa-4aaa-8aaa-0000000000a1');
SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000a1","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- Or the denial below proves nothing: a member who cannot invite at all is
  -- refused one clause earlier.
  IF NOT app.has_perm('CREATE_INVITE') THEN
    RAISE EXCEPTION 'FAIL: this subject cannot invite anybody, so the test is empty';
  END IF;
  IF app.has_perm('ADD_BOTS') THEN
    RAISE EXCEPTION 'FAIL: a plain inviter already holds ADD_BOTS';
  END IF;
END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO invites (server_id, created_by, is_bot)
    VALUES ('aaaa0000-0000-4000-8000-000000000001',
            '11111111-aaaa-4aaa-8aaa-0000000000a1', true);
    RAISE EXCEPTION 'FAIL: a plain inviter made a bot invite';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;

  -- The same person, the same permission, inviting a person: unchanged.
  INSERT INTO invites (server_id, created_by, is_bot)
  VALUES ('aaaa0000-0000-4000-8000-000000000001',
          '11111111-aaaa-4aaa-8aaa-0000000000a1', false);
  RAISE NOTICE 'ok  inviting a person is untouched, inviting a bot is not';
END $$;

-- An admin is covered without a backfill, because `has_perm` reads
-- ADMINISTRATOR as every bit. Worth asserting: the alternative is a migration
-- that has to remember every role it should have widened.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT app.has_perm('ADD_BOTS') THEN
    RAISE EXCEPTION 'FAIL: an administrator cannot add a bot';
  END IF;
  INSERT INTO invites (server_id, created_by, is_bot)
  VALUES ('aaaa0000-0000-4000-8000-000000000001',
          '11111111-aaaa-4aaa-8aaa-000000000001', true);
  RAISE NOTICE 'ok  an administrator needs no backfill to hold a new bit';
END $$;

-- The code is the secret that lets somebody in, and `uses` is the count that
-- makes a one-use link one use. The server draws the first and keeps the
-- second; a creator who could write them could mint "aaaa", or a one-use link
-- that starts at -1000.
DO $$
BEGIN
  BEGIN
    INSERT INTO invites (server_id, created_by, code)
    VALUES ('aaaa0000-0000-4000-8000-000000000001',
            '11111111-aaaa-4aaa-8aaa-000000000001', 'aaaa');
    RAISE EXCEPTION 'FAIL: an invite''s creator chose its code';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO invites (server_id, created_by, max_uses, uses)
    VALUES ('aaaa0000-0000-4000-8000-000000000001',
            '11111111-aaaa-4aaa-8aaa-000000000001', 1, -1000);
    RAISE EXCEPTION 'FAIL: an invite''s creator set how often it had been used';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  an invite''s code and use count are the server''s';
END $$;

-- ============================================================
-- 21. Summoning a bot into a call (037)
-- ============================================================
-- The thing people most want a bot for, and it did not work in a private voice
-- channel at all: `channel_visible_to` said no, so there was no token, and
-- `bot_voice_key_candidates` said no, so there was nothing to speak with.
--
-- What makes a default permission safe here is what a summon *is not*. It is
-- not membership and it is not listening.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('aaaa1111-0000-4000-8000-0000000000d7',
   'aaaa0000-0000-4000-8000-000000000001', 'green-room', 'voice', true);
INSERT INTO channel_members (channel_id, user_id)
VALUES ('aaaa1111-0000-4000-8000-0000000000d7',
        '11111111-aaaa-4aaa-8aaa-000000000002');
INSERT INTO channel_keyring
  (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
VALUES ('aaaa1111-0000-4000-8000-0000000000d7', 1,
        '11111111-aaaa-4aaa-8aaa-000000000002',
        '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_result JSONB;
BEGIN
  -- Before: the bot cannot get a token for a room it is not in.
  IF channel_joinable_by('aaaa1111-0000-4000-8000-0000000000d7',
                         '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a bot could join a private call unasked';
  END IF;

  v_result := summon_bot_to_voice('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                  'aaaa1111-0000-4000-8000-0000000000d7');
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a member in the room could not summon: %', v_result;
  END IF;

  IF NOT channel_joinable_by('aaaa1111-0000-4000-8000-0000000000d7',
                             '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: the summon did not open the token gate';
  END IF;
  RAISE NOTICE 'ok  a member can call a bot into a private call';
END $$;

-- The half that makes `SUMMON_BOTS` safe on `@everyone`: in the room, not of
-- it. Every other caller asks `sees_channel` and still gets no.
DO $$
BEGIN
  IF channel_visible_to('aaaa1111-0000-4000-8000-0000000000d7',
                        '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a summon made the bot a member of the channel';
  END IF;
  IF app.channel_eligible('aaaa1111-0000-4000-8000-0000000000d7',
                          '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a summon made the bot eligible for the channel key';
  END IF;
  RAISE NOTICE 'ok  and that is all it does — no membership, no channel key';
END $$;

-- A summon is what puts a bot on the sealing list now, in a public channel as
-- well as a private one. Members' clients stop sealing for bots that never join.
-- Read as the owner: the view is service-role only, like the other four
-- answers 021 computes for the edge functions.
RESET ROLE;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM bot_voice_key_candidates
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d7'
                    AND bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a summoned bot is not on the sealing list';
  END IF;
  -- It publishes; it does not hear. `may_listen` is the separate admin grant.
  IF (SELECT may_listen FROM bot_voice_key_candidates
       WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d7'
         AND bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: summoning granted listening';
  END IF;
  RAISE NOTICE 'ok  it gets a key to speak with, and no permission to hear';
END $$;

SET LOCAL ROLE authenticated;

-- The bot learns where it has been asked to go by reading its own row. It
-- cannot see the channel, so this is the only way it could.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000b0","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM bot_voice_summons
                  WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a bot cannot see that it was summoned';
  END IF;
  RAISE NOTICE 'ok  and the bot can read the summons addressed to it';
END $$;

-- Dismissing takes the media key with it. Without that a dismissed bot keeps
-- something usable and only the token stands between it and the room.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key,
                              wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES ('aaaa1111-0000-4000-8000-0000000000d7',
          '11111111-aaaa-4aaa-8aaa-0000000000b0', 1, false,
          '11111111-aaaa-4aaa-8aaa-000000000002', 'eph', 'ct', 'n');

  PERFORM dismiss_bot_from_voice('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                 'aaaa1111-0000-4000-8000-0000000000d7');

  IF channel_joinable_by('aaaa1111-0000-4000-8000-0000000000d7',
                         '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a dismissed bot can still take a token';
  END IF;
  IF EXISTS (SELECT 1 FROM bot_voice_keys
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d7'
                AND bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: dismissing left the media key behind';
  END IF;
  RAISE NOTICE 'ok  dismissing takes the key with it, not just the welcome';
END $$;

-- The permission, and the one shape of channel this is not for.
DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := summon_bot_to_voice('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                  'aaaa1111-0000-4000-8000-000000000001');
  IF v_result->>'reason' <> 'not_a_voice_channel' THEN
    RAISE EXCEPTION 'FAIL: a bot was summoned into a text channel: %', v_result;
  END IF;
  RAISE NOTICE 'ok  there is nothing to summon a bot into but a call';
END $$;

RESET ROLE;
UPDATE roles SET permissions = permissions & ~app.perm('SUMMON_BOTS')
 WHERE is_everyone AND server_id = 'aaaa0000-0000-4000-8000-000000000001';
SET LOCAL ROLE authenticated;

DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := summon_bot_to_voice('11111111-aaaa-4aaa-8aaa-0000000000b0',
                                  'aaaa1111-0000-4000-8000-0000000000d7');
  IF v_result->>'reason' <> 'forbidden' THEN
    RAISE EXCEPTION 'FAIL: summoning ignored the permission: %', v_result;
  END IF;
  RAISE NOTICE 'ok  and an admin who takes the bit away is obeyed';
END $$;

-- ============================================================
-- 22. A summon outliving its reason (038)
-- ============================================================
-- 037 gave a summon two ways to end and both were somebody deciding. Nothing
-- ended one because the reason for it had gone.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000e8',
   'aaaa0000-0000-4000-8000-000000000001', 'open-booth', 'voice');

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM summon_bot_to_voice('11111111-aaaa-4aaa-8aaa-0000000000b0',
                              'aaaa1111-0000-4000-8000-0000000000e8');
  IF NOT channel_joinable_by('aaaa1111-0000-4000-8000-0000000000e8',
                             '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: the summon did not take, so this proves nothing';
  END IF;
END $$;

-- Closing the channel. 031 already drops a listening grant here; a summon is
-- the same shape and was left out, so a bot called into a public call could
-- still take a token for it afterwards — `channel_joinable_by` reads the summon
-- and never asks about privacy.
DO $$
BEGIN
  PERFORM set_channel_private('aaaa1111-0000-4000-8000-0000000000e8', true);

  IF EXISTS (SELECT 1 FROM bot_voice_summons
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000e8') THEN
    RAISE EXCEPTION 'FAIL: closing a channel left its summons behind';
  END IF;
  IF channel_joinable_by('aaaa1111-0000-4000-8000-0000000000e8',
                         '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a bot can still walk into a channel that closed';
  END IF;
  RAISE NOTICE 'ok  closing a channel takes its summons with it';
END $$;

-- And an hour of nobody using one. A summon is a request to come and play
-- *now*; one that has sat unanswered has been answered by events.
RESET ROLE;

INSERT INTO bot_voice_summons (channel_id, bot_id, summoned_by, summoned_at)
VALUES ('aaaa1111-0000-4000-8000-0000000000d7',
        '11111111-aaaa-4aaa-8aaa-0000000000b0',
        '11111111-aaaa-4aaa-8aaa-000000000002', now() - interval '2 hours'),
       ('aaaa1111-0000-4000-8000-0000000000d7',
        '11111111-aaaa-4aaa-8aaa-0000000000a1',
        '11111111-aaaa-4aaa-8aaa-000000000002', now())
ON CONFLICT DO NOTHING;

DO $$
BEGIN
  PERFORM app.expire_bot_voice_summons();

  IF EXISTS (SELECT 1 FROM bot_voice_summons
              WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0'
                AND channel_id = 'aaaa1111-0000-4000-8000-0000000000d7') THEN
    RAISE EXCEPTION 'FAIL: a two-hour-old summon survived the sweep';
  END IF;
  -- And the fresh one is untouched, or the sweep is just a delete.
  IF NOT EXISTS (SELECT 1 FROM bot_voice_summons
                  WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000a1'
                    AND channel_id = 'aaaa1111-0000-4000-8000-0000000000d7') THEN
    RAISE EXCEPTION 'FAIL: the sweep took a summon somebody had just made';
  END IF;
  RAISE NOTICE 'ok  and so does an hour of nobody answering one';
END $$;

-- The view a client draws them from, so a summon whose bot never turned up is
-- visible and therefore dismissable. `security_invoker`, so the row policy is
-- what decides — the room, or the bot itself.
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM voice_summons
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d7'
                    AND bot_name IS NOT NULL) THEN
    RAISE EXCEPTION 'FAIL: a member in the room cannot see what was summoned';
  END IF;
  RAISE NOTICE 'ok  and the room can see what has been called in, by name';
END $$;

-- Somebody outside the room sees nothing, which is the same answer
-- `bot_voice_summons_select` gives about the table.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000a1","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM voice_summons
              WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000d7'
                AND bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: an outsider read a private channel''s summons';
  END IF;
  RAISE NOTICE 'ok  and somebody outside it sees nothing, view or table';
END $$;

-- ============================================================
-- 23. The roster, a page at a time (039)
-- ============================================================
-- Every client read of `users` was unbounded, and PostgREST is capped at 1000
-- rows. So the failure was not an error — it was a member who quietly did not
-- exist, in the sidebar, in the `@` menu and in mention resolution alike. What
-- replaces it has to be bounded by construction, or the ceiling comes back the
-- first time somebody adds a caller.

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

-- No caller can ask for the whole table, however it asks.
DO $$
BEGIN
  IF app.member_limit(100000) <> app.member_page_max() THEN
    RAISE EXCEPTION 'FAIL: a caller asking for everything got it';
  END IF;
  IF app.member_limit(NULL) <> 50 OR app.member_limit(0) <> 1 THEN
    RAISE EXCEPTION 'FAIL: the limit clamp has a hole at the bottom';
  END IF;
  -- Clamped, not refused: an over-eager client has a bug, and answering it with
  -- an error turns that bug into an empty sidebar.
  IF (SELECT count(*) FROM list_members(p_limit => 100000)) = 0 THEN
    RAISE EXCEPTION 'FAIL: an over-large page was refused rather than clamped';
  END IF;
  RAISE NOTICE 'ok  no query can ask for more than a page';
END $$;

-- Keyset paging: hand back the last row you were given and you get the next
-- ones. OFFSET would have been simpler and wrong — the sidebar pages while
-- people are joining and renaming themselves, and a shifting sort under an
-- OFFSET skips and repeats rows at every page boundary.
DO $$
DECLARE
  v_whole TEXT[];
  v_paged TEXT[] := ARRAY[]::TEXT[];
  v_name  TEXT;
  v_id    UUID;
BEGIN
  SELECT array_agg(display_name ORDER BY lower(display_name), id)
    INTO v_whole FROM list_members(p_bots => false);

  -- Walked one row at a time, which is the worst case for a seam: every page
  -- boundary is a chance to skip somebody or hand them over twice.
  LOOP
    SELECT display_name, id INTO v_name, v_id
      FROM list_members(p_bots => false, p_after_name => v_name,
                        p_after_id => v_id, p_limit => 1);
    EXIT WHEN v_name IS NULL;
    v_paged := v_paged || v_name;
  END LOOP;

  IF v_paged <> v_whole THEN
    RAISE EXCEPTION 'FAIL: paging lost or repeated a row: % vs %', v_paged, v_whole;
  END IF;
  IF v_whole[1] <> 'Alice' THEN
    RAISE EXCEPTION 'FAIL: the roster is not alphabetical: %', v_whole;
  END IF;
  RAISE NOTICE 'ok  the roster pages alphabetically without skipping a row';
END $$;

-- Bots are listed apart from people everywhere in the UI (BOTS.md §9), so the
-- split is in the query rather than in each caller that has to remember it.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM list_members(p_bots => false) WHERE is_bot) THEN
    RAISE EXCEPTION 'FAIL: a bot came back among the people';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM list_members(p_bots => true)
                  WHERE username = 'modbot') THEN
    RAISE EXCEPTION 'FAIL: asking for bots did not return one';
  END IF;
  RAISE NOTICE 'ok  and bots and people are asked for separately';
END $$;

-- A banned member is not in the room. Excluded by default rather than by each
-- caller remembering to filter, because the one surface that wants them — the
-- moderation modal, to lift the ban — is the exception and says so.
RESET ROLE;
UPDATE users SET is_banned = true
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003';
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM list_members() WHERE username = 'carol') THEN
    RAISE EXCEPTION 'FAIL: a banned member is still on the roster';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM list_members(p_banned => NULL)
                  WHERE username = 'carol') THEN
    RAISE EXCEPTION 'FAIL: moderation cannot reach a banned member to unban them';
  END IF;
  -- And the count agrees with the list, or a header says "Offline — 4" over
  -- three rows and never stops saying it.
  IF (member_counts()->>'people')::INT
       <> (SELECT count(*) FROM list_members(p_bots => false)) THEN
    RAISE EXCEPTION 'FAIL: the count and the list disagree about who is here';
  END IF;
  RAISE NOTICE 'ok  a banned member is off the roster, and the count agrees';
END $$;

RESET ROLE;
UPDATE users SET is_banned = false
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003';
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

-- Search ranks a prefix above a substring, and squashes spaces out of the
-- display name so `animb` finds "Anim Bot" — a mention token cannot contain a
-- space, so somebody typing a two-word name has no other way to reach them.
-- The client keeps the same rule for rows it already holds; if the two orders
-- disagreed the list would reshuffle as the server's answer landed.
DO $$
DECLARE v_names TEXT[];
BEGIN
  SELECT array_agg(display_name) INTO v_names FROM search_members('a');
  IF v_names[1] <> 'Alice' THEN
    RAISE EXCEPTION 'FAIL: a prefix match did not come first: %', v_names;
  END IF;
  -- What a name only contains is looked for from the third letter (075).
  SELECT array_agg(display_name) INTO v_names FROM search_members('ana');
  IF NOT 'Dana' = ANY(v_names) THEN
    RAISE EXCEPTION 'FAIL: a substring match was dropped: %', v_names;
  END IF;
  -- An empty query is a browse, which is what lets a field open on focus
  -- without a second round trip.
  IF (SELECT count(*) FROM search_members(NULL)) = 0 THEN
    RAISE EXCEPTION 'FAIL: an empty query answered with nothing to browse';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM search_members('modb') WHERE username = 'modbot') THEN
    RAISE EXCEPTION 'FAIL: search cannot find a bot by the start of its name';
  END IF;
  RAISE NOTICE 'ok  search puts a prefix match first and still finds the rest';
END $$;

-- Resolving what the caller already holds — ids from presence and from message
-- senders, names from the `@`s somebody just typed. These are the reads that
-- used to be answered out of the in-memory roster, which is the thing being
-- removed; without them, dropping the whole-table read would just move the bug.
DO $$
DECLARE v_count INT;
BEGIN
  SELECT count(*) INTO v_count FROM members_by_ids(ARRAY[
    '11111111-aaaa-4aaa-8aaa-000000000001'::UUID,
    '11111111-aaaa-4aaa-8aaa-000000000002'::UUID]);
  IF v_count <> 2 THEN
    RAISE EXCEPTION 'FAIL: two ids resolved to % members', v_count;
  END IF;
  -- Another server's member is not mine to resolve, whatever id I present.
  IF EXISTS (SELECT 1 FROM members_by_ids(ARRAY[
       '22222222-bbbb-4bbb-8bbb-000000000001'::UUID])) THEN
    RAISE EXCEPTION 'FAIL: an id from another server resolved';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM members_by_usernames(ARRAY['ALICE'])) THEN
    RAISE EXCEPTION 'FAIL: username resolution is case-sensitive';
  END IF;
  IF EXISTS (SELECT 1 FROM members_by_usernames(ARRAY['mallory'])) THEN
    RAISE EXCEPTION 'FAIL: a name on another server resolved';
  END IF;
  RAISE NOTICE 'ok  ids and @names resolve without holding the roster';
END $$;

-- Scoped to a channel, this answers what `channel_audience` answered as a whole
-- set: who a message here can actually reach. Asked per query it costs one
-- predicate instead of downloading a private channel's membership.
--
-- `green-room` is private and bob is the only member seated in it.
DO $$
DECLARE v_names TEXT[];
BEGIN
  SELECT array_agg(username) INTO v_names
    FROM list_members(p_channel => 'aaaa1111-0000-4000-8000-0000000000d7',
                      p_bots => false);
  IF NOT 'bob' = ANY(v_names) THEN
    RAISE EXCEPTION 'FAIL: a member of the room is not in its audience: %', v_names;
  END IF;
  IF 'dana' = ANY(v_names) THEN
    RAISE EXCEPTION 'FAIL: an outsider is offered as mentionable: %', v_names;
  END IF;
  -- And the same gate on the resolver, or the composer would light up a
  -- mention `validate_message_mentions` is about to strip.
  IF EXISTS (SELECT 1 FROM members_by_usernames(ARRAY['dana'],
               'aaaa1111-0000-4000-8000-0000000000d7')) THEN
    RAISE EXCEPTION 'FAIL: an outsider resolved as a reachable mention';
  END IF;
  RAISE NOTICE 'ok  a channel scope offers only who the message can reach';
END $$;

-- And somebody outside the room is told nothing at all — not a filtered list,
-- which would still leak its size. Same answer `channel_audience` gives.
-- Dana is a real member of this server, which is what makes this a test: an id
-- that resolved to nobody would return nothing for reasons of its own.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000a1","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM list_members()) THEN
    RAISE EXCEPTION 'FAIL: the outsider cannot see the server at all, so this proves nothing';
  END IF;
  IF EXISTS (SELECT 1 FROM list_members(
               p_channel => 'aaaa1111-0000-4000-8000-0000000000d7')) THEN
    RAISE EXCEPTION 'FAIL: an outsider read a private channel''s membership';
  END IF;
  IF (member_counts('aaaa1111-0000-4000-8000-0000000000d7')->>'people')::INT <> 0 THEN
    RAISE EXCEPTION 'FAIL: an outsider learned how many people are in a private room';
  END IF;
  RAISE NOTICE 'ok  and an outsider learns neither who nor how many';
END $$;

-- Role chips for the rows on screen. `member_role_list` is one row per
-- (member, role) and was read whole for the same reason the roster was, so it
-- hits the ceiling sooner than the roster does.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM member_roles_for(
                   ARRAY['11111111-aaaa-4aaa-8aaa-000000000001'::UUID])) THEN
    RAISE EXCEPTION 'FAIL: an admin came back wearing no roles at all';
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles_for(
               ARRAY['11111111-aaaa-4aaa-8aaa-000000000001'::UUID])
              WHERE user_id <> '11111111-aaaa-4aaa-8aaa-000000000001') THEN
    RAISE EXCEPTION 'FAIL: asking about one member answered about others';
  END IF;
  RAISE NOTICE 'ok  role chips are fetched for the rows on screen only';
END $$;

-- The Roles page's counts (059): every assignment on the server counted, and
-- the viewer's own roles, in place of reading the assignments whole.
DO $$
DECLARE v JSONB := role_counts();
BEGIN
  IF v -> 'counts' IS DISTINCT FROM (
       SELECT jsonb_object_agg(role_id, n)
         FROM (SELECT role_id, count(*) AS n FROM member_role_list GROUP BY role_id) t) THEN
    RAISE EXCEPTION 'FAIL: role_counts counted other than the assignments: %', v -> 'counts';
  END IF;
  IF jsonb_array_length(v -> 'mine') = 0
     OR jsonb_array_length(v -> 'mine') <> (SELECT count(*) FROM member_role_list
                                              WHERE user_id = auth.uid())
     OR EXISTS (SELECT 1 FROM jsonb_array_elements(v -> 'mine') m
                 WHERE (m ->> 'user_id')::UUID <> auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: role_counts gave other than the viewer''s own roles: %', v -> 'mine';
  END IF;
  RAISE NOTICE 'ok  role_counts counts every holder and names the viewer''s roles';
END $$;

-- ============================================================
-- 24. Reactions counted where they are stored (040)
-- ============================================================
-- The standalone reaction read asked for one row per person per emoji across a
-- page of messages, and PostgREST caps a response at 1000 rows. Fifty messages
-- with twenty reactors each is a lively channel, not an extreme one — and past
-- that point the answer was trimmed and the counts read low, with nothing to
-- say so.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000f1',
   'aaaa0000-0000-4000-8000-000000000001', 'reacting', 'text');

INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature,
                      key_version)
VALUES (9401, 'aaaa1111-0000-4000-8000-0000000000f1',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'c', 'n', 's', 1),
       (9402, 'aaaa1111-0000-4000-8000-0000000000f1',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'c', 'n', 's', 1);

-- Two people on one emoji, one person on another, and a reaction on a second
-- message — enough that a tally that lost the grouping would show it.
INSERT INTO message_reactions (message_id, user_id, emoji) VALUES
  (9401, '11111111-aaaa-4aaa-8aaa-000000000001', '👍'),
  (9401, '11111111-aaaa-4aaa-8aaa-000000000002', '👍'),
  (9401, '11111111-aaaa-4aaa-8aaa-000000000001', '🎉'),
  (9402, '11111111-aaaa-4aaa-8aaa-000000000001', '😂');

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v      JSONB;
  v_up   JSONB;
  v_pop  JSONB;
  v_emoji TEXT[];
BEGIN
  v := message_reaction_tallies('channel', ARRAY[9401, 9402]::BIGINT[]);

  SELECT e INTO v_up   FROM jsonb_array_elements(v->'9401') e
   WHERE e->>'emoji' = '👍';
  SELECT e INTO v_pop  FROM jsonb_array_elements(v->'9401') e
   WHERE e->>'emoji' = '🎉';

  IF jsonb_array_length(v->'9401') <> 2 THEN
    RAISE EXCEPTION 'FAIL: two emoji on one message came back as %',
      jsonb_array_length(v->'9401');
  END IF;
  IF (v_up->>'count')::INT <> 2 THEN
    RAISE EXCEPTION 'FAIL: two reactors on one emoji counted as %',
      v_up->>'count';
  END IF;

  -- Bob is in the 👍 and in neither of the others — "mine" is the database's
  -- answer now rather than a client comparing user ids it was handed.
  IF NOT (v_up->>'mine')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: the caller''s own reaction is not marked as theirs';
  END IF;
  IF (v_pop->>'mine')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: somebody else''s reaction is marked as the caller''s';
  END IF;
  IF (v->'9402'->0->>'mine')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: another message''s reaction is marked as the caller''s';
  END IF;

  -- Stably ordered, so two clients drawing the same message draw it the same
  -- way rather than in whatever order the aggregate happened to produce.
  SELECT array_agg(e->>'emoji') INTO v_emoji
    FROM jsonb_array_elements(v->'9401') e;
  IF v_emoji <> (SELECT array_agg(x ORDER BY x) FROM unnest(v_emoji) x) THEN
    RAISE EXCEPTION 'FAIL: the tally is not in a stable order: %', v_emoji;
  END IF;
  RAISE NOTICE 'ok  reactions are tallied per emoji, with mine decided here';
END $$;

DO $$
BEGIN
  -- One row per (message, emoji) rather than per person is the whole point:
  -- four reaction rows become three entries, and the factor grows with the
  -- crowd rather than with the page.
  IF (SELECT sum(jsonb_array_length(value))
        FROM jsonb_each(message_reaction_tallies('channel',
                          ARRAY[9401, 9402]::BIGINT[]))) <> 3 THEN
    RAISE EXCEPTION 'FAIL: the tally is still one entry per person';
  END IF;
  -- And asking about nothing is an empty object, not a null the client has to
  -- guard.
  IF message_reaction_tallies('channel', ARRAY[]::BIGINT[]) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: an empty question got a non-empty answer';
  END IF;
  IF message_reaction_tallies('channel', NULL) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a null id list is not an empty answer';
  END IF;
  RAISE NOTICE 'ok  and shrink by the crowd rather than growing with it';
END $$;

-- ── The two permissions that were offered and never asked ───
-- `ADD_REACTIONS` and `ATTACH_FILES` are in the roles editor, are saved into
-- the bitmask, and were read by nothing: the reaction policy checked only that
-- you could see the message, and the attachment bucket only that you were a
-- member of the server. A permission that cannot be taken away is worse than
-- one that does not exist — the editor says it worked.

DO $$
BEGIN
  INSERT INTO message_reactions (message_id, user_id, emoji)
  VALUES (9402, '11111111-aaaa-4aaa-8aaa-000000000002', '🔥');
  RAISE NOTICE 'ok  a member with ADD_REACTIONS may react';
END $$;

DO $$
BEGIN
  INSERT INTO storage.objects (bucket_id, name, owner)
  VALUES ('chat-aaaa0000-0000-4000-8000-000000000001',
          'aaaa1111-0000-4000-8000-0000000000f1/allowed.bin',
          '11111111-aaaa-4aaa-8aaa-000000000002');
  RAISE NOTICE 'ok  a member with ATTACH_FILES may upload';
END $$;

RESET ROLE;
UPDATE roles
   SET permissions = permissions & ~(app.perm('ADD_REACTIONS')
                                     | app.perm('ATTACH_FILES'))
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
   AND is_everyone;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO message_reactions (message_id, user_id, emoji)
    VALUES (9401, '11111111-aaaa-4aaa-8aaa-000000000002', '😂');
    RAISE EXCEPTION 'FAIL: a member without ADD_REACTIONS reacted anyway';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
  RAISE NOTICE 'ok  taking ADD_REACTIONS away stops the reaction';
END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('chat-aaaa0000-0000-4000-8000-000000000001',
            'aaaa1111-0000-4000-8000-0000000000f1/refused.bin',
            '11111111-aaaa-4aaa-8aaa-000000000002');
    RAISE EXCEPTION 'FAIL: a member without ATTACH_FILES uploaded anyway';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
  RAISE NOTICE 'ok  taking ATTACH_FILES away stops the upload';
END $$;

-- Deleting one you already left stays yours: the permission governs adding,
-- not living with what you added before it was taken.
DO $$
BEGIN
  DELETE FROM message_reactions
   WHERE message_id = 9402
     AND user_id = '11111111-aaaa-4aaa-8aaa-000000000002';
  RAISE NOTICE 'ok  and leaves the ones already there to their owner';
END $$;

-- An administrator is unaffected, because `has_perm` folds ADMINISTRATOR in.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  INSERT INTO message_reactions (message_id, user_id, emoji)
  VALUES (9402, '11111111-aaaa-4aaa-8aaa-000000000001', '🔥');
  RAISE NOTICE 'ok  an administrator still holds both without being given one';
END $$;

RESET ROLE;
UPDATE roles
   SET permissions = permissions | app.perm('ADD_REACTIONS')
                                 | app.perm('ATTACH_FILES')
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
   AND is_everyone;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;


-- ============================================================
-- 25. The DM conversation list, a page at a time (041)
-- ============================================================
-- This one never truncated — it returns a JSONB scalar, so the 1000-row cap
-- does not apply to it — and that is exactly why it outlived every other
-- unbounded read. It grew instead: one row per person you have ever messaged,
-- refetched on every server switch and every incoming DM, each row carrying an
-- envelope the client decrypts to draw a preview nobody has scrolled to.

RESET ROLE;
-- Cleared so the attest trigger leaves the sender ids below alone: it rewrites
-- them to auth.uid() whenever there is one, and the previous section left a
-- claim set for the transaction.
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

INSERT INTO auth.users (id) VALUES
  ('33333333-cccc-4ccc-8ccc-000000000000'),   -- the reader
  ('33333333-cccc-4ccc-8ccc-000000000001'),
  ('33333333-cccc-4ccc-8ccc-000000000002'),
  ('33333333-cccc-4ccc-8ccc-000000000003'),
  ('33333333-cccc-4ccc-8ccc-000000000004');

-- A reader of their own, rather than alice: earlier sections have been sending
-- her DMs, and a paging test is only honest when it knows the whole list.
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key)
VALUES
  ('33333333-cccc-4ccc-8ccc-000000000000', 'aaaa0000-0000-4000-8000-000000000001',
   'pager', 'Pager', 'pk-pager', 'sid-pager', 'chat-pager'),
  ('33333333-cccc-4ccc-8ccc-000000000001', 'aaaa0000-0000-4000-8000-000000000001',
   'pal1', 'Pal One', 'pk-pal1', 'sid-pal1', 'chat-pal1'),
  ('33333333-cccc-4ccc-8ccc-000000000002', 'aaaa0000-0000-4000-8000-000000000001',
   'pal2', 'Pal Two', 'pk-pal2', 'sid-pal2', 'chat-pal2'),
  ('33333333-cccc-4ccc-8ccc-000000000003', 'aaaa0000-0000-4000-8000-000000000001',
   'pal3', 'Pal Three', 'pk-pal3', 'sid-pal3', 'chat-pal3'),
  ('33333333-cccc-4ccc-8ccc-000000000004', 'aaaa0000-0000-4000-8000-000000000001',
   'pal4', 'Pal Four', 'pk-pal4', 'sid-pal4', 'chat-pal4');

-- Five messages, four conversations, in both directions. Pal One is spoken to
-- twice so that a list which forgot its `DISTINCT ON` would show five rows
-- where there are four people.
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce,
                         signature, key_version) VALUES
  (9501, '33333333-cccc-4ccc-8ccc-000000000001',
         '33333333-cccc-4ccc-8ccc-000000000000', 'c', 'n', 's', 1),
  (9502, '33333333-cccc-4ccc-8ccc-000000000000',
         '33333333-cccc-4ccc-8ccc-000000000002', 'c', 'n', 's', 1),
  (9503, '33333333-cccc-4ccc-8ccc-000000000003',
         '33333333-cccc-4ccc-8ccc-000000000000', 'c', 'n', 's', 1),
  (9504, '33333333-cccc-4ccc-8ccc-000000000000',
         '33333333-cccc-4ccc-8ccc-000000000001', 'c', 'n', 's', 1),
  (9505, '33333333-cccc-4ccc-8ccc-000000000004',
         '33333333-cccc-4ccc-8ccc-000000000000', 'c', 'n', 's', 1);

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"33333333-cccc-4ccc-8ccc-000000000000","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v     JSONB;
  v_all TEXT[];
BEGIN
  v := dm_conversations();
  SELECT array_agg(e->>'peer_username')
    INTO v_all FROM jsonb_array_elements(v->'conversations') e;

  -- Newest activity first, one row per person. Pal One is at the top on the
  -- strength of 9504 rather than of the older 9501 that started it.
  IF v_all <> ARRAY['pal4', 'pal1', 'pal3', 'pal2'] THEN
    RAISE EXCEPTION 'FAIL: the conversation list is % ', v_all;
  END IF;
  IF (v->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: a list that fits in one page claims another';
  END IF;
  -- The row is unchanged from 003 — the paging is around the answer, not in
  -- it, and a caller that reads a conversation out of it needs no edit.
  IF v->'conversations'->0->'last_message'->>'id' <> '9505'
     OR v->'conversations'->0->>'peer_chat_public_key' <> 'chat-pal4' THEN
    RAISE EXCEPTION 'FAIL: the row lost a key it used to carry: %',
      v->'conversations'->0;
  END IF;
  RAISE NOTICE 'ok  the newest message per peer, newest conversation first';
END $$;

-- Keyset paging on the newest message id. An OFFSET would have been simpler
-- and wrong for the same reason it is wrong for the roster, only more so: this
-- list reorders itself every time anybody says anything.
DO $$
DECLARE
  v      JSONB;
  v_page TEXT[];
BEGIN
  v := dm_conversations(p_limit => 2);
  SELECT array_agg(e->>'peer_username')
    INTO v_page FROM jsonb_array_elements(v->'conversations') e;
  IF v_page <> ARRAY['pal4', 'pal1'] THEN
    RAISE EXCEPTION 'FAIL: the first page is %', v_page;
  END IF;
  -- Proved by the spare row the query over-fetched, not guessed from the page
  -- being full — the guess is what offers a "load more" that fetches nothing.
  IF NOT (v->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: a page with more behind it says it is the last';
  END IF;

  v := dm_conversations(p_limit => 2, p_before => 9504);
  SELECT array_agg(e->>'peer_username')
    INTO v_page FROM jsonb_array_elements(v->'conversations') e;
  IF v_page <> ARRAY['pal3', 'pal2'] THEN
    RAISE EXCEPTION 'FAIL: the second page is %', v_page;
  END IF;
  IF (v->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: the last page claims another behind it';
  END IF;
  RAISE NOTICE 'ok  and it pages backwards through them without a gap';
END $$;

-- Walked one row at a time, which is the worst case for a seam.
DO $$
DECLARE
  v_whole TEXT[];
  v_paged TEXT[] := ARRAY[]::TEXT[];
  v      JSONB;
  v_cursor BIGINT := NULL;
BEGIN
  SELECT array_agg(e->>'peer_username')
    INTO v_whole FROM jsonb_array_elements(dm_conversations()->'conversations') e;

  LOOP
    v := dm_conversations(p_limit => 1, p_before => v_cursor);
    EXIT WHEN jsonb_array_length(v->'conversations') = 0;
    v_paged := v_paged || (v->'conversations'->0->>'peer_username');
    v_cursor := (v->'conversations'->0->'last_message'->>'id')::BIGINT;
  END LOOP;

  IF v_paged <> v_whole THEN
    RAISE EXCEPTION 'FAIL: paging lost or repeated a conversation: % vs %',
      v_paged, v_whole;
  END IF;
  RAISE NOTICE 'ok  one row at a time reaches every conversation exactly once';
END $$;

DO $$
DECLARE
  v JSONB;
BEGIN
  -- Clamped rather than refused, like the roster: an over-eager client has a
  -- bug, and answering it with an error turns that bug into an empty list.
  IF jsonb_array_length(dm_conversations(p_limit => 100000)->'conversations') = 0 THEN
    RAISE EXCEPTION 'FAIL: an over-large page was refused rather than clamped';
  END IF;
  IF jsonb_array_length(dm_conversations(p_limit => 0)->'conversations') <> 1 THEN
    RAISE EXCEPTION 'FAIL: the limit clamp has a hole at the bottom';
  END IF;

  -- Scoped by `dm_messages_select` rather than by anything written here, which
  -- is why this stays SECURITY INVOKER. Pal Two was spoken to once, by the
  -- reader, and sees that one conversation and none of the reader's others.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"33333333-cccc-4ccc-8ccc-000000000002","role":"authenticated"}', true);
  v := dm_conversations();
  IF jsonb_array_length(v->'conversations') <> 1
     OR v->'conversations'->0->>'peer_username' <> 'pager' THEN
    RAISE EXCEPTION 'FAIL: a peer sees somebody else''s conversations: %', v;
  END IF;

  -- And somebody who has never sent or received one gets an empty list, not a
  -- null the client has to guard.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true);
  IF dm_conversations()->'conversations' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: an empty list is not an empty array';
  END IF;
  RAISE NOTICE 'ok  a page is a page, and it is only ever your own';
END $$;

-- ---------- 021: the head the list is read from ----------
-- The list used to find each peer's newest message by reading every DM the
-- caller had. `dm_conversation_heads` is that answer, kept as it is written.
-- Pager's four conversations are the fixture: pal1 sits above pal3 and pal2
-- on the strength of 9504, and 9501 is what is underneath it.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"33333333-cccc-4ccc-8ccc-000000000000","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_mine INT; v_head BIGINT;
BEGIN
  SELECT count(*) INTO v_mine FROM dm_conversation_heads;
  IF v_mine <> 4 THEN
    RAISE EXCEPTION 'FAIL: pager sees % heads rather than their four conversations', v_mine;
  END IF;
  IF EXISTS (SELECT 1 FROM dm_conversation_heads WHERE user_id <> auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: a member can read who somebody else talks to';
  END IF;

  -- Read-only from every session: a member who could write this could move a
  -- conversation to the top of somebody else's list.
  BEGIN
    UPDATE dm_conversation_heads SET last_message_id = 99999 WHERE user_id = auth.uid();
    RAISE EXCEPTION 'FAIL: a member can rewrite their own conversation order';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  SELECT last_message_id INTO v_head FROM dm_conversation_heads
   WHERE user_id = auth.uid() AND peer_id = '33333333-cccc-4ccc-8ccc-000000000001';
  IF v_head <> 9504 THEN
    RAISE EXCEPTION 'FAIL: the head of pal1''s conversation is % rather than 9504', v_head;
  END IF;
  RAISE NOTICE 'ok  a conversation head is yours to read, nobody''s to write';
END $$;

-- Deleting the newest message is the only delete that moves a head — and the
-- one retention never performs, because it takes the oldest.
DO $$
DECLARE v_all TEXT[]; v_head BIGINT;
BEGIN
  DELETE FROM dm_messages WHERE id = 9504;   -- pager's own, so the policy allows it

  SELECT last_message_id INTO v_head FROM dm_conversation_heads
   WHERE user_id = auth.uid() AND peer_id = '33333333-cccc-4ccc-8ccc-000000000001';
  IF v_head <> 9501 THEN
    RAISE EXCEPTION 'FAIL: the head is % after its message was deleted', v_head;
  END IF;

  SELECT array_agg(e->>'peer_username')
    INTO v_all FROM jsonb_array_elements(dm_conversations()->'conversations') e;
  IF v_all <> ARRAY['pal4', 'pal3', 'pal2', 'pal1'] THEN
    RAISE EXCEPTION 'FAIL: the list did not follow the head back down: %', v_all;
  END IF;
  RAISE NOTICE 'ok  deleting the newest message walks the head back, and the list with it';
END $$;

-- And an emptied conversation is not a conversation. Without this the list
-- carries a peer whose last message cannot be joined.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"33333333-cccc-4ccc-8ccc-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_all TEXT[];
BEGIN
  DELETE FROM dm_messages WHERE id = 9501;   -- pal1's own, the last one left

  IF EXISTS (SELECT 1 FROM dm_conversation_heads) THEN
    RAISE EXCEPTION 'FAIL: pal1 kept a head for a conversation with nothing in it';
  END IF;

  PERFORM set_config('request.jwt.claims',
    '{"sub":"33333333-cccc-4ccc-8ccc-000000000000","role":"authenticated"}', true);
  SELECT array_agg(e->>'peer_username')
    INTO v_all FROM jsonb_array_elements(dm_conversations()->'conversations') e;
  IF v_all <> ARRAY['pal4', 'pal3', 'pal2'] THEN
    RAISE EXCEPTION 'FAIL: an emptied conversation is still listed: %', v_all;
  END IF;
  RAISE NOTICE 'ok  and an emptied conversation leaves both sides'' lists';
END $$;



-- ============================================================
-- 26. Who the doorbell wakes (024)
-- ============================================================
-- The doorbell used to walk the whole membership and ask each member, one
-- query at a time, whether they already had unread mail here. It now reads
-- two message ids and drives from `read_state` instead. The two must agree,
-- and the cases that decide it are the awkward ones: a member with no cursor
-- at all, and a member who wrote everything before this.
--
-- `ring_devices` is swapped for a recorder so the decision can be read
-- directly. It is restored at the end of the section; the transaction rolls
-- back regardless.

RESET ROLE;

CREATE TEMP TABLE rung (server_id UUID, user_ids UUID[]);

CREATE OR REPLACE FUNCTION ring_devices(p_server_id UUID, p_user_ids UUID[])
  RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $recorder$
BEGIN
  INSERT INTO rung VALUES (p_server_id, COALESCE(p_user_ids, '{}'::uuid[]));
END $recorder$;

-- Since 072 a message rings tokens, worked out from the members holding a
-- device (`app.channel_ring_tokens`), so every member here holds one, and the
-- recorder reads back whose they are.
-- A token is stamped with whoever is signed in (`device_tokens_stamp`), so
-- each is put in under its owner.
DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT u.id FROM users u
            WHERE u.server_id = 'aaaa0000-0000-4000-8000-000000000001' LOOP
    PERFORM set_config('request.jwt.claims',
      json_build_object('sub', r.id, 'role', 'authenticated')::text, true);
    INSERT INTO device_tokens (token, user_id, platform)
    VALUES ('dt26-' || r.id, r.id, 'android');
  END LOOP;
END $$;
CREATE OR REPLACE FUNCTION app.push_tokens(p_server_id UUID, p_tokens TEXT[])
  RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $recorder$
BEGIN
  INSERT INTO rung
  SELECT p_server_id, COALESCE(array_agg(d.user_id), '{}'::uuid[])
    FROM device_tokens d WHERE d.token = ANY (COALESCE(p_tokens, '{}'));
END $recorder$;

-- Push on for Alpha, which is what makes the doorbell run at all.
INSERT INTO push_config (server_id, endpoint, secret, relay_id)
VALUES ('aaaa0000-0000-4000-8000-000000000001', 'http://relay.invalid/push',
        'push-secret', gen_random_uuid())
ON CONFLICT (server_id) DO NOTHING;

-- A channel of its own, so the history is exactly what these tests wrote.
INSERT INTO channels (id, server_id, name, channel_type)
VALUES ('aaaa1111-0000-4000-8000-0000000000b7',
        'aaaa0000-0000-4000-8000-000000000001', 'doorbell', 'text');

-- Bob opens it and says something.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version)
VALUES (9501, 'aaaa1111-0000-4000-8000-0000000000b7', 'first', 'n', 's', 1);

-- Nobody has a cursor in this channel yet, so nobody is caught up, so the
-- only person the second message can wake is the one who wrote the first.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_targets UUID[];
BEGIN
  DELETE FROM rung;
  INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version)
  VALUES (9502, 'aaaa1111-0000-4000-8000-0000000000b7', 'second', 'n', 's', 1);

  SELECT user_ids INTO v_targets FROM rung;
  -- Bob wrote everything before this one, so there is nothing of anybody
  -- else's for him to have missed — caught up with no `read_state` row at
  -- all. This is the case the whole `o_newest_other IS NULL` branch exists
  -- for, and the one a naive rewrite silently drops.
  IF NOT ('11111111-aaaa-4aaa-8aaa-000000000002' = ANY (v_targets)) THEN
    RAISE EXCEPTION 'FAIL: the only prior writer was not woken: %', v_targets;
  END IF;
  -- Carol has read nothing here, so message 9501 is unread mail and she has
  -- already been told about it once.
  IF '11111111-aaaa-4aaa-8aaa-000000000003' = ANY (v_targets) THEN
    RAISE EXCEPTION 'FAIL: a member with unread mail was woken again: %', v_targets;
  END IF;
  -- And never the sender.
  IF '11111111-aaaa-4aaa-8aaa-000000000001' = ANY (v_targets) THEN
    RAISE EXCEPTION 'FAIL: the sender woke their own phone: %', v_targets;
  END IF;
  RAISE NOTICE 'ok  the doorbell wakes whoever was caught up, and nobody else';
END $$;

-- Carol catches up. Now she is the one to wake, and Bob — who has read
-- nothing since his own message — is not.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
INSERT INTO read_state (user_id, scope, scope_id, last_read_id)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000003', 'channel',
        'aaaa1111-0000-4000-8000-0000000000b7', 9502)
ON CONFLICT (user_id, scope, scope_id) DO UPDATE SET last_read_id = 9502;
RESET ROLE;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_targets UUID[];
BEGIN
  DELETE FROM rung;
  INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version)
  VALUES (9503, 'aaaa1111-0000-4000-8000-0000000000b7', 'third', 'n', 's', 1);

  SELECT user_ids INTO v_targets FROM rung;
  IF NOT ('11111111-aaaa-4aaa-8aaa-000000000003' = ANY (v_targets)) THEN
    RAISE EXCEPTION 'FAIL: a member who had caught up was not woken: %', v_targets;
  END IF;
  IF '11111111-aaaa-4aaa-8aaa-000000000002' = ANY (v_targets) THEN
    RAISE EXCEPTION 'FAIL: bob was woken though 9502 is still unread to him: %', v_targets;
  END IF;
  RAISE NOTICE 'ok  catching up is what puts a member back in the queue';
END $$;

-- The old rule, spelled out, against the new one — over every member and a
-- range of cursors. This is the check that the two-scalar reformulation is
-- an identity and not an approximation that happens to hold for the cases
-- above.
DO $$
DECLARE
  v_ch  UUID := 'aaaa1111-0000-4000-8000-0000000000b7';
  v_x   BIGINT := 9504;
  v_t   RECORD;
  v_bad INT;
  v_n   INT;
BEGIN
  v_t := app.unread_thresholds(v_ch, v_x);
  SELECT count(*), count(*) FILTER (WHERE old_says IS DISTINCT FROM new_says)
    INTO v_n, v_bad
    FROM (
      SELECT
        EXISTS (SELECT 1 FROM messages m
                 WHERE m.channel_id = v_ch AND m.id < v_x
                   AND NOT m.is_interaction
                   AND m.sender_id IS DISTINCT FROM u.id
                   AND m.id > COALESCE(c.cursor_at, 0)) AS old_says,
        COALESCE(c.cursor_at, 0) < CASE
          WHEN v_t.o_newest_by IS DISTINCT FROM u.id THEN COALESCE(v_t.o_newest, 0)
          ELSE COALESCE(v_t.o_newest_other, 0) END AS new_says
      FROM users u
      -- Every cursor worth having: none, and each message in the channel.
      CROSS JOIN LATERAL (
        SELECT NULL::BIGINT AS cursor_at
        UNION ALL SELECT m.id FROM messages m WHERE m.channel_id = v_ch) c
     WHERE u.server_id = 'aaaa0000-0000-4000-8000-000000000001') t;

  IF v_n = 0 THEN
    RAISE EXCEPTION 'FAIL: the comparison compared nothing';
  END IF;
  IF v_bad > 0 THEN
    RAISE EXCEPTION 'FAIL: % of % member/cursor pairs disagree with the old rule',
      v_bad, v_n;
  END IF;
  RAISE NOTICE 'ok  and it answers exactly what asking each member one at a time did';
END $$;

-- Put the real one back, so nothing after this section is measuring a stub.
RESET ROLE;
CREATE OR REPLACE FUNCTION ring_devices(p_server_id UUID, p_user_ids UUID[])
  RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
  SET search_path = public, extensions AS $real$
DECLARE
  v_cfg    push_config;
  v_tokens TEXT[];
BEGIN
  IF p_user_ids IS NULL OR cardinality(p_user_ids) = 0 THEN RETURN; END IF;
  SELECT * INTO v_cfg FROM push_config WHERE server_id = p_server_id;
  IF v_cfg IS NULL THEN RETURN; END IF;
  SELECT array_agg(token) INTO v_tokens
    FROM device_tokens WHERE user_id = ANY (p_user_ids);
  IF v_tokens IS NULL THEN RETURN; END IF;
  PERFORM net.http_post(
    url     := v_cfg.endpoint,
    headers := jsonb_build_object('Content-Type', 'application/json',
                                  'x-push-secret', v_cfg.secret),
    body    := jsonb_build_object('relay_id', v_cfg.relay_id,
                                  'tokens',   to_jsonb(v_tokens)));
END $real$;
CREATE OR REPLACE FUNCTION app.push_tokens(p_server_id UUID, p_tokens TEXT[])
  RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
  SET search_path = public, extensions AS $real$
DECLARE
  v_cfg push_config;
BEGIN
  IF p_tokens IS NULL OR cardinality(p_tokens) = 0 THEN RETURN; END IF;
  SELECT * INTO v_cfg FROM push_config WHERE server_id = p_server_id;
  IF v_cfg IS NULL THEN RETURN; END IF;
  PERFORM net.http_post(
    url     := v_cfg.endpoint,
    headers := jsonb_build_object('Content-Type', 'application/json',
                                  'x-push-secret', v_cfg.secret),
    body    := jsonb_build_object('relay_id', v_cfg.relay_id,
                                  'tokens',   to_jsonb(p_tokens)));
END $real$;
DELETE FROM device_tokens WHERE token LIKE 'dt26-%';
DELETE FROM push_config WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001';

-- ============================================================
-- 24b. Who sees a reaction or a pin
-- ============================================================
-- `message_reactions_select` and `message_pins_select` are
-- `app.can_see_message` rearranged so the channel set is built once instead of
-- asked per row. A rearrangement is only allowed to be faster, so beside the
-- cases that say what each person sees, every person here is checked against
-- `app.can_see_message` itself, message by message.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('aaaa1111-0000-4000-8000-0000000000a7',
   'aaaa0000-0000-4000-8000-000000000001', 'react-private', 'text', true),
  ('aaaa1111-0000-4000-8000-0000000000a8',
   'aaaa0000-0000-4000-8000-000000000001', 'react-open', 'text', false);
-- The owner is put into a new private room already; said again so the case
-- does not lean on that.
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('aaaa1111-0000-4000-8000-0000000000a7', '11111111-aaaa-4aaa-8aaa-000000000001')
ON CONFLICT DO NOTHING;

-- 9701 in the private room; 9702 in the open one, to nobody in particular;
-- 9703 there addressed to the bot; 9704 there sent by the bot. Nobody signed
-- in, or `attest_message` makes the caller the sender of all four.
SELECT set_config('request.jwt.claims', '', true);
INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature,
                      key_version, to_bot)
VALUES (9701, 'aaaa1111-0000-4000-8000-0000000000a7',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'c', 'n', 's', 1, NULL),
       (9702, 'aaaa1111-0000-4000-8000-0000000000a8',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'c', 'n', 's', 1, NULL),
       (9703, 'aaaa1111-0000-4000-8000-0000000000a8',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'c', 'n', 's', 0,
        '11111111-aaaa-4aaa-8aaa-0000000000b0'),
       (9704, 'aaaa1111-0000-4000-8000-0000000000a8',
        '11111111-aaaa-4aaa-8aaa-0000000000b0', 'c', 'n', 's', 0, NULL);
INSERT INTO message_reactions (message_id, user_id, emoji)
SELECT id, '11111111-aaaa-4aaa-8aaa-000000000001', '👍'
  FROM messages WHERE id BETWEEN 9701 AND 9704;
INSERT INTO message_pins (message_id, channel_id, pinned_by)
SELECT id, channel_id, '11111111-aaaa-4aaa-8aaa-000000000001'
  FROM messages WHERE id BETWEEN 9701 AND 9704;

SET LOCAL ROLE authenticated;

DO $$
DECLARE
  -- who, and the messages whose reactions and pins they should see
  v_cases CONSTANT JSONB := '{
    "11111111-aaaa-4aaa-8aaa-000000000001": [9701, 9702, 9703, 9704],
    "11111111-aaaa-4aaa-8aaa-000000000002": [9702, 9703, 9704],
    "11111111-aaaa-4aaa-8aaa-0000000000b0": [9703, 9704],
    "22222222-bbbb-4bbb-8bbb-000000000001": []
  }';
  v_who      TEXT;
  v_want     BIGINT[];
  v_reacts   BIGINT[];
  v_pins     BIGINT[];
  v_id       BIGINT;
BEGIN
  FOR v_who IN SELECT jsonb_object_keys(v_cases) LOOP
    PERFORM set_config('request.jwt.claims',
      json_build_object('sub', v_who, 'role', 'authenticated')::text, true);
    v_want := ARRAY(SELECT jsonb_array_elements_text(v_cases -> v_who)::BIGINT
                    ORDER BY 1);
    v_reacts := ARRAY(SELECT message_id FROM message_reactions
                       WHERE message_id BETWEEN 9701 AND 9704 ORDER BY 1);
    v_pins   := ARRAY(SELECT message_id FROM message_pins
                       WHERE message_id BETWEEN 9701 AND 9704 ORDER BY 1);
    FOR v_id IN 9701..9704 LOOP
      IF app.can_see_message(v_id) <> (v_id = ANY (v_reacts)) THEN
        RAISE EXCEPTION 'FAIL: for %, the reaction rule and app.can_see_message disagree on %',
          v_who, v_id;
      END IF;
    END LOOP;
    IF v_reacts <> v_want THEN
      RAISE EXCEPTION 'FAIL: % sees reactions on % (expected %)', v_who, v_reacts, v_want;
    END IF;
    IF v_pins <> v_want THEN
      RAISE EXCEPTION 'FAIL: % sees pins on % (expected %)', v_who, v_pins, v_want;
    END IF;
  END LOOP;
  RAISE NOTICE 'ok  reactions and pins follow the message: private room, bot, other server';
END $$;

-- ============================================================
-- 27. The member list carries its own scope (026)
-- ============================================================
-- These five became SECURITY DEFINER so the planner would stop tripping over
-- the `users` policies, which means RLS is no longer the thing keeping one
-- server's roster out of another's. They enforce it themselves now, and
-- these are the tests that say so — the whole point of the change is that
-- the rule moved, so the rule needs checking where it landed.
--
-- `member_roles_for` is the one that never had a scope of its own at all:
-- `member_roles_select` was doing it. Bypassing that policy without adding
-- the scope back would have handed every server's role assignments to
-- anybody who could guess a user id.

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v_alpha UUID[] := ARRAY['11111111-aaaa-4aaa-8aaa-000000000001',
                          '11111111-aaaa-4aaa-8aaa-000000000002',
                          '11111111-aaaa-4aaa-8aaa-000000000003']::UUID[];
  v_n BIGINT;
BEGIN
  IF EXISTS (SELECT 1 FROM list_members() WHERE server_id
             <> 'bbbb0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: list_members reached outside the caller''s server';
  END IF;
  IF EXISTS (SELECT 1 FROM search_members('') WHERE server_id
             <> 'bbbb0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: an empty search reached outside the caller''s server';
  END IF;
  -- By name, which is the query a directory scrape would use.
  IF EXISTS (SELECT 1 FROM search_members('alice')) THEN
    RAISE EXCEPTION 'FAIL: search_members found a member of another server';
  END IF;
  IF EXISTS (SELECT 1 FROM search_members('lic')) THEN
    RAISE EXCEPTION 'FAIL: the infix half of search_members crossed servers';
  END IF;
  -- By id, which is the query somebody holding a stolen id would use.
  IF EXISTS (SELECT 1 FROM members_by_ids(v_alpha)) THEN
    RAISE EXCEPTION 'FAIL: members_by_ids resolved ids from another server';
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles_for(v_alpha)) THEN
    RAISE EXCEPTION 'FAIL: member_roles_for returned another server''s roles';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_object_keys(role_counts() -> 'counts') k
              JOIN roles r ON r.id = k::UUID
             WHERE r.server_id <> 'bbbb0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: role_counts counted another server''s roles';
  END IF;
  v_n := (member_counts() ->> 'people')::BIGINT;
  IF v_n <> (SELECT count(*) FROM users
              WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001'
                AND NOT is_bot AND NOT is_banned) THEN
    RAISE EXCEPTION 'FAIL: member_counts counted % across servers', v_n;
  END IF;
  RAISE NOTICE 'ok  the member list answers about one server, whoever asks';
END $$;

-- And a member still sees their own server, or the scope check has simply
-- broken everything rather than secured it.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM search_members('alice')) THEN
    RAISE EXCEPTION 'FAIL: a member cannot find their own server''s members';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM members_by_ids(
       ARRAY['11111111-aaaa-4aaa-8aaa-000000000001']::UUID[])) THEN
    RAISE EXCEPTION 'FAIL: a member cannot resolve an id from their own server';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM member_roles_for(
       ARRAY['11111111-aaaa-4aaa-8aaa-000000000001']::UUID[])) THEN
    RAISE EXCEPTION 'FAIL: a member cannot see their own server''s role chips';
  END IF;
  -- The space-stripped prefix, which is the pattern the new index serves.
  IF NOT EXISTS (SELECT 1 FROM search_members('ali')) THEN
    RAISE EXCEPTION 'FAIL: a prefix search found nobody';
  END IF;
  RAISE NOTICE 'ok  and it still answers about the server the caller is in';
END $$;

-- A session with no account behind it gets nothing at all, rather than an
-- error or — the failure that matters — everybody.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"99999999-9999-4999-8999-000000000009","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM list_members()) THEN
    RAISE EXCEPTION 'FAIL: a stranger listed members';
  END IF;
  IF EXISTS (SELECT 1 FROM search_members('a')) THEN
    RAISE EXCEPTION 'FAIL: a stranger searched members';
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles_for(
       ARRAY['11111111-aaaa-4aaa-8aaa-000000000001']::UUID[])) THEN
    RAISE EXCEPTION 'FAIL: a stranger read role assignments';
  END IF;
  IF (member_counts() ->> 'people')::BIGINT <> 0 THEN
    RAISE EXCEPTION 'FAIL: a stranger was told how many members there are';
  END IF;
  RAISE NOTICE 'ok  no account, no roster';
END $$;

-- Hand the session back exactly as this section found it. The claim above
-- belongs to nobody, and what follows creates channels whose trigger seats
-- their creator — which a caller with no `users` row cannot be.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"33333333-cccc-4ccc-8ccc-000000000000","role":"authenticated"}', true); END $$;

-- ============================================================
-- 18b. Where the private-channel bit lands by default (014)
-- ============================================================
RESET ROLE;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM roles
              WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001'
                AND is_everyone
                AND (permissions & app.perm('CREATE_PRIVATE_CHANNEL')) <> 0) THEN
    RAISE EXCEPTION 'FAIL: the baseline still lets everybody make private rooms';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM roles
                  WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001'
                    AND name = 'Moderator'
                    AND (permissions & app.perm('CREATE_PRIVATE_CHANNEL')) <> 0) THEN
    RAISE EXCEPTION 'FAIL: moderators cannot make private rooms by default';
  END IF;
  RAISE NOTICE 'ok  private rooms are a moderator''s to make, by default';
END $$;

-- ============================================================
-- 18c. Realtime topics (017)
-- ============================================================
-- Every topic is private: a join is admitted by `app.can_use_topic`, through
-- the policies the console puts on `realtime.messages`. A topic that admits
-- too much is a leak nobody sees; one that admits too little is a feature that
-- silently stops updating. Both directions are asserted.

-- A private channel in Alpha that only alice is in.
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('aaaa1111-0000-4000-8000-0000000000ff', 'aaaa0000-0000-4000-8000-000000000001', 'staff', 'text', true);
INSERT INTO channel_members (channel_id, user_id) VALUES ('aaaa1111-0000-4000-8000-0000000000ff', '11111111-aaaa-4aaa-8aaa-000000000001');

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT app.can_use_topic('server:aaaa0000-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a member could not join their own server''s topic';
  END IF;
  IF app.can_use_topic('server:bbbb0000-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a member joined another server''s topic';
  END IF;
  IF NOT app.can_use_topic('presence:aaaa0000-0000-4000-8000-000000000001', true)
     OR NOT app.can_use_topic('voice:aaaa0000-0000-4000-8000-000000000001', true) THEN
    RAISE EXCEPTION 'FAIL: a member could not announce presence or a voice location';
  END IF;
  IF NOT app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000002', false) THEN
    RAISE EXCEPTION 'FAIL: a member could not join their own topic';
  END IF;
  IF app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a member joined somebody else''s topic';
  END IF;
  IF NOT app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000001', true) THEN
    RAISE EXCEPTION 'FAIL: a member could not ring a co-member (a DM typing indicator)';
  END IF;
  IF app.can_use_topic('user:22222222-bbbb-4bbb-8bbb-000000000001', true) THEN
    RAISE EXCEPTION 'FAIL: a member rang somebody on another server';
  END IF;
  IF NOT app.can_use_topic('chat:aaaa1111-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a member could not join an open channel''s topic';
  END IF;
  IF app.can_use_topic('chat:aaaa1111-0000-4000-8000-0000000000ff', false) THEN
    RAISE EXCEPTION 'FAIL: a member joined a private channel''s topic they are not in';
  END IF;
  IF app.can_use_topic('chat:bbbb1111-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a member joined a channel topic on another server';
  END IF;
  IF app.can_use_topic('chat:not-a-uuid', false) OR app.can_use_topic('keysweep:aaaa0000-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a malformed or unknown topic was admitted';
  END IF;
  -- 027's listen-only topic, by the same rule as the channel itself.
  IF NOT app.can_use_topic('channel:aaaa1111-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a member could not listen to an open channel''s topic';
  END IF;
  IF app.can_use_topic('channel:aaaa1111-0000-4000-8000-0000000000ff', false) THEN
    RAISE EXCEPTION 'FAIL: a member listened to a private channel they are not in';
  END IF;
  IF app.can_use_topic('channel:bbbb1111-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a member listened to a channel on another server';
  END IF;
  -- Nobody writes here, not even a member of the channel. A member who could
  -- would be able to forge a message announcement to everybody in it.
  IF app.can_use_topic('channel:aaaa1111-0000-4000-8000-000000000001', true) THEN
    RAISE EXCEPTION 'FAIL: a member could speak on a channel''s database topic';
  END IF;
  IF app.can_use_topic('channel:not-a-uuid', false) THEN
    RAISE EXCEPTION 'FAIL: a malformed channel topic was admitted';
  END IF;
  RAISE NOTICE 'ok  a member joins their server''s topics and their own, and nothing else';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT app.can_use_topic('chat:aaaa1111-0000-4000-8000-0000000000ff', false) THEN
    RAISE EXCEPTION 'FAIL: a private channel''s member could not join its topic';
  END IF;
  IF NOT app.can_use_topic('channel:aaaa1111-0000-4000-8000-0000000000ff', false) THEN
    RAISE EXCEPTION 'FAIL: a private channel''s member could not hear its messages';
  END IF;
  IF app.can_use_topic('channel:aaaa1111-0000-4000-8000-0000000000ff', true) THEN
    RAISE EXCEPTION 'FAIL: a private channel''s member could speak on its database topic';
  END IF;
  RAISE NOTICE 'ok  a private channel''s topic admits its members';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;

DO $$
BEGIN
  IF app.can_use_topic('server:aaaa0000-0000-4000-8000-000000000001', false) OR app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000002', false) THEN
    RAISE EXCEPTION 'FAIL: a topic admitted somebody with no session';
  END IF;
  RAISE NOTICE 'ok  no session, no topic';
END $$;

RESET ROLE;
UPDATE users SET is_banned = true WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003';
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF app.can_use_topic('server:aaaa0000-0000-4000-8000-000000000001', false) OR app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000001', true) THEN
    RAISE EXCEPTION 'FAIL: a banned member still reached the server';
  END IF;
  IF NOT app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000003', false) THEN
    RAISE EXCEPTION 'FAIL: a banned member lost their own topic, and with it the unban';
  END IF;
  RAISE NOTICE 'ok  a ban closes the server''s topics but leaves the member their own';
END $$;

RESET ROLE;
UPDATE users SET is_banned = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000003';

-- ---------- what the database says, and to whom ----------
-- Read straight out of `realtime.messages`, which is what Realtime delivers
-- from. Skipped where Realtime has never run against this database: there is no
-- `realtime.send` to call, and the triggers correctly say nothing.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (9101, 'aaaa1111-0000-4000-8000-000000000001', 'open-from-bob', 'n', 's', 1);
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version, ephemeral_for)
  VALUES (9103, 'aaaa1111-0000-4000-8000-000000000001', 'just-for-alice', 'n', 's', 1, '11111111-aaaa-4aaa-8aaa-000000000001');
INSERT INTO dm_messages (id, recipient_id, ciphertext, nonce, signature, key_version) VALUES
  (8101, '11111111-aaaa-4aaa-8aaa-000000000001', 'dm-for-alice', 'n', 's', 1);
UPDATE dm_messages SET ciphertext = 'dm-for-alice-edited', edited_at = now() WHERE id = 8101;
UPDATE messages SET ciphertext = 'open-from-bob-edited', edited_at = now() WHERE id = 9101;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (9102, 'aaaa1111-0000-4000-8000-0000000000ff', 'staff-only', 'n', 's', 1);

DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;

DO $$
DECLARE
  v_heard INTEGER;
BEGIN
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime has never run here — nothing to deliver from';
    RETURN;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'server:aaaa0000-0000-4000-8000-000000000001' AND event = 'message' AND private
                    AND payload->>'id' = '9101' AND payload->>'channel_id' = 'aaaa1111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: an open channel''s message was not told to its server';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'server:aaaa0000-0000-4000-8000-000000000001' AND event = 'message_changed'
                    AND payload->>'message_id' = '9101') THEN
    RAISE EXCEPTION 'FAIL: an edit was not told to the server';
  END IF;

  -- 027: a private channel is announced on a topic of its own, once, whoever
  -- can see it. This used to be one row per member — the assertion that it is
  -- exactly one is the whole point of that change, because the old shape was
  -- correct and cost 176 ms on a channel 8,750 people could read.
  SELECT count(*) INTO v_heard FROM realtime.messages
   WHERE event = 'message' AND payload->>'id' = '9102'
     AND topic = 'channel:aaaa1111-0000-4000-8000-0000000000ff' AND private;
  IF v_heard <> 1 THEN
    RAISE EXCEPTION
      'FAIL: a private channel''s message was told to its own topic % times, not once',
      v_heard;
  END IF;
  -- Nobody is told individually any more except a granted bot, which hears
  -- only its own topic and is bounded by the grants rather than by the
  -- membership. Anybody else here means the per-member fanout is back.
  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE event = 'message' AND payload->>'id' = '9102'
                AND topic LIKE 'user:%'
                AND NOT EXISTS (SELECT 1 FROM bot_channel_keys g
                                 WHERE g.channel_id = 'aaaa1111-0000-4000-8000-0000000000ff'
                                   AND g.bot_id::text = substr(topic, 6))) THEN
    RAISE EXCEPTION 'FAIL: a private channel''s message was announced member by member';
  END IF;
  -- And never to the server's topic, which is everybody.
  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE topic = 'server:aaaa0000-0000-4000-8000-000000000001'
                AND payload->>'id' = '9102') THEN
    RAISE EXCEPTION 'FAIL: a private channel''s message reached the whole server';
  END IF;

  SELECT count(*) INTO v_heard FROM realtime.messages
   WHERE event = 'message' AND payload->>'id' = '9103';
  IF v_heard <> 1 OR NOT EXISTS (SELECT 1 FROM realtime.messages
                                  WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-000000000001' AND payload->>'id' = '9103') THEN
    RAISE EXCEPTION 'FAIL: an ephemeral reply reached % topics, not just its recipient''s', v_heard;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-000000000001' AND event = 'dm'
                    AND payload->>'id' = '8101' AND payload->>'sender_id' = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: a DM was not told to its recipient';
  END IF;
  -- 039: the sender's other devices hear it too, under a name no app reads
  -- as mail, and an edit reaches both people.
  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-000000000002' AND event = 'dm_sent'
                    AND payload->>'id' = '8101'
                    AND payload->>'recipient_id' = '11111111-aaaa-4aaa-8aaa-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a DM was not told to its sender''s devices';
  END IF;
  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-000000000002' AND event = 'dm'
                AND payload->>'id' = '8101') THEN
    RAISE EXCEPTION 'FAIL: a DM was told to its sender as mail';
  END IF;
  SELECT count(DISTINCT topic) INTO v_heard FROM realtime.messages
   WHERE event = 'dm_changed' AND payload->>'message_id' = '8101'
     AND topic IN ('user:11111111-aaaa-4aaa-8aaa-000000000001',
                   'user:11111111-aaaa-4aaa-8aaa-000000000002');
  IF v_heard <> 2 THEN
    RAISE EXCEPTION 'FAIL: a DM edit reached % of its two people', v_heard;
  END IF;

  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE payload ? 'ciphertext' AND payload->>'id' IN ('9101', '9102', '9103', '8101')) THEN
    RAISE EXCEPTION 'FAIL: a broadcast carried a message body';
  END IF;
  RAISE NOTICE 'ok  each write is told once, to exactly the topic that may hear it';
END $$;

-- ---------- and a seat at a private table is news to whoever got it (023) ----------
-- 017 announces `channels` when the `channels` row moves. Handing somebody a
-- seat moves no such row — it writes `channel_members` — so before 023 the
-- new member's sidebar did not know until the app was restarted. Verified
-- that way before this was written: fifteen seconds, nothing, then it
-- appeared on the next launch.

RESET ROLE;

DO $$
DECLARE
  v_chan UUID := 'aaaa1111-0000-4000-8000-0000000000ff';  -- the private one
  v_them UUID := '11111111-aaaa-4aaa-8aaa-000000000003';
  v_since BIGINT;
  v_told  INTEGER;
BEGIN
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime has never run here — nothing to deliver from';
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM channel_members
              WHERE channel_id = v_chan AND user_id = v_them) THEN
    RAISE EXCEPTION 'FAIL: they already hold the seat; this proves nothing';
  END IF;

  SELECT count(*) INTO v_since FROM realtime.messages
   WHERE topic = 'user:' || v_them AND event = 'me';

  INSERT INTO channel_members (channel_id, user_id) VALUES (v_chan, v_them);

  SELECT count(*) - v_since INTO v_told FROM realtime.messages
   WHERE topic = 'user:' || v_them AND event = 'me';
  IF v_told <> 1 THEN
    RAISE EXCEPTION 'FAIL: gaining a seat told them % times, expected once', v_told;
  END IF;

  -- `me` is what the client already re-reads the whole server on, so a seat
  -- gained arrives the same way a ban does. It must not go to the server's
  -- topic: this is one person's news, and the one person it is for is
  -- precisely the one whose last read could not see the channel.
  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE topic = 'server:aaaa0000-0000-4000-8000-000000000001'
                AND event = 'me') THEN
    RAISE EXCEPTION 'FAIL: one member''s seat was announced to the whole server';
  END IF;

  -- Losing it is the half worth more: a private channel still in the sidebar
  -- after access was taken away is the mistake with consequences.
  SELECT count(*) INTO v_since FROM realtime.messages
   WHERE topic = 'user:' || v_them AND event = 'me';
  DELETE FROM channel_members WHERE channel_id = v_chan AND user_id = v_them;
  SELECT count(*) - v_since INTO v_told FROM realtime.messages
   WHERE topic = 'user:' || v_them AND event = 'me';
  IF v_told <> 1 THEN
    RAISE EXCEPTION 'FAIL: losing a seat told them % times, expected once', v_told;
  END IF;

  RAISE NOTICE 'ok  a seat at a private table, gained or lost, reaches the one it is for';
END $$;

-- ---------- and a bot is told on its own topic (018) ----------
-- A bot is in none of the audiences a member is in: it does not join the
-- server's topic, and a grant is not membership. Everything it may hear has
-- to reach `user:<bot id>` or it goes back to polling for it.

RESET ROLE;
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
VALUES ('aaaa1111-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-0000000000b0', '11111111-aaaa-4aaa-8aaa-000000000002', 1)
ON CONFLICT DO NOTHING;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

-- Ordinary, addressed, and a button press.
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version)
  VALUES (9201, 'aaaa1111-0000-4000-8000-000000000001', 'watched', 'n', 's', 1);
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version, to_bot)
  VALUES (9202, 'aaaa1111-0000-4000-8000-000000000001', 'modbot: hello', 'n', 's', 1, '11111111-aaaa-4aaa-8aaa-0000000000b0');
-- A press carries an action and no key: `messages_action_shape` says so.
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version,
                      to_bot, is_interaction, action_id)
  VALUES (9203, 'aaaa1111-0000-4000-8000-000000000001', 'pressed', 'n', 's', 0,
          '11111111-aaaa-4aaa-8aaa-0000000000b0', true, 'confirm');

DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;

DO $$
BEGIN
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime has never run here — nothing to deliver from';
    RETURN;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-0000000000b0' AND payload->>'id' = '9201') THEN
    RAISE EXCEPTION 'FAIL: a granted bot was not told of a message in the channel it watches';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-0000000000b0' AND payload->>'id' = '9202') THEN
    RAISE EXCEPTION 'FAIL: a bot was not told of a message addressed to it';
  END IF;

  -- The press is between the presser and the bot, and `messages_select` shows
  -- it to nobody else.
  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE payload->>'id' = '9203' AND topic <> 'user:11111111-aaaa-4aaa-8aaa-0000000000b0') THEN
    RAISE EXCEPTION 'FAIL: a button press was announced beyond the bot it was for';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-0000000000b0' AND payload->>'id' = '9203') THEN
    RAISE EXCEPTION 'FAIL: a bot was not told of a press meant for it';
  END IF;
  RAISE NOTICE 'ok  a bot hears what it watches, what it is asked and what it is pressed';
END $$;

-- 019: `to_bot` is ON DELETE SET NULL, and the press's own row must survive
-- that. Undone immediately — the bot is wanted by the sections below.
DO $$
BEGIN
  BEGIN
    DELETE FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-0000000000b0';
    RAISE EXCEPTION 'undo';
  EXCEPTION
    WHEN raise_exception THEN
      IF SQLERRM <> 'undo' THEN
        RAISE EXCEPTION 'FAIL: removing a bot that was pressed: %', SQLERRM;
      END IF;
    WHEN OTHERS THEN
      RAISE EXCEPTION 'FAIL: removing a bot that was pressed: %', SQLERRM;
  END;
  RAISE NOTICE 'ok  a bot that somebody pressed a button on can still be removed';
END $$;


RESET ROLE;

-- ============================================================
-- 28. The soundboard (library, bits, and the blob behind it)
-- ============================================================
-- A play never touches this database — it is a packet on the call's data
-- channel — so everything there is to protect here is the *library*: who may
-- add to it, who may read it, and whether a deleted clip leaves its bytes
-- lying in a bucket.

RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

DO $$
BEGIN
  IF app.perm('MANAGE_SOUNDBOARD') = 0 OR app.perm('USE_SOUNDBOARD') = 0 THEN
    RAISE EXCEPTION 'FAIL: the soundboard bits are not in perm_bit';
  END IF;
  -- A bit outside `perm_all` is one the role editor masks off, so no role can
  -- ever be given it — a permission that exists and cannot be granted.
  IF (app.perm_all() & app.perm('MANAGE_SOUNDBOARD')) = 0
     OR (app.perm_all() & app.perm('USE_SOUNDBOARD')) = 0 THEN
    RAISE EXCEPTION 'FAIL: a soundboard bit is outside perm_all';
  END IF;
  RAISE NOTICE 'ok  both soundboard bits exist and are grantable';
END $$;

-- Playing is ordinary; adding is not. Beta is the untouched server, so its
-- roles are exactly what `seed_default_roles` made them.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM roles
              WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001'
                AND is_everyone
                AND (permissions & app.perm('USE_SOUNDBOARD')) = 0) THEN
    RAISE EXCEPTION 'FAIL: the baseline cannot use the soundboard';
  END IF;
  IF EXISTS (SELECT 1 FROM roles
              WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001'
                AND is_everyone
                AND (permissions & app.perm('MANAGE_SOUNDBOARD')) <> 0) THEN
    RAISE EXCEPTION 'FAIL: everybody can fill the soundboard';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM roles
                  WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001'
                    AND name = 'Moderator'
                    AND (permissions & app.perm('MANAGE_SOUNDBOARD')) <> 0) THEN
    RAISE EXCEPTION 'FAIL: moderators cannot manage the soundboard';
  END IF;
  RAISE NOTICE 'ok  everybody may press one, a moderator decides what is there';
END $$;

-- ---------- adding one ----------
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

-- Alice is an administrator. She cannot so much as *name* the two stamped
-- columns — there is no grant on them — and what she leaves out is filled in
-- for her, which is the half a widened grant would have to fall back on.
DO $$
DECLARE v_row soundboard_sounds%ROWTYPE;
BEGIN
  BEGIN
    INSERT INTO soundboard_sounds
           (server_id, created_by, name, object_path, duration_ms, bytes)
    VALUES ('bbbb0000-0000-4000-8000-000000000001',
            '11111111-aaaa-4aaa-8aaa-000000000002',
            'not-mine',
            'bbbb0000-0000-4000-8000-000000000001/x.audio', 100, 100);
    RAISE EXCEPTION 'FAIL: a client named the columns the server stamps';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  INSERT INTO soundboard_sounds (name, emoji, object_path, duration_ms, bytes)
  VALUES ('airhorn', '📯',
          'aaaa0000-0000-4000-8000-000000000001/horn.audio', 1200, 9000);

  SELECT * INTO v_row FROM soundboard_sounds WHERE name = 'airhorn';
  IF v_row.server_id <> 'aaaa0000-0000-4000-8000-000000000001' THEN
    RAISE EXCEPTION 'FAIL: a clip was not hung on its author''s server';
  END IF;
  IF v_row.created_by <> '11111111-aaaa-4aaa-8aaa-000000000001' THEN
    RAISE EXCEPTION 'FAIL: a clip was not signed with its author''s name';
  END IF;
  RAISE NOTICE 'ok  an admin adds a clip, and the server and author are stamped';
END $$;

-- The clip has to live in this server's own folder. A row naming Beta's object
-- could never be played from Alpha, but it would count as a reference and keep
-- a clip Beta had deleted on disk past every sweep.
DO $$
BEGIN
  BEGIN
    INSERT INTO soundboard_sounds (name, object_path, duration_ms, bytes)
    VALUES ('borrowed', 'bbbb0000-0000-4000-8000-000000000001/theirs.audio', 500, 400);
    RAISE EXCEPTION 'FAIL: a clip was hung on another server''s object';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a clip names its own server''s object and no other';
END $$;

-- Bob holds no role at all, so he is the baseline and nothing more.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO soundboard_sounds (name, object_path, duration_ms, bytes)
    VALUES ('bob-was-here',
            'aaaa0000-0000-4000-8000-000000000001/bob.audio', 500, 400);
    RAISE EXCEPTION 'FAIL: a plain member filled the soundboard';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    DELETE FROM soundboard_sounds WHERE name = 'airhorn';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF NOT EXISTS (SELECT 1 FROM soundboard_sounds WHERE name = 'airhorn') THEN
    RAISE EXCEPTION 'FAIL: a plain member deleted a clip';
  END IF;

  -- ...but he can see it, which is the point of a soundboard.
  IF NOT EXISTS (SELECT 1 FROM soundboard_sounds WHERE name = 'airhorn') THEN
    RAISE EXCEPTION 'FAIL: a member cannot read the soundboard';
  END IF;
  RAISE NOTICE 'ok  a member reads the library and cannot write to it';
END $$;

-- The bytes cannot be swapped out from under a cached clip: `object_path` has
-- no UPDATE grant, so this is refused by the grant rather than by a policy.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    UPDATE soundboard_sounds
       SET object_path = 'aaaa0000-0000-4000-8000-000000000001/swapped.audio'
     WHERE name = 'airhorn';
    RAISE EXCEPTION 'FAIL: a clip was repointed at other bytes';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  -- Renaming is fine, and is the reason there is an UPDATE grant at all.
  UPDATE soundboard_sounds SET name = 'air horn' WHERE name = 'airhorn';
  RAISE NOTICE 'ok  a clip can be renamed and cannot be repointed';
END $$;

-- ---------- a plain name (036) ----------
-- Alice (admin of Alpha) may add clips; the folder rule is tested above, and
-- this is the rest of the name.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
DO $$
DECLARE
  v_bad TEXT;
BEGIN
  FOREACH v_bad IN ARRAY ARRAY[
    'aaaa0000-0000-4000-8000-000000000001/..\..\evil.audio',
    'aaaa0000-0000-4000-8000-000000000001/a..b.audio',
    'aaaa0000-0000-4000-8000-000000000001/.hidden',
    'aaaa0000-0000-4000-8000-000000000001/sub/dir.audio',
    'aaaa0000-0000-4000-8000-000000000001/',
    'aaaa0000-0000-4000-8000-000000000001/sp ace.audio',
    'aaaa0000-0000-4000-8000-000000000001/' || repeat('a', 129)
  ] LOOP
    BEGIN
      INSERT INTO soundboard_sounds (name, object_path, duration_ms, bytes)
      VALUES ('odd-' || left(md5(v_bad), 8), v_bad, 500, 400);
      RAISE EXCEPTION 'FAIL: a clip named % was taken', v_bad;
    EXCEPTION WHEN check_violation THEN NULL;
    END;
  END LOOP;

  INSERT INTO soundboard_sounds (name, object_path, duration_ms, bytes)
  VALUES ('plain-36', 'aaaa0000-0000-4000-8000-000000000001/0123456789abcdef01234567.audio',
          500, 400);
  -- Out again, so the ceiling below counts what it always did.
  DELETE FROM soundboard_sounds WHERE name = 'plain-36';
  RAISE NOTICE 'ok  a clip''s name is one plain name, and the app''s own names pass';
END $$;

-- ---------- another server's library ----------
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM soundboard_sounds
              WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a member of Beta read Alpha''s soundboard';
  END IF;
  RAISE NOTICE 'ok  a soundboard stops at its own server';
END $$;

-- ---------- the ceiling ----------
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

DO $$
DECLARE i INTEGER;
BEGIN
  FOR i IN 1..(app.soundboard_max() - 1) LOOP
    INSERT INTO soundboard_sounds
           (server_id, name, object_path, duration_ms, bytes)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'filler-' || i,
            'aaaa0000-0000-4000-8000-000000000001/f' || i || '.audio', 100, 100);
  END LOOP;

  BEGIN
    INSERT INTO soundboard_sounds
           (server_id, name, object_path, duration_ms, bytes)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'one-too-many',
            'aaaa0000-0000-4000-8000-000000000001/over.audio', 100, 100);
    RAISE EXCEPTION 'FAIL: the soundboard went past its ceiling';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%soundboard_full%' THEN RAISE; END IF;
  END;

  -- A full board on one server is not a full board on the next.
  INSERT INTO soundboard_sounds
         (server_id, name, object_path, duration_ms, bytes)
  VALUES ('bbbb0000-0000-4000-8000-000000000001', 'beta-clip',
          'bbbb0000-0000-4000-8000-000000000001/b.audio', 100, 100);
  RAISE NOTICE 'ok  a server holds app.soundboard_max() clips and no more';
END $$;

-- ---------- the row goes, and the bytes are not this schema's to take ----------
-- This used to assert the opposite, and passed while the feature was broken.
-- A trigger on the row did `DELETE FROM storage.objects`; against a real
-- stack Storage's own `protect_objects_delete` refuses that and took the
-- whole DELETE down with it, so a clip could not be removed at all. Nothing
-- here could see it, because the scratch database's `storage.objects` is a
-- plain table from `scratch_db.sh` with none of Storage's guards on it.
--
-- So the assertion is inverted on purpose: the row leaves the object alone,
-- and the client finishes the job through the Storage API. If a future
-- trigger starts reaching into that table again, this fails and says why.
DO $$
BEGIN
  INSERT INTO storage.objects (bucket_id, name, metadata)
  VALUES ('soundboard',
          'aaaa0000-0000-4000-8000-000000000001/horn.audio',
          '{"size": 9000}'::jsonb);

  DELETE FROM soundboard_sounds WHERE name = 'air horn';

  IF NOT EXISTS (SELECT 1 FROM storage.objects
                  WHERE bucket_id = 'soundboard'
                    AND name = 'aaaa0000-0000-4000-8000-000000000001/horn.audio') THEN
    RAISE EXCEPTION
      'FAIL: something in the schema deleted a storage object. Storage '
      'refuses that against a real stack, and it would orphan the bytes '
      'even where it works — the client uses the Storage API.';
  END IF;
  RAISE NOTICE 'ok  removing a clip leaves storage.objects to the Storage API';
END $$;

-- ---------- and the sweep is what comes back for them ----------
-- Leaving the bytes to the Storage API is only half an answer: something has
-- to be holding the list. The sweep used to look at `chat-%` and nothing else,
-- so a deleted clip's blob and every avatar anybody had ever replaced stayed
-- on the operator's disk for good. Both are unreferenced the moment their row
-- stops naming them, which is the same question the chat half already asked.
DO $$
DECLARE v_orphans TEXT[];
BEGIN
  -- Old enough to be past the grace period: a blob is always uploaded before
  -- the row that names it, here as everywhere else.
  UPDATE storage.objects SET created_at = now() - interval '2 hours'
   WHERE bucket_id = 'soundboard'
     AND name = 'aaaa0000-0000-4000-8000-000000000001/horn.audio';

  INSERT INTO storage.objects (bucket_id, name, metadata, created_at)
  VALUES ('avatars', '11111111-aaaa-4aaa-8aaa-000000000002/old.img',
          '{"size": 2000}'::jsonb, now() - interval '2 hours'),
         ('avatars', '11111111-aaaa-4aaa-8aaa-000000000002/current.img',
          '{"size": 2000}'::jsonb, now() - interval '2 hours');
  UPDATE users SET avatar_path = '11111111-aaaa-4aaa-8aaa-000000000002/current.img'
   WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';

  SELECT array_agg(object_name ORDER BY object_name)
    INTO v_orphans FROM app.orphaned_attachments()
   WHERE bucket IN ('avatars', 'soundboard');

  IF NOT ('aaaa0000-0000-4000-8000-000000000001/horn.audio' = ANY(v_orphans)) THEN
    RAISE EXCEPTION 'FAIL: a clip nobody references is not swept';
  END IF;
  IF NOT ('11111111-aaaa-4aaa-8aaa-000000000002/old.img' = ANY(v_orphans)) THEN
    RAISE EXCEPTION 'FAIL: a replaced avatar is not swept';
  END IF;
  -- The one somebody's row still points at has to survive, or changing your
  -- picture would delete it a moment later.
  IF '11111111-aaaa-4aaa-8aaa-000000000002/current.img' = ANY(v_orphans) THEN
    RAISE EXCEPTION 'FAIL: the avatar in use was swept';
  END IF;
  RAISE NOTICE 'ok  and the sweep collects it, and the avatar nobody wears';
END $$;

-- ---------- and nothing piles up while it waits for one ----------
-- The sweep runs on a clock. `avatars` is outside the byte cap in 006 and its
-- write policy asks only that the folder is the caller's own id, so a member
-- who wanted to fill the disk between two sweeps could. Measured before this
-- existed: 200 objects, 400 MB, one member, nothing refused.
DO $$
DECLARE v_held INT;
BEGIN
  FOR i IN 1..app.avatars_per_member() LOOP
    BEGIN
      INSERT INTO storage.objects (bucket_id, name, metadata)
      VALUES ('avatars',
              '11111111-aaaa-4aaa-8aaa-000000000003/' || i || '.img',
              '{"size": 2097152}'::jsonb);
    EXCEPTION WHEN OTHERS THEN
      RAISE EXCEPTION 'FAIL: refused avatar % of %, under the ceiling',
        i, app.avatars_per_member();
    END;
  END LOOP;

  BEGIN
    INSERT INTO storage.objects (bucket_id, name, metadata)
    VALUES ('avatars', '11111111-aaaa-4aaa-8aaa-000000000003/over.img',
            '{"size": 2097152}'::jsonb);
    RAISE EXCEPTION 'FAIL: a member may hold avatars without bound';
  EXCEPTION WHEN raise_exception OR disk_full THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;

  SELECT count(*) INTO v_held FROM storage.objects
   WHERE bucket_id = 'avatars'
     AND (storage.foldername(name))[1] = '11111111-aaaa-4aaa-8aaa-000000000003';
  IF v_held <> app.avatars_per_member() THEN
    RAISE EXCEPTION 'FAIL: held % avatars, ceiling is %',
      v_held, app.avatars_per_member();
  END IF;

  -- One member's ceiling is not another's.
  INSERT INTO storage.objects (bucket_id, name, metadata)
  VALUES ('avatars', '11111111-aaaa-4aaa-8aaa-000000000001/mine.img',
          '{"size": 2000}'::jsonb);
  RAISE NOTICE 'ok  a member holds app.avatars_per_member() avatars and no more';
END $$;

DELETE FROM storage.objects WHERE bucket_id = 'avatars';
UPDATE users SET avatar_path = NULL;

-- Cleared, so the sections after this one start from the library they expect.
DELETE FROM soundboard_sounds;

-- ============================================================
-- 18c. Where a call is held
-- ============================================================
-- A server's LiveKit nodes, who may change them, and the rule that a room
-- cannot move once it exists.

-- The mirror first: every server got a default node from its `livekit_url`,
-- without anybody inserting one.
RESET ROLE;
DO $$
DECLARE
  v_url   TEXT;
  v_count INTEGER;
BEGIN
  SELECT count(*) INTO v_count FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001';
  IF v_count <> 1 THEN
    RAISE EXCEPTION 'FAIL: Alpha has % default nodes, wanted 1', v_count;
  END IF;

  SELECT url INTO v_url FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;
  IF v_url <> 'ws://lan.test:7880' THEN
    RAISE EXCEPTION 'FAIL: the default node is %, not the server url', v_url;
  END IF;

  -- And it follows the column rather than drifting from it.
  UPDATE servers SET livekit_url = 'ws://lan.test:7999'
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  SELECT url INTO v_url FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;
  IF v_url <> 'ws://lan.test:7999' THEN
    RAISE EXCEPTION 'FAIL: the default node did not follow livekit_url, is %', v_url;
  END IF;
  UPDATE servers SET livekit_url = 'ws://lan.test:7880'
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

  RAISE NOTICE 'ok  every server has a default node, and it is its livekit_url';
END $$;

-- Renaming it sticks, including across a change of address. The label is the
-- operator's — "Default" is only what it is born as, and the node every
-- server has is the one most likely to need a real name — so the mirror must
-- carry the URL and nothing else.
DO $$
DECLARE
  v_label TEXT;
  v_url   TEXT;
BEGIN
  UPDATE livekit_nodes SET label = 'Frankfurt'
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;

  UPDATE servers SET livekit_url = 'ws://lan.test:7001'
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

  SELECT label, url INTO v_label, v_url FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;

  IF v_label <> 'Frankfurt' THEN
    RAISE EXCEPTION 'FAIL: the mirror overwrote the operator''s name with %', v_label;
  END IF;
  IF v_url <> 'ws://lan.test:7001' THEN
    RAISE EXCEPTION 'FAIL: the mirror did not carry the new address, is %', v_url;
  END IF;

  UPDATE servers SET livekit_url = 'ws://lan.test:7880'
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  UPDATE livekit_nodes SET label = 'Default'
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;

  RAISE NOTICE 'ok  the default node can be renamed, and keeps its name';
END $$;

-- It cannot be deleted while the server it mirrors is there: the column would
-- then name an address absent from the list.
DO $$
BEGIN
  BEGIN
    DELETE FROM livekit_nodes
     WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;
    RAISE EXCEPTION 'FAIL: the default node was deleted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%default_node_undeletable%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  the default node cannot be deleted out from under the column';
END $$;

-- A second node, added by an admin. Alice is one.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
DECLARE v_id UUID;
BEGIN
  v_id := (add_voice_region('Singapore', 'ws://sg.test:7880', 'APIsg', 'secret-sg') ->> 'id')::UUID;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'FAIL: an admin could not add a node';
  END IF;
  RAISE NOTICE 'ok  an admin adds a node, with the key it signs with';
END $$;

-- And the add survives its own commit. The key check is deferred, so it runs
-- at COMMIT — after `add_voice_region` has returned, as the caller rather than
-- the function's owner — and this suite never commits. Firing it here, still
-- as Alice, is what COMMIT does; a rename queues the same check.
SET CONSTRAINTS livekit_nodes_require_key IMMEDIATE;
UPDATE livekit_nodes SET label = 'Singapore' WHERE label = 'Singapore';
SET CONSTRAINTS livekit_nodes_require_key IMMEDIATE;
SET CONSTRAINTS livekit_nodes_require_key DEFERRED;
DO $$ BEGIN RAISE NOTICE 'ok  adding and renaming a region pass the key check at commit'; END $$;

-- And cannot add one without a key. Both halves are required by the function,
-- and the node on its own is refused by the deferred trigger even if the
-- function is gone round — which is the rule that matters, because a region
-- with no key of its own would quietly use the server's.
DO $$
BEGIN
  BEGIN
    PERFORM add_voice_region('Nowhere', 'ws://nowhere.test:7880', '', '');
    RAISE EXCEPTION 'FAIL: a region was added with no key';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    INSERT INTO livekit_nodes (server_id, label, url)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'Nowhere', 'ws://nowhere.test:7880');
    RAISE EXCEPTION 'FAIL: a bare node insert was accepted';
  EXCEPTION
    -- A member reaches the grant first; the admin this runs as reaches the
    -- trigger. Either answer is the table refusing a region with no key.
    WHEN insufficient_privilege THEN NULL;
    WHEN check_violation THEN NULL;
  END;

  RAISE NOTICE 'ok  a region cannot exist without a key of its own';
END $$;

-- Bob is an ordinary member: he reads the list and cannot touch it.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_count INTEGER;
BEGIN
  SELECT count(*) INTO v_count FROM livekit_nodes;
  IF v_count <> 2 THEN
    RAISE EXCEPTION 'FAIL: a member sees % nodes on their server, wanted 2', v_count;
  END IF;

  BEGIN
    PERFORM add_voice_region('Bobsville', 'ws://bob.test:7880', 'APIbob', 'secret-bob');
    RAISE EXCEPTION 'FAIL: a member added a node';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Nobody repoints one by the table since 079, an admin neither: the key
  -- has to move with it (`move_voice_region`).
  BEGIN
    UPDATE livekit_nodes SET url = 'ws://bob.test:7880' WHERE label = 'Singapore';
    RAISE EXCEPTION 'FAIL: a member repointed a node';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM move_voice_region((SELECT id FROM livekit_nodes WHERE label = 'Singapore'),
                              'ws://bob.test:7880', 'APIbob', 'secret-bob');
    RAISE EXCEPTION 'FAIL: a member moved a node';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  RAISE NOTICE 'ok  a member reads the node list and cannot write to it';
END $$;

-- Nothing of another server's, either — the node list is per server like
-- everything else here.
DO $$
DECLARE v_count INTEGER;
BEGIN
  SELECT count(*) INTO v_count FROM livekit_nodes
   WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001';
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'FAIL: Alpha''s member saw Beta''s nodes';
  END IF;
  RAISE NOTICE 'ok  a node list stops at its own server';
END $$;

-- ── A region's own LiveKit key ──────────────────────────────
-- One pair per server was the first design: every node carried the same key,
-- so a box compromised in the cheapest region could mint tokens for the room
-- on any other, including the server's own. Every added region now holds its
-- own pair, in a table no client may read, written only through the
-- admin-checked functions that put it there.

-- Alice is an admin.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
DECLARE
  v_sg UUID;
  v_n  INTEGER;
BEGIN
  SELECT id INTO v_sg FROM livekit_nodes WHERE label = 'Singapore';

  -- Rotating it is a replacement, one box at a time, and the writer never
  -- gets to see what is stored.
  PERFORM set_voice_region_credentials(v_sg, 'APIsg2', 'secret-sg2');

  BEGIN
    SELECT count(*) INTO v_n FROM livekit_node_secrets;
    RAISE EXCEPTION 'FAIL: an admin read the region key table';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  RAISE NOTICE 'ok  an admin rotates a region key without ever seeing one';
END $$;

-- The default region is refused one: it *is* the server's LiveKit, so its key
-- is `server_secrets` and two places to write one value is a way for them to
-- disagree. Half a pair is refused too, and so is a stranger's node.
DO $$
DECLARE
  v_sg  UUID;
  v_def UUID;
BEGIN
  SELECT id INTO v_sg  FROM livekit_nodes WHERE label = 'Singapore';
  SELECT id INTO v_def FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;

  BEGIN
    PERFORM set_voice_region_credentials(v_def, 'APIdef', 'secret-def');
    RAISE EXCEPTION 'FAIL: the default region took a key of its own';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    PERFORM set_voice_region_credentials(v_sg, 'APIsg', NULL);
    RAISE EXCEPTION 'FAIL: half a key pair was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    PERFORM set_voice_region_credentials('99999999-0000-4000-8000-000000000009',
                                         'APIx', 'secret-x');
    RAISE EXCEPTION 'FAIL: a stranger''s node was given a key';
  EXCEPTION WHEN no_data_found THEN NULL;
  END;

  RAISE NOTICE 'ok  the default region, half a pair and a stranger''s node are all refused';
END $$;

-- 079: a region's address moves only with its key, and no address that
-- points inside the server is taken on any path.
DO $$
DECLARE
  v_sg  UUID;
  v_def UUID;
  v_got JSONB;
  v_url TEXT;
BEGIN
  SELECT id, url INTO v_sg, v_url FROM livekit_nodes WHERE label = 'Singapore';
  SELECT id INTO v_def FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;

  BEGIN
    UPDATE livekit_nodes SET url = 'wss://elsewhere.test' WHERE id = v_sg;
    RAISE EXCEPTION 'FAIL: an admin repointed a region without its key';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM move_voice_region(v_sg, 'wss://elsewhere.test', 'APIsg3', NULL);
    RAISE EXCEPTION 'FAIL: a region moved with half a key';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    PERFORM move_voice_region(v_def, 'wss://elsewhere.test', 'APIsg3', 'secret-sg3');
    RAISE EXCEPTION 'FAIL: the default region moved apart from the server';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    PERFORM move_voice_region('99999999-0000-4000-8000-000000000009',
                              'wss://elsewhere.test', 'APIx', 'secret-x');
    RAISE EXCEPTION 'FAIL: a stranger''s node moved';
  EXCEPTION WHEN no_data_found THEN NULL;
  END;

  -- Inside addresses, on the move and the add alike.
  FOR v_url IN SELECT unnest(ARRAY[
    'ws://kong:8000', 'ws://localhost:7880', 'ws://127.0.0.1:7880', 'ws://127.1',
    'ws://0.0.0.0', 'ws://169.254.169.254', 'ws://[::1]:7880', 'ws://[fe80::1]',
    'ws://[::ffff:127.0.0.1]', 'ws://0x7f.0.0.1', 'ws://2130706433',
    'ws://user@127.0.0.1', 'ws://x@good.test', 'ws://lk.localhost'])
  LOOP
    BEGIN
      PERFORM move_voice_region(v_sg, v_url, 'APIsg3', 'secret-sg3');
      RAISE EXCEPTION 'FAIL: a region moved to %', v_url;
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
      PERFORM add_voice_region('Inside', v_url, 'APIin', 'secret-in');
      RAISE EXCEPTION 'FAIL: a region was added at %', v_url;
    EXCEPTION WHEN check_violation THEN NULL;
    END;
  END LOOP;

  -- A LAN address and a public one are fine.
  v_got := move_voice_region(v_sg, 'ws://192.168.1.6:7890', 'APIsg3', 'secret-sg3');
  IF v_got->>'url' <> 'ws://192.168.1.6:7890' OR (v_got->>'is_default')::boolean THEN
    RAISE EXCEPTION 'FAIL: a move answered %', v_got;
  END IF;
  v_got := move_voice_region(v_sg, 'wss://sg.example.com', 'APIsg4', 'secret-sg4');
  IF v_got->>'url' <> 'wss://sg.example.com' THEN
    RAISE EXCEPTION 'FAIL: a move answered %', v_got;
  END IF;
  -- And the label is still the table's.
  UPDATE livekit_nodes SET label = 'Singapore' WHERE id = v_sg;
  RAISE NOTICE 'ok  a region moves only with its key, and never inside the server (079)';
END $$;

-- The default follows the server's address, and is held to the same rule.
RESET ROLE;
DO $$
BEGIN
  BEGIN
    UPDATE servers SET livekit_url = 'ws://kong:8000'
     WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: the default region followed the server inside';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  the default region is refused an inside address too (079)';
END $$;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

-- A member cannot set one, admin-only being enforced by the function itself:
-- SECURITY DEFINER means no policy is standing behind it.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_sg UUID;
BEGIN
  SELECT id INTO v_sg FROM livekit_nodes WHERE label = 'Singapore';
  BEGIN
    PERFORM set_voice_region_credentials(v_sg, 'APIbob', 'secret-bob');
    RAISE EXCEPTION 'FAIL: a member set a region''s credentials';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a member cannot give a region a key';
END $$;

-- The key cannot be taken away while the region is there — that would leave
-- it running on the server's pair with nothing said — and it goes with the
-- region when the region goes.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v_sg UUID;
  v_n  INTEGER;
BEGIN
  SELECT id INTO v_sg FROM livekit_nodes WHERE label = 'Singapore';

  RESET ROLE;
  BEGIN
    DELETE FROM livekit_node_secrets WHERE node_id = v_sg;
    RAISE EXCEPTION 'FAIL: a region gave up its key and kept running';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  DELETE FROM livekit_nodes WHERE id = v_sg;
  SELECT count(*) INTO v_n FROM livekit_node_secrets WHERE node_id = v_sg;
  IF v_n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a removed region left its key behind';
  END IF;

  -- Put it back for the tests below, the only way there is.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  SET LOCAL ROLE authenticated;
  PERFORM add_voice_region('Singapore', 'ws://sg.test:7880', 'APIsg', 'secret-sg');
  RESET ROLE;

  RAISE NOTICE 'ok  a region''s key cannot be dropped, and goes with the region';
END $$;

-- The claim. Automatic, with nothing pinned, takes the caller's suggestion.
RESET ROLE;
DO $$
DECLARE
  v_sg   UUID;
  v_def  UUID;
  v_got  UUID;
  v_url  TEXT;
BEGIN
  SELECT id INTO v_sg  FROM livekit_nodes WHERE label = 'Singapore';
  SELECT id INTO v_def FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;

  SELECT c.id, c.url INTO v_got, v_url
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', v_sg) c;
  IF v_got <> v_sg THEN
    RAISE EXCEPTION 'FAIL: the caller''s suggestion was not taken';
  END IF;
  IF v_url <> 'ws://sg.test:7880' THEN
    RAISE EXCEPTION 'FAIL: the claim answered with url %', v_url;
  END IF;

  -- And the second person joins the first person's room, whatever they
  -- themselves measured. This is the rule the whole table exists for.
  SELECT c.id INTO v_got
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', v_def) c;
  IF v_got <> v_sg THEN
    RAISE EXCEPTION 'FAIL: a second caller moved a live room';
  END IF;

  -- Even pinning it somewhere else does not move a call that is already up.
  UPDATE channels SET livekit_node_id = v_def
   WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
  SELECT c.id INTO v_got
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', NULL) c;
  IF v_got <> v_sg THEN
    RAISE EXCEPTION 'FAIL: repinning moved a live room';
  END IF;

  RAISE NOTICE 'ok  the first caller decides, and a live room never moves';

  -- Once the call ends, the pin is what answers.
  PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);
  SELECT c.id INTO v_got
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', v_sg) c;
  IF v_got <> v_def THEN
    RAISE EXCEPTION 'FAIL: a pinned channel ignored its pin';
  END IF;
  RAISE NOTICE 'ok  a pin outranks what the caller measured';

  -- Unpinned and with nothing suggested, the default answers.
  PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);
  UPDATE channels SET livekit_node_id = NULL
   WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
  SELECT c.id INTO v_got
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', NULL) c;
  IF v_got <> v_def THEN
    RAISE EXCEPTION 'FAIL: nothing suggested did not fall back to the default';
  END IF;

  -- A node belonging to somebody else is a suggestion, not an instruction.
  PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);
  SELECT c.id INTO v_got
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001',
                              '99999999-0000-4000-8000-000000000009') c;
  IF v_got <> v_def THEN
    RAISE EXCEPTION 'FAIL: an unknown node id was accepted';
  END IF;
  PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);

  RAISE NOTICE 'ok  the default answers when nothing else does, and a strange node does not';
END $$;

-- The pin is skipped on request, and only on request. This is what lets a
-- caller that has just found the pinned region unreachable fall back to
-- automatic *for that attempt* while the pin itself stays put — an operator's
-- decision is not rewritten because their box was down for ten minutes.
DO $$
DECLARE
  v_sg  UUID;
  v_def UUID;
  v_got UUID;
  v_pin UUID;
BEGIN
  SELECT id INTO v_sg  FROM livekit_nodes WHERE label = 'Singapore';
  SELECT id INTO v_def FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;

  UPDATE channels SET livekit_node_id = v_sg
   WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
  PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);

  SELECT c.id INTO v_got
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', NULL, true) c;
  IF v_got <> v_def THEN
    RAISE EXCEPTION 'FAIL: ignoring the pin did not fall back to the default';
  END IF;

  SELECT livekit_node_id INTO v_pin FROM channels
   WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
  IF v_pin <> v_sg THEN
    RAISE EXCEPTION 'FAIL: falling back rewrote the pin';
  END IF;

  -- And the next call, asked normally, goes back to the pin.
  PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);
  SELECT c.id INTO v_got
    FROM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', NULL) c;
  IF v_got <> v_sg THEN
    RAISE EXCEPTION 'FAIL: the pin did not take effect again';
  END IF;

  PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);
  UPDATE channels SET livekit_node_id = NULL
   WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
  RAISE NOTICE 'ok  a pin can be skipped for one call without being changed';
END $$;

-- Removing a node returns its channels to automatic rather than leaving them
-- pointing at nothing.
DO $$
DECLARE
  v_sg  UUID;
  v_pin UUID;
BEGIN
  SELECT id INTO v_sg FROM livekit_nodes WHERE label = 'Singapore';
  UPDATE channels SET livekit_node_id = v_sg
   WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
  DELETE FROM livekit_nodes WHERE id = v_sg;
  SELECT livekit_node_id INTO v_pin FROM channels
   WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
  IF v_pin IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a channel still points at a deleted node';
  END IF;
  RAISE NOTICE 'ok  deleting a node returns its channels to automatic';
END $$;

-- And neither helper is callable by a member: choosing where everybody
-- else's call is held is not a member's to do.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  BEGIN
    PERFORM app.claim_voice_node('aaaa1111-0000-4000-8000-000000000001', NULL);
    RAISE EXCEPTION 'FAIL: a member claimed a voice node';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM app.release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);
    RAISE EXCEPTION 'FAIL: a member released a voice node';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  -- Nor through the faces in `public`, which exist for PostgREST's benefit
  -- and not as a way round the revoke above.
  BEGIN
    PERFORM claim_voice_node('aaaa1111-0000-4000-8000-000000000001', NULL);
    RAISE EXCEPTION 'FAIL: a member claimed a voice node through public';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM release_voice_node(ARRAY['aaaa1111-0000-4000-8000-000000000001']::UUID[]);
    RAISE EXCEPTION 'FAIL: a member released a voice node through public';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  neither voice-node helper is a member''s to call';
END $$;

RESET ROLE;

-- A channel is pinned to one of its own server's regions and no other. The
-- foreign key only says the node exists, and a project holds many servers:
-- Alice pinning Alpha's channel to a region Beta added would open every call
-- there on Beta's box, signed with Beta's key.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_beta UUID;
BEGIN
  SELECT id INTO v_beta FROM livekit_nodes
   WHERE server_id = 'bbbb0000-0000-4000-8000-000000000001' AND is_default;

  SET LOCAL ROLE authenticated;
  BEGIN
    UPDATE channels SET livekit_node_id = v_beta
     WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: a channel was pinned to another server''s region';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  RESET ROLE;

  -- Nor by anybody else: the rule is the data's, not the policy's.
  BEGIN
    UPDATE channels SET livekit_node_id = v_beta
     WHERE id = 'aaaa1111-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: the service role pinned a channel to another server''s region';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  a channel cannot be pinned to another server''s region';
END $$;

-- A channel's id is its LiveKit room name, and a LiveKit shared by two stacks
-- is one namespace: a manager who could copy another stack's channel id into a
-- channel of their own would be handed a token for that stack's call. So the
-- id is the server's to draw, like a message's and an invite's code.
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    INSERT INTO channels (id, server_id, name, channel_type)
    VALUES ('bbbb1111-0000-4000-8000-00000000c0de',
            'aaaa0000-0000-4000-8000-000000000001', 'copied-id', 'voice');
    RAISE EXCEPTION 'FAIL: a manager chose a channel''s id';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO roles (server_id, name, position, is_owner)
    VALUES ('aaaa0000-0000-4000-8000-000000000001', 'second-owner', 1, true);
    RAISE EXCEPTION 'FAIL: an admin made a role and called it the owner''s';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a channel''s id and a role''s ownership are the server''s';
END $$;
RESET ROLE;

-- `channel_manageable_by` is what `move_call` and `delete_channel` ask before
-- touching a room, and it must give `can_manage_channel`'s answer: a public
-- channel answers to MANAGE_CHANNELS, a private one only to its own managers
-- — which is exactly where "admin or channel manager" went wrong.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('aaaa1111-0000-4000-8000-0000000000b0', 'aaaa0000-0000-4000-8000-000000000001',
   'bobs-private-call', 'voice', true);

-- Somebody with no role at all. The fixture members have collected
-- permissions from the sections above, so none of them is "plain" any more.
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-0000000000b1');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id)
VALUES ('11111111-aaaa-4aaa-8aaa-0000000000b1', 'aaaa0000-0000-4000-8000-000000000001',
        'nia', 'Nia', 'pk-nia', 'sid-nia');
SELECT app.sync_permission_cache('11111111-aaaa-4aaa-8aaa-0000000000b1');

DO $$
DECLARE
  c_pub  CONSTANT UUID := 'aaaa1111-0000-4000-8000-000000000001';
  c_priv CONSTANT UUID := 'aaaa1111-0000-4000-8000-0000000000b0';
  alice  CONSTANT UUID := '11111111-aaaa-4aaa-8aaa-000000000001';
  bob    CONSTANT UUID := '11111111-aaaa-4aaa-8aaa-000000000002';
  nia    CONSTANT UUID := '11111111-aaaa-4aaa-8aaa-0000000000b1';
  mal    CONSTANT UUID := '22222222-bbbb-4bbb-8bbb-000000000001';
BEGIN
  IF NOT channel_manageable_by(c_pub, alice) THEN
    RAISE EXCEPTION 'FAIL: an admin may not manage a public channel';
  END IF;
  IF channel_manageable_by(c_pub, nia) THEN
    RAISE EXCEPTION 'FAIL: a plain member may manage a public channel';
  END IF;
  IF NOT channel_manageable_by(c_priv, bob) THEN
    RAISE EXCEPTION 'FAIL: a private channel''s own manager may not manage it';
  END IF;
  IF channel_manageable_by(c_priv, alice) THEN
    RAISE EXCEPTION 'FAIL: a server admin outside a private channel may manage it';
  END IF;
  IF channel_manageable_by(c_pub, mal) THEN
    RAISE EXCEPTION 'FAIL: another server''s member may manage this one''s channel';
  END IF;
  RAISE NOTICE 'ok  channel_manageable_by is can_manage_channel, private channels included';
END $$;

SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM channel_manageable_by('aaaa1111-0000-4000-8000-000000000001',
                                  '11111111-aaaa-4aaa-8aaa-000000000001');
    RAISE EXCEPTION 'FAIL: a member can ask channel_manageable_by about anybody';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  channel_manageable_by is the service role''s alone';
END $$;

RESET ROLE;

-- ============================================================
-- 29. Pins and polls
-- ============================================================
-- Both are written only through functions, because each has a rule no policy
-- can state: pins have a cap, and a vote has to land in an open poll on a real
-- option. So the tests are mostly about what those functions refuse.

RESET ROLE;

INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000f9',
   'aaaa0000-0000-4000-8000-000000000001', 'pinning', 'text');

INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature,
                      key_version)
SELECT 9600 + g, 'aaaa1111-0000-4000-8000-0000000000f9',
       '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1
  FROM generate_series(0, 51) AS g;

INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce,
                         signature, key_version)
VALUES (8601, '11111111-aaaa-4aaa-8aaa-000000000002', '11111111-aaaa-4aaa-8aaa-000000000001', 'c', 'n', 's', 1);

DO $$
BEGIN
  IF (SELECT permissions & app.perm('PIN_MESSAGES') FROM roles
       WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
         AND name = 'Moderator') = 0 THEN
    RAISE EXCEPTION 'FAIL: a new server''s Moderator cannot pin';
  END IF;
  IF (SELECT permissions & app.perm('PIN_MESSAGES') FROM roles
       WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
         AND is_everyone) <> 0 THEN
    RAISE EXCEPTION 'FAIL: everybody may pin by default';
  END IF;
  IF (app.perm_all() & app.perm('PIN_MESSAGES')) = 0 THEN
    RAISE EXCEPTION 'FAIL: PIN_MESSAGES is outside perm_all';
  END IF;
  RAISE NOTICE 'ok  pinning is a Moderator''s by default, and nobody else''s';
END $$;

DO $$
BEGIN
  IF (SELECT permissions & app.perm('CREATE_POLLS') FROM roles
       WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
         AND is_everyone) = 0 THEN
    RAISE EXCEPTION 'FAIL: a new server keeps polls from its members';
  END IF;
  IF (app.perm_all() & app.perm('CREATE_POLLS')) = 0 THEN
    RAISE EXCEPTION 'FAIL: CREATE_POLLS is outside perm_all';
  END IF;
  RAISE NOTICE 'ok  everybody may post a poll by default';
END $$;

-- Taken off @everyone, the bit is what stops the poll; the same member's
-- plain message still goes through.
UPDATE roles SET permissions = permissions & ~app.perm('CREATE_POLLS')
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_everyone;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                          key_version, poll)
    VALUES ('aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1,
            jsonb_build_object('options', 2, 'multiple', false,
                               'closes_at', (now() + interval '1 day')::TEXT));
    RAISE EXCEPTION 'FAIL: a member without CREATE_POLLS posted a poll';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                        key_version)
  VALUES ('aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1);
  RAISE NOTICE 'ok  a poll takes CREATE_POLLS, and a message does not';
END $$;

RESET ROLE;
UPDATE roles SET permissions = permissions | app.perm('CREATE_POLLS')
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_everyone;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM set_pinned('channel', 9600, true);
    RAISE EXCEPTION 'FAIL: a member without PIN_MESSAGES pinned';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_pin' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO message_pins (message_id, channel_id, pinned_by)
    VALUES (9600, 'aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002');
    RAISE EXCEPTION 'FAIL: a member wrote a pin by hand';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  pinning takes PIN_MESSAGES, and the function';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM set_pinned('channel', 9600, true);
  PERFORM set_pinned('channel', 9600, true);
  IF (SELECT count(*) FROM message_pins WHERE message_id = 9600) <> 1 THEN
    RAISE EXCEPTION 'FAIL: the pin did not land once';
  END IF;
  IF (SELECT pinned_by FROM message_pins WHERE message_id = 9600) <> '11111111-aaaa-4aaa-8aaa-000000000001' THEN
    RAISE EXCEPTION 'FAIL: the pin is not credited to whoever pinned it';
  END IF;
  RAISE NOTICE 'ok  an administrator pins, and pinning twice is one pin';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM message_pins WHERE message_id = 9600) THEN
    RAISE EXCEPTION 'FAIL: a member of the channel cannot see its pins';
  END IF;
  RAISE NOTICE 'ok  the channel sees what is pinned in it';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM message_pins WHERE message_id = 9600) THEN
    RAISE EXCEPTION 'FAIL: another server''s member can see a pin';
  END IF;
  BEGIN
    PERFORM set_pinned('channel', 9600, false);
    RAISE EXCEPTION 'FAIL: another server''s member unpinned';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'message_not_found' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  and nobody outside it sees or touches them';
END $$;

-- The cap. Forty-nine more by hand, so the fifty-first is the one refused.
RESET ROLE;
INSERT INTO message_pins (message_id, channel_id, pinned_by)
SELECT 9601 + g, 'aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000001'
  FROM generate_series(0, 48) AS g;
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM set_pinned('channel', 9651, true);
    RAISE EXCEPTION 'FAIL: a fifty-first pin landed';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'pin_limit' THEN RAISE; END IF;
  END;
  -- Re-pinning one already there is not a new pin, and must not trip it.
  PERFORM set_pinned('channel', 9600, true);
  PERFORM set_pinned('channel', 9600, false);
  PERFORM set_pinned('channel', 9651, true);
  IF EXISTS (SELECT 1 FROM message_pins WHERE message_id = 9600)
     OR NOT EXISTS (SELECT 1 FROM message_pins WHERE message_id = 9651) THEN
    RAISE EXCEPTION 'FAIL: unpinning did not make room';
  END IF;
  RAISE NOTICE 'ok  fifty pins a channel, and unpinning makes room';
END $$;

-- ── DMs ─────────────────────────────────────────────────────
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM set_pinned('dm', 8601, true);
  IF (SELECT user_low::TEXT || user_high::TEXT FROM dm_message_pins
       WHERE message_id = 8601) <> '11111111-aaaa-4aaa-8aaa-00000000000111111111-aaaa-4aaa-8aaa-000000000002' THEN
    RAISE EXCEPTION 'FAIL: a DM pin does not name its pair, sorted';
  END IF;
  RAISE NOTICE 'ok  either side of a DM pins, with no permission to hold';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM dm_message_pins WHERE message_id = 8601) THEN
    RAISE EXCEPTION 'FAIL: the other side cannot see the pin';
  END IF;
  PERFORM set_pinned('dm', 8601, false);
  PERFORM set_pinned('dm', 8601, true);
  RAISE NOTICE 'ok  and the other side sees it, and may take it down';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM dm_message_pins WHERE message_id = 8601) THEN
    RAISE EXCEPTION 'FAIL: a third person can see a DM pin';
  END IF;
  BEGIN
    PERFORM set_pinned('dm', 8601, false);
    RAISE EXCEPTION 'FAIL: a third person unpinned a DM';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'message_not_found' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  and nobody else sees or touches a DM''s pins';
END $$;

-- Banned, a member can no longer send a DM, and so can no longer pin one or
-- react to one either: both ring the other side.
RESET ROLE;
UPDATE users SET is_banned = true WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM set_pinned('dm', 8601, false);
    RAISE EXCEPTION 'FAIL: a banned member changed a DM''s pins';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'message_not_found' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO dm_message_reactions (message_id, user_id, emoji)
    VALUES (8601, '11111111-aaaa-4aaa-8aaa-000000000002', '👍');
    RAISE EXCEPTION 'FAIL: a banned member reacted to a DM';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a banned member neither pins nor reacts in a DM';
END $$;

RESET ROLE;
UPDATE users SET is_banned = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002';
SET LOCAL ROLE authenticated;

-- ── Polls ───────────────────────────────────────────────────
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_id BIGINT;
BEGIN
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                        key_version, poll)
  VALUES ('aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1,
          jsonb_build_object('options', 3, 'multiple', false,
                             'closes_at', (now() + interval '1 day')::TEXT))
  RETURNING id INTO v_id;
  PERFORM set_config('rift_test.poll', v_id::TEXT, true);
  RAISE NOTICE 'ok  a member posts a poll';
END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                          key_version, poll)
    VALUES ('aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1,
            jsonb_build_object('options', 3, 'multiple', false,
                               'closes_at', (now() - interval '1 minute')::TEXT));
    RAISE EXCEPTION 'FAIL: a poll that had already closed was posted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'poll_bad_close' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                          key_version, poll)
    VALUES ('aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1,
            jsonb_build_object('options', 3, 'multiple', false,
                               'closes_at', (now() + interval '90 days')::TEXT));
    RAISE EXCEPTION 'FAIL: a poll running for three months was posted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'poll_bad_close' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                          key_version, poll)
    VALUES ('aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1,
            jsonb_build_object('options', 11, 'multiple', false,
                               'closes_at', (now() + interval '1 day')::TEXT));
    RAISE EXCEPTION 'FAIL: a poll with eleven options was posted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                          key_version, poll)
    VALUES ('aaaa1111-0000-4000-8000-0000000000f9', '11111111-aaaa-4aaa-8aaa-000000000002', 'c', 'n', 's', 1,
            jsonb_build_object('options', 2, 'multiple', false,
                               'closes_at', (now() + interval '1 day')::TEXT,
                               'question', 'in the clear'));
    RAISE EXCEPTION 'FAIL: a poll carried a key it has no business carrying';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  a poll''s rules are three keys, closing within a month';
END $$;

DO $$
DECLARE v JSONB;
BEGIN
  v := vote_poll(current_setting('rift_test.poll')::BIGINT, ARRAY[1]::SMALLINT[]);
  IF v -> 'counts' <> '[0, 1, 0]'::jsonb OR (v ->> 'voters')::INT <> 1
     OR v -> 'mine' <> '[1]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: the first vote reads back as %', v;
  END IF;
  RAISE NOTICE 'ok  a vote is counted, and the voter is told it is theirs';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v_id BIGINT := current_setting('rift_test.poll')::BIGINT;
  v    JSONB;
BEGIN
  v := vote_poll(v_id, ARRAY[1]::SMALLINT[]);
  IF v -> 'counts' <> '[0, 2, 0]'::jsonb OR v -> 'mine' <> '[1]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a second voter reads back as %', v;
  END IF;
  IF (SELECT count(*) FROM poll_votes WHERE message_id = v_id) <> 1 THEN
    RAISE EXCEPTION 'FAIL: a member can read somebody else''s ballot';
  END IF;
  BEGIN
    PERFORM vote_poll(v_id, ARRAY[0, 2]::SMALLINT[]);
    RAISE EXCEPTION 'FAIL: two picks on a single-choice poll';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'poll_single_choice' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM vote_poll(v_id, ARRAY[3]::SMALLINT[]);
    RAISE EXCEPTION 'FAIL: a vote for an option that does not exist';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'poll_bad_option' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO poll_votes (message_id, user_id, option) VALUES (v_id, '11111111-aaaa-4aaa-8aaa-000000000001', 2);
    RAISE EXCEPTION 'FAIL: a member wrote a vote by hand';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  -- Changing a vote, then taking it back.
  v := vote_poll(v_id, ARRAY[2]::SMALLINT[]);
  IF v -> 'counts' <> '[0, 1, 1]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a changed vote reads back as %', v;
  END IF;
  v := vote_poll(v_id, ARRAY[]::SMALLINT[]);
  IF v -> 'counts' <> '[0, 1, 0]'::jsonb OR (v ->> 'voters')::INT <> 1
     OR v -> 'mine' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a withdrawn vote reads back as %', v;
  END IF;
  RAISE NOTICE 'ok  counts, never ballots; one pick, a real one, and changeable';
END $$;

-- A poll nobody has voted in, and one voter with two picks: voters are
-- people, not picks (060 counts both in one walk of the votes).
DO $$
DECLARE
  v_id BIGINT;
  v    JSONB;
BEGIN
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature,
                        key_version, poll)
  VALUES ('aaaa1111-0000-4000-8000-0000000000f9', auth.uid(), 'c', 'n', 's', 1,
          jsonb_build_object('options', 4, 'multiple', true,
                             'closes_at', (now() + interval '1 day')::TEXT))
  RETURNING id INTO v_id;
  v := poll_tallies(ARRAY[v_id]) -> v_id::TEXT;
  IF v IS DISTINCT FROM '{"counts": [0, 0, 0, 0], "voters": 0, "mine": []}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a poll nobody voted in reads back as %', v;
  END IF;
  v := vote_poll(v_id, ARRAY[0, 2]::SMALLINT[]);
  IF v IS DISTINCT FROM '{"counts": [1, 0, 1, 0], "voters": 1, "mine": [0, 2]}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: two picks by one voter read back as %', v;
  END IF;
  RAISE NOTICE 'ok  an empty poll counts zeros, and a voter with two picks is one voter';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"22222222-bbbb-4bbb-8bbb-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_id BIGINT := current_setting('rift_test.poll')::BIGINT;
BEGIN
  IF poll_tallies(ARRAY[v_id]) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: another server''s member read a tally';
  END IF;
  BEGIN
    PERFORM vote_poll(v_id, ARRAY[0]::SMALLINT[]);
    RAISE EXCEPTION 'FAIL: another server''s member voted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'poll_not_found' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  and nobody outside the channel reads or votes';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM close_poll(current_setting('rift_test.poll')::BIGINT);
    RAISE EXCEPTION 'FAIL: somebody else closed the poll';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_poll_author' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  only its author ends a poll early';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_id BIGINT := current_setting('rift_test.poll')::BIGINT;
BEGIN
  BEGIN
    UPDATE messages SET ciphertext = 'rewritten' WHERE id = v_id;
    RAISE EXCEPTION 'FAIL: a poll''s words were edited';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'poll_cannot_be_edited' THEN RAISE; END IF;
  END;
  BEGIN
    UPDATE messages SET poll = jsonb_set(poll, '{options}', '2') WHERE id = v_id;
    RAISE EXCEPTION 'FAIL: a poll''s rules were rewritten by hand';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  PERFORM close_poll(v_id);
  BEGIN
    PERFORM vote_poll(v_id, ARRAY[0]::SMALLINT[]);
    RAISE EXCEPTION 'FAIL: a vote landed in a closed poll';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'poll_closed' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  its author ends it, and it takes no more votes';
END $$;

RESET ROLE;

-- ============================================================
-- 30. Reports, time-outs, blocks and who may start a DM
-- ============================================================
-- Six new people on Alpha, so nothing earlier in the suite decides what they
-- may do:
--   r_mod   Moderator            r_amy, r_ben, r_cal, r_dee, r_eve   plain
-- `rift_test.as` is a shorthand for "the next statements run as this member":
-- it sets the claim, and the caller has already done SET LOCAL ROLE.
--
-- The claim outlives RESET ROLE, and `attest_message` stamps whoever it names
-- as the sender of anything inserted — so a fixture written by hand clears it
-- first, or its messages belong to the last member a test pretended to be.

RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);

INSERT INTO auth.users (id) VALUES
  ('11111111-aaaa-4aaa-8aaa-000000000300'), ('11111111-aaaa-4aaa-8aaa-000000000301'),
  ('11111111-aaaa-4aaa-8aaa-000000000302'), ('11111111-aaaa-4aaa-8aaa-000000000303'),
  ('11111111-aaaa-4aaa-8aaa-000000000304'), ('11111111-aaaa-4aaa-8aaa-000000000305');

INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
SELECT ('11111111-aaaa-4aaa-8aaa-00000000030' || n)::UUID,
       'aaaa0000-0000-4000-8000-000000000001',
       name, initcap(name), 'pk-' || name, 'sid-' || name, 'chat-' || name
  FROM (VALUES (0, 'r_mod'), (1, 'r_amy'), (2, 'r_ben'),
               (3, 'r_cal'), (4, 'r_dee'), (5, 'r_eve')) v(n, name);

INSERT INTO member_roles (user_id, role_id)
SELECT '11111111-aaaa-4aaa-8aaa-000000000300', r.id FROM roles r
 WHERE r.server_id = 'aaaa0000-0000-4000-8000-000000000001' AND r.name = 'Moderator';
SELECT app.sync_permission_cache('11111111-aaaa-4aaa-8aaa-000000000300');

CREATE FUNCTION pg_temp.as_member(p_user TEXT) RETURNS VOID LANGUAGE sql AS $$
  SELECT set_config('request.jwt.claims',
    json_build_object('sub', p_user, 'role', 'authenticated')::TEXT, true)
$$;

-- A message from each of amy and ben in #general, to report.
INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature, key_version)
VALUES (9800, 'aaaa1111-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000301', 'sealed-amy', 'n-amy', 's-amy', 1),
       (9801, 'aaaa1111-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000302', 'sealed-ben', 'n-ben', 's-ben', 1);

DO $$
BEGIN
  IF (SELECT permissions & app.perm('REVIEW_REPORTS') FROM roles
       WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Moderator') = 0 THEN
    RAISE EXCEPTION 'FAIL: a new server''s Moderator cannot review reports';
  END IF;
  IF (SELECT permissions & app.perm('REVIEW_REPORTS') FROM roles
       WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_everyone) <> 0 THEN
    RAISE EXCEPTION 'FAIL: everybody reviews reports by default';
  END IF;
  IF (app.perm_all() & app.perm('REVIEW_REPORTS')) = 0 THEN
    RAISE EXCEPTION 'FAIL: REVIEW_REPORTS is outside perm_all';
  END IF;
  RAISE NOTICE 'ok  reviewing reports is a Moderator''s by default, and nobody else''s';
END $$;

-- ---------- banning is BAN_MEMBERS ----------

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');

DO $$
BEGIN
  BEGIN
    PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000301', NULL, NULL, true);
    RAISE EXCEPTION 'FAIL: a Moderator without BAN_MEMBERS banned';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_authorized' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a ban takes BAN_MEMBERS, which Moderator lacks by default';
END $$;

RESET ROLE;
UPDATE roles SET permissions = permissions | app.perm('BAN_MEMBERS')
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Moderator';
-- A second holder of the bit: the peer rule's target.
INSERT INTO member_roles (user_id, role_id)
SELECT '11111111-aaaa-4aaa-8aaa-000000000305', r.id FROM roles r
 WHERE r.server_id = 'aaaa0000-0000-4000-8000-000000000001' AND r.name = 'Moderator';
SELECT app.sync_permission_cache('11111111-aaaa-4aaa-8aaa-000000000305');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');

DO $$
BEGIN
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000304', NULL, NULL, true);
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000304', NULL, NULL, false);
  BEGIN
    PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000305', NULL, NULL, true);
    RAISE EXCEPTION 'FAIL: one moderator banned another';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_ban_peer' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000001', NULL, NULL, true);
    RAISE EXCEPTION 'FAIL: a moderator banned an admin';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_moderate_admin' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  with the bit a moderator bans and unbans, but never a peer or an admin';
END $$;

RESET ROLE;
DELETE FROM member_roles
 WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000305';
SELECT app.sync_permission_cache('11111111-aaaa-4aaa-8aaa-000000000305');
UPDATE roles SET permissions = permissions & ~app.perm('BAN_MEMBERS')
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND name = 'Moderator';

-- ---------- kicking is KICK_MEMBERS, and an invite lifts it ----------
-- r_kim holds a role and a private seat, so the kick has something to take.

RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-000000000309');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000309', 'aaaa0000-0000-4000-8000-000000000001',
        'r_kim', 'Kim', 'pk-r_kim', 'sid-r_kim', 'chat-r_kim');
INSERT INTO roles (id, server_id, name, position, permissions)
VALUES ('aaaa2222-0000-4000-8000-0000000000c1', 'aaaa0000-0000-4000-8000-000000000001',
        'Regular', 50, app.perm('ATTACH_FILES'));
INSERT INTO member_roles (user_id, role_id)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000309', 'aaaa2222-0000-4000-8000-0000000000c1');
INSERT INTO channels (id, server_id, name, channel_type, is_private)
VALUES ('aaaa1111-0000-4000-8000-0000000000e9', 'aaaa0000-0000-4000-8000-000000000001',
        'kim-room', 'text', true);
INSERT INTO channel_members (channel_id, user_id, can_manage) VALUES
  ('aaaa1111-0000-4000-8000-0000000000e9', '11111111-aaaa-4aaa-8aaa-000000000001', true),
  ('aaaa1111-0000-4000-8000-0000000000e9', '11111111-aaaa-4aaa-8aaa-000000000309', false);
INSERT INTO invites (server_id, code, role_id, max_uses)
VALUES ('aaaa0000-0000-4000-8000-000000000001', 'kickback', NULL, 1);

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
BEGIN
  BEGIN
    PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000309');
    RAISE EXCEPTION 'FAIL: a plain member kicked somebody';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_authorized' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a kick takes KICK_MEMBERS';
END $$;

RESET ROLE;
-- A second Moderator: holds KICK_MEMBERS, so is the peer rule's target.
INSERT INTO member_roles (user_id, role_id)
SELECT '11111111-aaaa-4aaa-8aaa-000000000305', r.id FROM roles r
 WHERE r.server_id = 'aaaa0000-0000-4000-8000-000000000001' AND r.name = 'Moderator';
SELECT app.sync_permission_cache('11111111-aaaa-4aaa-8aaa-000000000305');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');

DO $$
BEGIN
  BEGIN
    PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000305');
    RAISE EXCEPTION 'FAIL: one moderator kicked another';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_kick_peer' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000001');
    RAISE EXCEPTION 'FAIL: a moderator kicked an admin';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_moderate_admin' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000300');
    RAISE EXCEPTION 'FAIL: a moderator kicked themselves';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_moderate_self' THEN RAISE; END IF;
  END;

  PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000309');
  BEGIN
    PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000309');
    RAISE EXCEPTION 'FAIL: a kicked member was kicked again';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'user_banned' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a moderator kicks a member, but never a peer, an admin or themselves';
END $$;

RESET ROLE;
DO $$
DECLARE v_reason TEXT; v_uses INTEGER;
BEGIN
  IF NOT (SELECT is_banned AND kicked_at IS NOT NULL FROM users
           WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309') THEN
    RAISE EXCEPTION 'FAIL: a kick did not lock the member out';
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles
              WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000309')
     OR EXISTS (SELECT 1 FROM channel_members
                 WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000309') THEN
    RAISE EXCEPTION 'FAIL: a kicked member kept a role or a private seat';
  END IF;
  IF NOT (SELECT is_kicked FROM member_directory
           WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309') THEN
    RAISE EXCEPTION 'FAIL: the member list cannot tell a kick from a ban';
  END IF;
  RAISE NOTICE 'ok  a kick locks them out and takes their roles and private seats';

  -- The way back: any live invite to this server, counted like a new join.
  v_reason := register_user('kickback', '11111111-aaaa-4aaa-8aaa-000000000309',
                            'pk-r_kim', 'sid-r_kim', 'ignored', 'Ignored') ->> 'reason';
  IF v_reason IS DISTINCT FROM 'readmitted' THEN
    RAISE EXCEPTION 'FAIL: an invite did not bring a kicked member back: %', v_reason;
  END IF;
  IF (SELECT is_banned OR kicked_at IS NOT NULL OR username <> 'r_kim' FROM users
       WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309') THEN
    RAISE EXCEPTION 'FAIL: readmission left them out, or renamed them';
  END IF;
  IF EXISTS (SELECT 1 FROM invites WHERE code = 'kickback') THEN
    RAISE EXCEPTION 'FAIL: a single-use invite survived the readmission it was spent on';
  END IF;
  RAISE NOTICE 'ok  a new invite brings a kicked member back as themselves, and is spent';
END $$;

-- A ban is the stronger of the two: banning a kicked member makes it stick.
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');
DO $$
BEGIN
  PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000309');
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000309', NULL, NULL, true);
END $$;

RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);
INSERT INTO invites (server_id, code) VALUES ('aaaa0000-0000-4000-8000-000000000001', 'kickback2');
DO $$
DECLARE v_reason TEXT;
BEGIN
  IF (SELECT kicked_at IS NOT NULL OR NOT is_banned FROM users
       WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309') THEN
    RAISE EXCEPTION 'FAIL: banning a kicked member left the kick in place';
  END IF;
  v_reason := register_user('kickback2', '11111111-aaaa-4aaa-8aaa-000000000309',
                            'pk-r_kim', 'sid-r_kim', 'r_kim', 'Kim') ->> 'reason';
  IF v_reason IS DISTINCT FROM 'already_registered'
     OR NOT (SELECT is_banned FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309') THEN
    RAISE EXCEPTION 'FAIL: an invite lifted a ban: %', v_reason;
  END IF;
  RAISE NOTICE 'ok  a ban on a kicked member is a ban, and no invite lifts it';
END $$;

-- ---------- leaving (020) is a kick by your own hand ----------
-- r_lea holds a role and a private seat, so leaving has something to take.

RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);
INSERT INTO auth.users (id) VALUES
  ('11111111-aaaa-4aaa-8aaa-000000000331'),
  ('11111111-aaaa-4aaa-8aaa-0000000000ba');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000331', 'aaaa0000-0000-4000-8000-000000000001',
        'r_lea', 'Lea', 'pk-r_lea', 'sid-r_lea', 'chat-r_lea', false),
       ('11111111-aaaa-4aaa-8aaa-0000000000ba', 'aaaa0000-0000-4000-8000-000000000001',
        'leavebot', 'LeaveBot', 'pk-leavebot', 'sid-leavebot', 'chat-leavebot', true);
INSERT INTO roles (id, server_id, name, position, permissions)
VALUES ('aaaa2222-0000-4000-8000-0000000000e1', 'aaaa0000-0000-4000-8000-000000000001',
        'Leaver', 40, app.perm('ATTACH_FILES'));
INSERT INTO member_roles (user_id, role_id)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000331', 'aaaa2222-0000-4000-8000-0000000000e1');
INSERT INTO channels (id, server_id, name, channel_type, is_private)
VALUES ('aaaa1111-0000-4000-8000-0000000000fa', 'aaaa0000-0000-4000-8000-000000000001',
        'lea-room', 'text', true);
INSERT INTO channel_members (channel_id, user_id, can_manage)
VALUES ('aaaa1111-0000-4000-8000-0000000000fa', '11111111-aaaa-4aaa-8aaa-000000000331', false);
INSERT INTO invites (server_id, code, max_uses)
VALUES ('aaaa0000-0000-4000-8000-000000000001', 'leaveback', 1);

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000331');

DO $$
BEGIN
  IF (leave_server() ->> 'reason') IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: a member could not leave';
  END IF;
  IF (leave_server() ->> 'reason') IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: leaving twice was refused';
  END IF;
  IF NOT COALESCE((get_server_details() -> 'user' ->> 'has_left')::BOOLEAN, false) THEN
    RAISE EXCEPTION 'FAIL: your own details do not say you left';
  END IF;
  RAISE NOTICE 'ok  a member leaves, and their own details say so';
END $$;

RESET ROLE;
DO $$
BEGIN
  IF NOT (SELECT is_banned AND kicked_at IS NOT NULL AND left_at IS NOT NULL FROM users
           WHERE id = '11111111-aaaa-4aaa-8aaa-000000000331') THEN
    RAISE EXCEPTION 'FAIL: leaving did not lock the member out the way a kick does';
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles
              WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000331')
     OR EXISTS (SELECT 1 FROM channel_members
                 WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000331') THEN
    RAISE EXCEPTION 'FAIL: a member who left kept a role or a private seat';
  END IF;
  IF NOT (SELECT is_kicked AND has_left FROM member_directory
           WHERE id = '11111111-aaaa-4aaa-8aaa-000000000331') THEN
    RAISE EXCEPTION 'FAIL: the member list cannot tell a leave from a kick';
  END IF;
  RAISE NOTICE 'ok  leaving takes roles and private seats, like a kick';
END $$;

-- The owner sees them nowhere but in a search.
SELECT pg_temp.as_member((SELECT id::TEXT FROM users
                           WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
                             AND is_owner));
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM list_members(NULL, NULL, true, NULL, NULL, 200)
              WHERE id = '11111111-aaaa-4aaa-8aaa-000000000331') THEN
    RAISE EXCEPTION 'FAIL: the banned list showed somebody who left';
  END IF;
  IF EXISTS (SELECT 1 FROM list_members(NULL, NULL, false, NULL, NULL, 200)
              WHERE id = '11111111-aaaa-4aaa-8aaa-000000000331') THEN
    RAISE EXCEPTION 'FAIL: the member list still showed somebody who left';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM search_members('r_lea', NULL, NULL, NULL, 25)
                  WHERE id = '11111111-aaaa-4aaa-8aaa-000000000331' AND has_left) THEN
    RAISE EXCEPTION 'FAIL: a search did not find somebody who left';
  END IF;
  RAISE NOTICE 'ok  who left is off the member and banned lists, and a search finds them';

  BEGIN
    PERFORM leave_server();
    RAISE EXCEPTION 'FAIL: the owner left';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'owner_cannot_leave' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  the owner cannot leave';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-0000000000ba');
DO $$
BEGIN
  BEGIN
    PERFORM leave_server();
    RAISE EXCEPTION 'FAIL: a bot left';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'bot_cannot_leave' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a bot is kicked, never left';
END $$;

-- The way back is an invite, as after a kick.
RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);
DO $$
DECLARE v_reason TEXT;
BEGIN
  v_reason := register_user('leaveback', '11111111-aaaa-4aaa-8aaa-000000000331',
                            'pk-r_lea', 'sid-r_lea', 'ignored', 'Ignored') ->> 'reason';
  IF v_reason IS DISTINCT FROM 'readmitted' THEN
    RAISE EXCEPTION 'FAIL: an invite did not bring back somebody who left: %', v_reason;
  END IF;
  IF (SELECT is_banned OR kicked_at IS NOT NULL OR left_at IS NOT NULL
             OR username <> 'r_lea'
        FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000331') THEN
    RAISE EXCEPTION 'FAIL: coming back left them marked as gone, or renamed them';
  END IF;
  RAISE NOTICE 'ok  a new invite brings back somebody who left, as themselves';
END $$;

-- A ban outranks a leave, both ways round.
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000331');
SELECT leave_server();
RESET ROLE;
SELECT pg_temp.as_member((SELECT id::TEXT FROM users
                           WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
                             AND is_owner));
SET LOCAL ROLE authenticated;
SELECT moderate_user('11111111-aaaa-4aaa-8aaa-000000000331', NULL, NULL, true);
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000331');
SELECT leave_server();
RESET ROLE;
DO $$
BEGIN
  IF (SELECT NOT is_banned OR kicked_at IS NOT NULL OR left_at IS NOT NULL FROM users
       WHERE id = '11111111-aaaa-4aaa-8aaa-000000000331') THEN
    RAISE EXCEPTION 'FAIL: a ban on somebody who left did not stick as a ban';
  END IF;
  RAISE NOTICE 'ok  banning somebody who left is a ban, and leaving does not soften one';
END $$;

-- ---------- a bot is kicked like anybody, and a bot invite brings it back ----------
-- kickbot holds a role, a server-wide grant with a channel key from it, a
-- sealed key, and a voice channel it may hear and was summoned to. A kick takes
-- all of it, so a bot let back in starts from nothing.

RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);
INSERT INTO auth.users (id) VALUES ('11111111-aaaa-4aaa-8aaa-0000000000b9');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES ('11111111-aaaa-4aaa-8aaa-0000000000b9', 'aaaa0000-0000-4000-8000-000000000001',
        'kickbot', 'KickBot', 'pk-kickbot', 'sid-kickbot', 'chat-kickbot', true);
INSERT INTO member_roles (user_id, role_id)
VALUES ('11111111-aaaa-4aaa-8aaa-0000000000b9', 'aaaa2222-0000-4000-8000-0000000000c1');
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000ea', 'aaaa0000-0000-4000-8000-000000000001',
   'bot-read', 'text'),
  ('aaaa1111-0000-4000-8000-0000000000eb', 'aaaa0000-0000-4000-8000-000000000001',
   'bot-call', 'voice');
INSERT INTO bot_server_grants (server_id, bot_id, granted_by)
VALUES ('aaaa0000-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-0000000000b9',
        '11111111-aaaa-4aaa-8aaa-000000000001');
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
VALUES ('aaaa1111-0000-4000-8000-0000000000ea', '11111111-aaaa-4aaa-8aaa-0000000000b9',
        '11111111-aaaa-4aaa-8aaa-000000000001', 1);
INSERT INTO channel_keyring (channel_id, key_version, user_id, wrapped_by,
                             ephemeral_public_key, ciphertext, nonce)
VALUES ('aaaa1111-0000-4000-8000-0000000000ea', 1, '11111111-aaaa-4aaa-8aaa-0000000000b9',
        '11111111-aaaa-4aaa-8aaa-000000000001', 'epk', 'ct', 'nonce');
INSERT INTO bot_voice_grants (channel_id, bot_id)
VALUES ('aaaa1111-0000-4000-8000-0000000000eb', '11111111-aaaa-4aaa-8aaa-0000000000b9');
INSERT INTO bot_voice_summons (channel_id, bot_id)
VALUES ('aaaa1111-0000-4000-8000-0000000000eb', '11111111-aaaa-4aaa-8aaa-0000000000b9');
INSERT INTO invites (server_id, code, is_bot) VALUES
  ('aaaa0000-0000-4000-8000-000000000001', 'botback-person', false),
  ('aaaa0000-0000-4000-8000-000000000001', 'botback', true);

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');
DO $$
BEGIN
  PERFORM kick_member('11111111-aaaa-4aaa-8aaa-0000000000b9');
  RAISE NOTICE 'ok  a moderator kicks a bot';
END $$;

RESET ROLE;
DO $$
DECLARE v_reason TEXT;
BEGIN
  IF NOT (SELECT is_banned AND kicked_at IS NOT NULL FROM users
           WHERE id = '11111111-aaaa-4aaa-8aaa-0000000000b9') THEN
    RAISE EXCEPTION 'FAIL: a kick did not lock the bot out';
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles      WHERE user_id = '11111111-aaaa-4aaa-8aaa-0000000000b9')
     OR EXISTS (SELECT 1 FROM bot_server_grants WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b9')
     OR EXISTS (SELECT 1 FROM bot_channel_keys  WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b9')
     OR EXISTS (SELECT 1 FROM channel_keyring   WHERE user_id = '11111111-aaaa-4aaa-8aaa-0000000000b9')
     OR EXISTS (SELECT 1 FROM bot_voice_grants  WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b9')
     OR EXISTS (SELECT 1 FROM bot_voice_summons WHERE bot_id = '11111111-aaaa-4aaa-8aaa-0000000000b9') THEN
    RAISE EXCEPTION 'FAIL: a kicked bot kept a role, a grant, a key or a call';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM messages
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000000ea' AND is_system
                    AND ciphertext LIKE '% removed KickBot from the server.%') THEN
    RAISE EXCEPTION 'FAIL: a channel the bot could read was not told it went';
  END IF;
  RAISE NOTICE 'ok  a kicked bot loses its roles, keys and calls, and its channels are told';

  -- A person's invite is not a way back for a bot.
  v_reason := register_user('botback-person', '11111111-aaaa-4aaa-8aaa-0000000000b9',
                            'pk-kickbot', 'sid-kickbot', 'kickbot', 'KickBot') ->> 'reason';
  IF v_reason IS DISTINCT FROM 'already_registered'
     OR NOT (SELECT is_banned FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-0000000000b9') THEN
    RAISE EXCEPTION 'FAIL: a person''s invite let a kicked bot back: %', v_reason;
  END IF;
  v_reason := register_user('botback', '11111111-aaaa-4aaa-8aaa-0000000000b9',
                            'pk-kickbot', 'sid-kickbot', 'kickbot', 'KickBot') ->> 'reason';
  IF v_reason IS DISTINCT FROM 'readmitted'
     OR (SELECT is_banned OR kicked_at IS NOT NULL FROM users
          WHERE id = '11111111-aaaa-4aaa-8aaa-0000000000b9') THEN
    RAISE EXCEPTION 'FAIL: a bot invite did not bring a kicked bot back: %', v_reason;
  END IF;
  RAISE NOTICE 'ok  a bot invite brings a kicked bot back, and a person''s does not';
END $$;

-- And the other way: a kicked person cannot come back through a bot invite.
INSERT INTO invites (server_id, code, is_bot)
VALUES ('aaaa0000-0000-4000-8000-000000000001', 'personback-bot', true);
UPDATE users SET is_banned = true, kicked_at = now()
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309';
DO $$
DECLARE v_reason TEXT;
BEGIN
  v_reason := register_user('personback-bot', '11111111-aaaa-4aaa-8aaa-000000000309',
                            'pk-r_kim', 'sid-r_kim', 'r_kim', 'Kim') ->> 'reason';
  IF v_reason IS DISTINCT FROM 'already_registered'
     OR NOT (SELECT is_banned FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309') THEN
    RAISE EXCEPTION 'FAIL: a bot invite let a kicked person back: %', v_reason;
  END IF;
  RAISE NOTICE 'ok  a bot invite does not bring a kicked person back';
END $$;
UPDATE users SET is_banned = true, kicked_at = NULL
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000309';

DELETE FROM member_roles
 WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000305';
SELECT app.sync_permission_cache('11111111-aaaa-4aaa-8aaa-000000000305');

-- ---------- time-outs ----------

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
BEGIN
  BEGIN
    PERFORM time_out_member('11111111-aaaa-4aaa-8aaa-000000000301', 60);
    RAISE EXCEPTION 'FAIL: a plain member timed somebody out';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_authorized' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a time-out takes MUTE_MEMBERS';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');

DO $$
DECLARE v_until TIMESTAMPTZ;
BEGIN
  BEGIN
    PERFORM time_out_member('11111111-aaaa-4aaa-8aaa-000000000301', 28 * 24 * 60 + 1);
    RAISE EXCEPTION 'FAIL: a time-out longer than 28 days was accepted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'invalid_duration' THEN RAISE; END IF;
  END;
  v_until := time_out_member('11111111-aaaa-4aaa-8aaa-000000000301', 60);
  IF v_until IS NULL OR v_until < now() + interval '59 minutes' THEN
    RAISE EXCEPTION 'FAIL: the time-out ends at %', v_until;
  END IF;
  RAISE NOTICE 'ok  a moderator times a member out, for no more than 28 days';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000301', 'c', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a timed-out member posted';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO message_reactions (message_id, user_id, emoji)
    VALUES (9801, '11111111-aaaa-4aaa-8aaa-000000000301', '👍');
    RAISE EXCEPTION 'FAIL: a timed-out member reacted';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000302', 'c', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a timed-out member sent a DM';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'timed_out' THEN RAISE; END IF;
  END;
  -- The side doors: rewriting what they already said, and pinning.
  BEGIN
    UPDATE messages SET ciphertext = 'rewritten' WHERE id = 9800;
    RAISE EXCEPTION 'FAIL: a timed-out member edited their message';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM set_pinned('channel', 9800, true);
    RAISE EXCEPTION 'FAIL: a timed-out member pinned';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'timed_out' THEN RAISE; END IF;
  END;
  IF app.can_use_topic('chat:aaaa1111-0000-4000-8000-000000000001', true) THEN
    RAISE EXCEPTION 'FAIL: a timed-out member may type into a channel';
  END IF;
  IF NOT app.can_use_topic('chat:aaaa1111-0000-4000-8000-000000000001', false) THEN
    RAISE EXCEPTION 'FAIL: a timed-out member cannot even listen to a channel';
  END IF;
  RAISE NOTICE 'ok  a timed-out member cannot post, react, DM, edit, pin or type';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');
SELECT time_out_member('11111111-aaaa-4aaa-8aaa-000000000301', 0);
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  VALUES ('aaaa1111-0000-4000-8000-000000000001', '11111111-aaaa-4aaa-8aaa-000000000301', 'c', 'n', 's', 1);
  RAISE NOTICE 'ok  and lifting it lets them speak again';
END $$;

-- ---------- a first DM, by each setting ----------
-- amy → ben is ordinary (ben: everyone). cal asks for requests, dee for
-- nobody. The ledger itself is out of reach.
--
-- `app.announce_to_member` is a recorder for the length of this section, so
-- who was told about a request can be read off directly; it is restored after
-- the explicit accept.

RESET ROLE;

CREATE TEMP TABLE told (user_id UUID, event TEXT);
CREATE TEMP TABLE real_announce (def TEXT);
INSERT INTO real_announce
SELECT pg_get_functiondef('app.announce_to_member(uuid, text)'::regprocedure);

CREATE OR REPLACE FUNCTION app.announce_to_member(p_user UUID, p_event TEXT)
  RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $recorder$
BEGIN
  INSERT INTO told VALUES (p_user, p_event);
END $recorder$;
UPDATE users SET dm_policy = 'requests' WHERE id = '11111111-aaaa-4aaa-8aaa-000000000303';
UPDATE users SET dm_policy = 'nobody'   WHERE id = '11111111-aaaa-4aaa-8aaa-000000000304';

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000302', 'hi-ben', 'n', 's', 1);
  IF dm_link_state('11111111-aaaa-4aaa-8aaa-000000000302') <> 'open' THEN
    RAISE EXCEPTION 'FAIL: a first DM to somebody taking everyone did not open';
  END IF;

  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000303', 'hi-cal', 'n', 's', 1);
  IF dm_link_state('11111111-aaaa-4aaa-8aaa-000000000303') <> 'waiting' THEN
    RAISE EXCEPTION 'FAIL: a first DM to somebody taking requests is not waiting';
  END IF;
  BEGIN
    INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000303', 'again', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a second message went out on an unanswered request';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'dm_request_pending' THEN RAISE; END IF;
  END;

  BEGIN
    INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000304', 'hi-dee', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a first DM reached somebody taking nobody';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'dm_not_accepted' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM 1 FROM dm_links;
    RAISE EXCEPTION 'FAIL: a member read the pair ledger';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a first DM opens, waits as a request, or is refused, by the recipient''s setting';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');

DO $$
DECLARE v JSONB;
BEGIN
  IF dm_link_state('11111111-aaaa-4aaa-8aaa-000000000301') <> 'asked' THEN
    RAISE EXCEPTION 'FAIL: the person asked does not see a request';
  END IF;
  v := dm_requests();
  IF jsonb_array_length(v) <> 1
     OR v->0->>'peer_id' <> '11111111-aaaa-4aaa-8aaa-000000000301'
     OR v->0->'last_message'->>'ciphertext' <> 'hi-cal' THEN
    RAISE EXCEPTION 'FAIL: the request list is %', v;
  END IF;
  IF EXISTS (SELECT 1 FROM dm_conversation_heads
              WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000303') THEN
    RAISE EXCEPTION 'FAIL: a request is in the recipient''s conversation list';
  END IF;
  IF unread_counts()->'dms' ? '11111111-aaaa-4aaa-8aaa-000000000301' THEN
    RAISE EXCEPTION 'FAIL: a request badges as unread mail';
  END IF;

  PERFORM answer_dm_request('11111111-aaaa-4aaa-8aaa-000000000301', false);
  IF dm_link_state('11111111-aaaa-4aaa-8aaa-000000000301') <> 'ignored'
     OR jsonb_array_length(dm_requests()) <> 0 THEN
    RAISE EXCEPTION 'FAIL: ignoring did not put it away';
  END IF;
  RAISE NOTICE 'ok  a request is listed apart, not badged, and can be put away';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  IF dm_link_state('11111111-aaaa-4aaa-8aaa-000000000303') <> 'waiting' THEN
    RAISE EXCEPTION 'FAIL: the sender can tell they were ignored';
  END IF;
  BEGIN
    PERFORM answer_dm_request('11111111-aaaa-4aaa-8aaa-000000000303', true);
    RAISE EXCEPTION 'FAIL: the sender accepted their own request';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'no_request' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  the sender reads the same answer ignored or not, and cannot accept for them';
END $$;

-- cal changes their mind: replying accepts.
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');

DO $$
BEGIN
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000303', '11111111-aaaa-4aaa-8aaa-000000000301', 'hello', 'n', 's', 1);
  IF dm_link_state('11111111-aaaa-4aaa-8aaa-000000000301') <> 'open' THEN
    RAISE EXCEPTION 'FAIL: a reply did not accept the request';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM dm_conversation_heads
                  WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000303'
                    AND peer_id = '11111111-aaaa-4aaa-8aaa-000000000301') THEN
    RAISE EXCEPTION 'FAIL: the accepted conversation is not in the list';
  END IF;
  RAISE NOTICE 'ok  replying to a request accepts it';
END $$;

-- ben asks cal too, and cal accepts with the button: ben is told, so his
-- composer opens without reopening the conversation.
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000302', '11111111-aaaa-4aaa-8aaa-000000000303', 'hi-cal', 'n', 's', 1);
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');
SELECT answer_dm_request('11111111-aaaa-4aaa-8aaa-000000000302', true);

RESET ROLE;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM told
              WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000301'
                AND event = 'dm_requests') THEN
    RAISE EXCEPTION 'FAIL: amy was told about her request being ignored or replied to';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM told
                  WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000302'
                    AND event = 'dm_requests') THEN
    RAISE EXCEPTION 'FAIL: ben was not told his request was accepted';
  END IF;
  RAISE NOTICE 'ok  accepting tells the sender; ignoring tells nobody';
END $$;
DO $$ BEGIN EXECUTE (SELECT def FROM real_announce); END $$;
SET LOCAL ROLE authenticated;

-- Changing the setting later leaves an existing conversation alone.
RESET ROLE;
UPDATE users SET dm_policy = 'nobody' WHERE id = '11111111-aaaa-4aaa-8aaa-000000000303';
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000303', 'still', 'n', 's', 1);
  RAISE NOTICE 'ok  turning DMs off leaves the conversations you already have';
END $$;

-- ---------- blocks ----------

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
BEGIN
  INSERT INTO member_blocks (blocker_id, blocked_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000302', '11111111-aaaa-4aaa-8aaa-000000000301');
  BEGIN
    INSERT INTO member_blocks (blocker_id, blocked_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000303');
    RAISE EXCEPTION 'FAIL: a member blocked on somebody else''s behalf';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO member_blocks (blocker_id, blocked_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000302', '22222222-bbbb-4bbb-8bbb-000000000001');
    RAISE EXCEPTION 'FAIL: a member blocked somebody on another server';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a member blocks for themselves, and only people on their server';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM member_blocks) THEN
    RAISE EXCEPTION 'FAIL: the blocked member can see the block';
  END IF;
  BEGIN
    INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000302', 'hey', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a blocked member DMed through an open conversation';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'dm_not_accepted' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a block stops DMs, reads like a setting, and is invisible to the blocked';
END $$;

-- The side doors: everything else of amy's that would land in front of ben.
DO $$
DECLARE
  v_mine   BIGINT;
  v_theirs BIGINT;
BEGIN
  SELECT max(id) INTO v_mine FROM dm_messages
   WHERE sender_id = '11111111-aaaa-4aaa-8aaa-000000000301'
     AND recipient_id = '11111111-aaaa-4aaa-8aaa-000000000302';
  IF v_mine IS NULL THEN RAISE EXCEPTION 'FAIL: fixture — amy never wrote to ben'; END IF;

  -- One of ben's to react to and pin, written as ben.
  RESET ROLE;
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000302', '11111111-aaaa-4aaa-8aaa-000000000301', 'from-ben', 'n', 's', 1)
  RETURNING id INTO v_theirs;
  SET LOCAL ROLE authenticated;
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

  BEGIN
    UPDATE dm_messages SET ciphertext = 'rewritten' WHERE id = v_mine;
    RAISE EXCEPTION 'FAIL: a blocked member edited an old DM to the blocker';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO dm_message_reactions (message_id, user_id, emoji)
    VALUES (v_theirs, '11111111-aaaa-4aaa-8aaa-000000000301', '👍');
    RAISE EXCEPTION 'FAIL: a blocked member reacted to the blocker''s DM';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM set_pinned('dm', v_theirs, true);
    RAISE EXCEPTION 'FAIL: a blocked member pinned in the blocker''s DM';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'dm_not_accepted' THEN RAISE; END IF;
  END;
  IF app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000302', true) THEN
    RAISE EXCEPTION 'FAIL: a blocked member may send typing to the blocker';
  END IF;
  IF NOT app.can_use_topic('user:11111111-aaaa-4aaa-8aaa-000000000303', true) THEN
    RAISE EXCEPTION 'FAIL: the block stopped typing to somebody else';
  END IF;
  RAISE NOTICE 'ok  nor edits, reactions, pins or typing reach the blocker';

  -- The blocker is not the one blocked: ben may still do all of it.
  RESET ROLE;
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
  SET LOCAL ROLE authenticated;
  UPDATE dm_messages SET ciphertext = 'ben-edit' WHERE id = v_theirs;
  IF NOT FOUND THEN RAISE EXCEPTION 'FAIL: the blocker cannot edit their own DM'; END IF;
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

  -- And a time-out stops a DM edit as it stops a channel one.
  RESET ROLE;
  UPDATE users SET timed_out_until = now() + interval '1 hour'
   WHERE id = '11111111-aaaa-4aaa-8aaa-000000000302';
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
  SET LOCAL ROLE authenticated;
  BEGIN
    UPDATE dm_messages SET ciphertext = 'ben-edit-2' WHERE id = v_theirs;
    RAISE EXCEPTION 'FAIL: a timed-out member edited a DM';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;
  UPDATE users SET timed_out_until = NULL
   WHERE id = '11111111-aaaa-4aaa-8aaa-000000000302';
  SET LOCAL ROLE authenticated;
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');
  RAISE NOTICE 'ok  the blocker still can, and a time-out stops a DM edit';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
DELETE FROM member_blocks WHERE blocked_id = '11111111-aaaa-4aaa-8aaa-000000000301';

-- ---------- the opening limit ----------

RESET ROLE;
UPDATE servers SET dm_openings_per_hour = 2 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
UPDATE users SET dm_policy = 'everyone'
 WHERE id IN ('11111111-aaaa-4aaa-8aaa-000000000303', '11111111-aaaa-4aaa-8aaa-000000000304');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000305');

DO $$
BEGIN
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000305', '11111111-aaaa-4aaa-8aaa-000000000302', 'a', 'n', 's', 1),
         ('11111111-aaaa-4aaa-8aaa-000000000305', '11111111-aaaa-4aaa-8aaa-000000000303', 'b', 'n', 's', 1);
  BEGIN
    INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000305', '11111111-aaaa-4aaa-8aaa-000000000304', 'c', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a third opening inside the hour went out';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'dm_rate_limited' THEN RAISE; END IF;
  END;
  -- Talking to people already talked to is never counted.
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000305', '11111111-aaaa-4aaa-8aaa-000000000302', 'more', 'n', 's', 1);
  RAISE NOTICE 'ok  new conversations are limited per hour, and existing ones never are';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');

DO $$
BEGIN
  INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000001', '11111111-aaaa-4aaa-8aaa-000000000301', 'x', 'n', 's', 1),
         ('11111111-aaaa-4aaa-8aaa-000000000001', '11111111-aaaa-4aaa-8aaa-000000000303', 'y', 'n', 's', 1),
         ('11111111-aaaa-4aaa-8aaa-000000000001', '11111111-aaaa-4aaa-8aaa-000000000304', 'z', 'n', 's', 1);
  RAISE NOTICE 'ok  an admin is not limited';
END $$;

RESET ROLE;
UPDATE servers SET dm_openings_per_hour = 10 WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

-- ---------- reports ----------

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
DECLARE v_id BIGINT;
BEGIN
  v_id := report_message(9800, 'spam', '  selling things  ');
  IF NOT EXISTS (SELECT 1 FROM messages WHERE id = 9800) THEN
    RAISE EXCEPTION 'FAIL: reporting touched the message';
  END IF;
  BEGIN
    PERFORM report_message(9800, 'harassment');
    RAISE EXCEPTION 'FAIL: one member reported one message twice';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'already_reported' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM report_message(9801, 'spam');
    RAISE EXCEPTION 'FAIL: a member reported their own message';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_report_self' THEN RAISE; END IF;
  END;
  PERFORM report_member('11111111-aaaa-4aaa-8aaa-000000000301', 'harassment', 'in DMs');
  BEGIN
    PERFORM report_member('11111111-aaaa-4aaa-8aaa-000000000301', 'spam');
    RAISE EXCEPTION 'FAIL: two open reports about one member from one reporter';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'already_reported' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM report_member('22222222-bbbb-4bbb-8bbb-000000000001', 'spam');
    RAISE EXCEPTION 'FAIL: a member reported somebody on another server';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'user_not_found' THEN RAISE; END IF;
  END;
  IF EXISTS (SELECT 1 FROM reports) THEN
    RAISE EXCEPTION 'FAIL: a plain member can read reports';
  END IF;
  BEGIN
    UPDATE reports SET note = 'x';
    RAISE EXCEPTION 'FAIL: a member wrote to reports';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a member reports a message or a person once, and reads none of it';
END $$;

RESET ROLE;
DO $$
DECLARE r reports%ROWTYPE;
BEGIN
  SELECT * INTO r FROM reports WHERE message_id = 9800;
  IF r.ciphertext <> 'sealed-amy' OR r.nonce <> 'n-amy' OR r.signature <> 's-amy'
     OR r.key_version <> 1 OR r.target_id <> '11111111-aaaa-4aaa-8aaa-000000000301'
     OR r.note <> 'selling things' THEN
    RAISE EXCEPTION 'FAIL: the report did not copy the envelope as it was: %', row_to_json(r);
  END IF;
  RAISE NOTICE 'ok  a message report is the sealed envelope, copied by the server';
END $$;

-- A second reporter, so closing by message is seen to close both.
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');
SELECT report_message(9800, 'spam');

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');

DO $$
BEGIN
  IF (SELECT count(*) FROM reports WHERE outcome IS NULL) <> 3 THEN
    RAISE EXCEPTION 'FAIL: the moderator sees % open reports, expected 3',
      (SELECT count(*) FROM reports WHERE outcome IS NULL);
  END IF;
  BEGIN
    PERFORM resolve_report((SELECT id FROM reports WHERE message_id = 9800 LIMIT 1), 'deleted');
    RAISE EXCEPTION 'FAIL: a report was closed as deleted with the message still there';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'outcome_not_done' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM resolve_report((SELECT id FROM reports WHERE message_id IS NULL), 'banned');
    RAISE EXCEPTION 'FAIL: a report was closed as banned with nobody banned';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'outcome_not_done' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a reviewer reads them all, and cannot record what did not happen';
END $$;

RESET ROLE;
DELETE FROM messages WHERE id = 9800;
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');

DO $$
DECLARE v_closed INTEGER;
BEGIN
  v_closed := resolve_report((SELECT id FROM reports WHERE message_id = 9800 ORDER BY id LIMIT 1), 'deleted');
  IF v_closed <> 2 THEN
    RAISE EXCEPTION 'FAIL: deleting closed % reports, expected both about the message', v_closed;
  END IF;
  IF (SELECT ciphertext FROM reports WHERE message_id = 9800 LIMIT 1) <> 'sealed-amy' THEN
    RAISE EXCEPTION 'FAIL: the evidence went with the message';
  END IF;
  PERFORM resolve_report((SELECT id FROM reports WHERE message_id IS NULL), 'dismissed');
  BEGIN
    PERFORM resolve_report((SELECT id FROM reports WHERE message_id IS NULL), 'dismissed');
    RAISE EXCEPTION 'FAIL: a report was closed twice';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'already_resolved' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  one deletion closes every report about the message, and the envelope stays';
END $$;

-- A reviewer is never shown, nor closes, a report about themselves.
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
SELECT report_member('11111111-aaaa-4aaa-8aaa-000000000300', 'other', 'about the mod');
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000300');

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM reports WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000300') THEN
    RAISE EXCEPTION 'FAIL: a moderator can read a report about themselves';
  END IF;
  RAISE NOTICE 'ok  a reviewer never sees a report about themselves';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM reports WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000300') THEN
    RAISE EXCEPTION 'FAIL: an admin cannot read a report about a moderator';
  END IF;
  RAISE NOTICE 'ok  ...which an admin does';
END $$;

-- Twenty open reports is the ceiling.
RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);
INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature, key_version)
SELECT 9810 + g, 'aaaa1111-0000-4000-8000-000000000001',
       '11111111-aaaa-4aaa-8aaa-000000000301', 'c', 'n', 's', 1
  FROM generate_series(0, 20) AS g;
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000304');

DO $$
BEGIN
  PERFORM report_message(9810 + g, 'spam') FROM generate_series(0, 19) AS g;
  BEGIN
    PERFORM report_message(9830, 'spam');
    RAISE EXCEPTION 'FAIL: a twenty-first open report was filed';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'too_many_reports' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  twenty open reports each, no more';
END $$;

-- So does a kick, and each is recorded as what it was. Undone afterwards, so
-- the ban below finds the same person and the same reports.
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');

DO $$
DECLARE v_closed INTEGER;
BEGIN
  BEGIN
    PERFORM kick_member('11111111-aaaa-4aaa-8aaa-000000000301');
    BEGIN
      PERFORM resolve_report((SELECT min(id) FROM reports
                               WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000301'
                                 AND outcome IS NULL), 'banned');
      RAISE EXCEPTION 'FAIL: a kick was recorded as a ban';
    EXCEPTION WHEN raise_exception THEN
      IF SQLERRM <> 'outcome_not_done' THEN RAISE; END IF;
    END;
    v_closed := resolve_report((SELECT min(id) FROM reports
                                 WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000301'
                                   AND outcome IS NULL), 'kicked');
    IF v_closed <> 20 THEN
      RAISE EXCEPTION 'FAIL: a kick closed % reports, expected 20', v_closed;
    END IF;
    RAISE EXCEPTION 'undo';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'undo' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM resolve_report((SELECT min(id) FROM reports
                             WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000301'
                               AND outcome IS NULL), 'kicked');
    RAISE EXCEPTION 'FAIL: a report was closed as kicked with nobody kicked';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'outcome_not_done' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a kick closes every open report about the person, as a kick';
END $$;

-- Somebody who left has kicked_at too, by their own hand, with left_at beside
-- it (020). That is not a kick to record (038). Put back after.
RESET ROLE;
UPDATE users SET is_banned = true, kicked_at = now(), left_at = now()
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000301';
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM resolve_report((SELECT min(id) FROM reports
                             WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000301'
                               AND outcome IS NULL), 'kicked');
    RAISE EXCEPTION 'FAIL: somebody who left was recorded as kicked';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'outcome_not_done' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a report about somebody who left is never closed as a kick';
END $$;
RESET ROLE;
UPDATE users SET is_banned = false, kicked_at = NULL
 WHERE id = '11111111-aaaa-4aaa-8aaa-000000000301';
SET LOCAL ROLE authenticated;

-- A ban answers every open report about the person, whoever filed it.

DO $$
DECLARE v_closed INTEGER;
BEGIN
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000301', NULL, NULL, true);
  v_closed := resolve_report((SELECT min(id) FROM reports
                               WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000301'
                                 AND outcome IS NULL), 'banned');
  IF v_closed <> 20 OR EXISTS (SELECT 1 FROM reports
                                WHERE target_id = '11111111-aaaa-4aaa-8aaa-000000000301'
                                  AND outcome IS NULL) THEN
    RAISE EXCEPTION 'FAIL: a ban closed % reports and left some open', v_closed;
  END IF;
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000301', NULL, NULL, false);
  RAISE NOTICE 'ok  a ban closes every open report about the person';
END $$;

RESET ROLE;

-- ============================================================
-- 30b. DM calls
-- ============================================================
-- Section 30's people, where it left them: amy has open conversations with
-- ben and cal and none with dee; eve talks to ben and cal; the admin to amy,
-- cal and dee. A call follows those, and nothing else.
--
-- `ring_devices` is a recorder again for the length of this section, as in
-- 26, so which transitions push the callee can be read off directly.

RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);

CREATE TEMP TABLE real_ring (def TEXT);
INSERT INTO real_ring
SELECT pg_get_functiondef('ring_devices(uuid, uuid[])'::regprocedure);

CREATE OR REPLACE FUNCTION ring_devices(p_server_id UUID, p_user_ids UUID[])
  RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $recorder$
BEGIN
  INSERT INTO rung VALUES (p_server_id, COALESCE(p_user_ids, '{}'::uuid[]));
END $recorder$;

INSERT INTO push_config (server_id, endpoint, secret, relay_id)
VALUES ('aaaa0000-0000-4000-8000-000000000001', 'http://relay.invalid/push',
        'push-secret', gen_random_uuid())
ON CONFLICT (server_id) DO NOTHING;
DELETE FROM rung;

-- Somewhere for a test to keep the call it is talking about, readable by the
-- member it is pretending to be.
CREATE TEMP TABLE the_call (id UUID);
CREATE TEMP TABLE stale_ring (id UUID);
GRANT ALL ON the_call, stale_ring TO authenticated;

-- ---------- who may be called ----------

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  BEGIN
    PERFORM start_dm_call('11111111-aaaa-4aaa-8aaa-000000000304');
    RAISE EXCEPTION 'FAIL: amy called somebody she has never talked to';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_needs_conversation' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM start_dm_call('11111111-aaaa-4aaa-8aaa-000000000301');
    RAISE EXCEPTION 'FAIL: amy called herself';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'user_not_found' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM 1 FROM dm_calls;
    RAISE EXCEPTION 'FAIL: a member read the calls table directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM claim_dm_call_room(gen_random_uuid(), '11111111-aaaa-4aaa-8aaa-000000000301');
    RAISE EXCEPTION 'FAIL: a member asked the token function''s question';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a call needs an open conversation, and the table and room are out of reach';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
INSERT INTO member_blocks (blocker_id, blocked_id) VALUES ('11111111-aaaa-4aaa-8aaa-000000000302', '11111111-aaaa-4aaa-8aaa-000000000301');
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  BEGIN
    PERFORM start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302');
    RAISE EXCEPTION 'FAIL: amy rang somebody who blocked her';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_not_accepted' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a block stops calls, in the words a setting would use';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
DELETE FROM member_blocks WHERE blocker_id = '11111111-aaaa-4aaa-8aaa-000000000302';

RESET ROLE;
UPDATE users SET timed_out_until = now() + interval '1 hour' WHERE id = '11111111-aaaa-4aaa-8aaa-000000000305';
UPDATE roles SET permissions = permissions & ~app.perm('CONNECT')
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_everyone;
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000305');

DO $$
BEGIN
  BEGIN
    PERFORM start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302');
    RAISE EXCEPTION 'FAIL: a timed-out member rang somebody';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'timed_out' THEN RAISE; END IF;
  END;
END $$;

RESET ROLE;
UPDATE users SET timed_out_until = NULL WHERE id = '11111111-aaaa-4aaa-8aaa-000000000305';
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000305');

DO $$
BEGIN
  BEGIN
    PERFORM start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302');
    RAISE EXCEPTION 'FAIL: a member who may not connect rang somebody';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_connect' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  nobody timed out, or kept out of voice, starts a call';
END $$;

RESET ROLE;
UPDATE roles SET permissions = permissions | app.perm('CONNECT')
 WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_everyone;

-- A bot, even one with an open conversation: it cannot be rung, and it cannot
-- ring anybody either. eve stands in for one for the length of the check.
-- `is_bot` is pinned at registration (004), so the pin steps aside for this.
ALTER TABLE users DISABLE TRIGGER users_pin_is_bot;
UPDATE users SET is_bot = true WHERE id = '11111111-aaaa-4aaa-8aaa-000000000305';
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000305');

DO $$
BEGIN
  BEGIN
    PERFORM start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302');
    RAISE EXCEPTION 'FAIL: a bot rang somebody';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_connect' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a bot starts no call';
END $$;

RESET ROLE;
UPDATE users SET is_bot = false WHERE id = '11111111-aaaa-4aaa-8aaa-000000000305';
ALTER TABLE users ENABLE TRIGGER users_pin_is_bot;

-- ---------- a ring, and an answer ----------

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
DECLARE v JSONB;
BEGIN
  v := start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302');
  IF v->>'caller_id' <> '11111111-aaaa-4aaa-8aaa-000000000301' OR v->>'peer_id' <> '11111111-aaaa-4aaa-8aaa-000000000302'
     OR v->>'answered_at' IS NOT NULL OR v->>'ended_at' IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: the new call reads %', v;
  END IF;
  INSERT INTO the_call VALUES ((v->>'id')::UUID);
  IF (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302')->>'id')::UUID <> (SELECT id FROM the_call) THEN
    RAISE EXCEPTION 'FAIL: ringing again opened a second call';
  END IF;
  RAISE NOTICE 'ok  a call rings once, however often it is pressed';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');

DO $$
BEGIN
  IF jsonb_array_length(my_dm_calls(ARRAY[(SELECT id FROM the_call)])) <> 0 THEN
    RAISE EXCEPTION 'FAIL: somebody else can see the call';
  END IF;
  BEGIN
    PERFORM answer_dm_call((SELECT id FROM the_call));
    RAISE EXCEPTION 'FAIL: somebody else answered the call';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_not_found' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM end_dm_call((SELECT id FROM the_call));
    RAISE EXCEPTION 'FAIL: somebody else hung up the call';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_not_found' THEN RAISE; END IF;
  END;
  IF dm_call_alive((SELECT id FROM the_call)) THEN
    RAISE EXCEPTION 'FAIL: somebody else kept the call alive';
  END IF;
  RAISE NOTICE 'ok  a call is its two people''s, and nobody else''s to see or touch';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
DECLARE v JSONB;
BEGIN
  v := my_dm_calls();
  IF jsonb_array_length(v) <> 1 OR v->0->>'peer_id' <> '11111111-aaaa-4aaa-8aaa-000000000301'
     OR v->0->>'peer_chat_public_key' <> 'chat-r_amy' THEN
    RAISE EXCEPTION 'FAIL: ben''s ringing call reads %', v;
  END IF;
  -- Calling back is picking up.
  v := start_dm_call('11111111-aaaa-4aaa-8aaa-000000000301');
  IF (v->>'id')::UUID <> (SELECT id FROM the_call) OR v->>'answered_at' IS NULL THEN
    RAISE EXCEPTION 'FAIL: calling back did not answer: %', v;
  END IF;
  BEGIN
    PERFORM answer_dm_call((SELECT id FROM the_call));
    RAISE EXCEPTION 'FAIL: a call was answered twice';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_not_ringing' THEN RAISE; END IF;
  END;
  IF NOT dm_call_alive((SELECT id FROM the_call)) THEN
    RAISE EXCEPTION 'FAIL: the answered call is not alive';
  END IF;
  RAISE NOTICE 'ok  calling back answers, and a second answer learns it is taken';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
DECLARE v JSONB;
BEGIN
  v := end_dm_call((SELECT id FROM the_call));
  IF v->>'outcome' <> 'completed' OR v->>'ended_at' IS NULL THEN
    RAISE EXCEPTION 'FAIL: hanging up an answered call reads %', v;
  END IF;
  IF dm_call_alive((SELECT id FROM the_call)) THEN
    RAISE EXCEPTION 'FAIL: an ended call is still alive';
  END IF;
  v := dm_call_log('11111111-aaaa-4aaa-8aaa-000000000302', now() - interval '1 hour');
  IF jsonb_array_length(v) <> 1 OR v->0->>'outcome' <> 'completed' THEN
    RAISE EXCEPTION 'FAIL: the conversation''s log reads %', v;
  END IF;
  IF jsonb_array_length(my_dm_calls()) <> 0
     OR my_dm_calls(ARRAY[(SELECT id FROM the_call)])->0->>'outcome' <> 'completed' THEN
    RAISE EXCEPTION 'FAIL: an ended call is still listed as going, or cannot be asked after';
  END IF;
  RAISE NOTICE 'ok  hanging up completes it, into the log and out of the calls going';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
BEGIN
  IF end_dm_call((SELECT id FROM the_call))->>'outcome' <> 'completed' THEN
    RAISE EXCEPTION 'FAIL: the second hang-up rewrote the call';
  END IF;
  RAISE NOTICE 'ok  both ends hanging up is one hang-up';
END $$;

-- ---------- calling again over an answered call ----------
-- A call left marked answered — both apps closed, the sweep not yet round —
-- is ended, and a new one rings, rather than the presser rejoining a room
-- nobody is in.

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
DECLARE v_old UUID; v_new JSONB;
BEGIN
  v_old := (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000303')->>'id')::UUID;
  PERFORM set_config('request.jwt.claims',
    json_build_object('sub', '11111111-aaaa-4aaa-8aaa-000000000303',
                      'role', 'authenticated')::TEXT, true);
  PERFORM answer_dm_call(v_old);
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

  v_new := start_dm_call('11111111-aaaa-4aaa-8aaa-000000000303');
  IF (v_new->>'id')::UUID = v_old OR v_new->>'answered_at' IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: calling again rejoined the answered call: %', v_new;
  END IF;
  IF my_dm_calls(ARRAY[v_old])->0->>'outcome' IS DISTINCT FROM 'completed'
     AND my_dm_calls(ARRAY[v_old])->1->>'outcome' IS DISTINCT FROM 'completed' THEN
    RAISE EXCEPTION 'FAIL: the answered call was not ended';
  END IF;
  PERFORM end_dm_call((v_new->>'id')::UUID);
  RAISE NOTICE 'ok  calling again over an answered call ends it and rings anew';
END $$;

-- ---------- declined, cancelled, missed ----------

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');
TRUNCATE the_call;
INSERT INTO the_call SELECT (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302')->>'id')::UUID;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
BEGIN
  IF end_dm_call((SELECT id FROM the_call))->>'outcome' <> 'declined' THEN
    RAISE EXCEPTION 'FAIL: the callee hanging up a ring is not a decline';
  END IF;
  RAISE NOTICE 'ok  the callee refusing a ring declines it';
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  IF end_dm_call((start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302')->>'id')::UUID)->>'outcome' <> 'cancelled' THEN
    RAISE EXCEPTION 'FAIL: a ring given up at once is not cancelled';
  END IF;
END $$;

TRUNCATE the_call;
INSERT INTO the_call SELECT (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302')->>'id')::UUID;
RESET ROLE;
UPDATE dm_calls SET started_at = now() - interval '20 seconds'
 WHERE id = (SELECT id FROM the_call);
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');

DO $$
BEGIN
  IF end_dm_call((SELECT id FROM the_call))->>'outcome' <> 'missed' THEN
    RAISE EXCEPTION 'FAIL: a ring given up after it had a chance is not missed';
  END IF;
  RAISE NOTICE 'ok  a caller giving up is cancelled at once and missed after a real ring';
END $$;

-- ---------- five unanswered, then no more ----------
-- amy has rung ben three times without an answer: declined, cancelled,
-- missed. The one he answered does not count.

DO $$
BEGIN
  PERFORM end_dm_call((start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302')->>'id')::UUID);
  PERFORM end_dm_call((start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302')->>'id')::UUID);
  BEGIN
    PERFORM start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302');
    RAISE EXCEPTION 'FAIL: a sixth unanswered call in the hour rang';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_rate_limited' THEN RAISE; END IF;
  END;
  -- Somebody else is still reachable.
  PERFORM end_dm_call((start_dm_call('11111111-aaaa-4aaa-8aaa-000000000303')->>'id')::UUID);
  RAISE NOTICE 'ok  five unanswered calls to one person an hour, and no more';
END $$;

-- ---------- what nobody hung up ----------

RESET ROLE;
TRUNCATE the_call;
WITH ring AS (
  INSERT INTO dm_calls (caller_id, callee_id, started_at, alive_at)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000305', '11111111-aaaa-4aaa-8aaa-000000000302',
          now() - interval '1 minute', now() - interval '1 minute')
  RETURNING id)
INSERT INTO stale_ring SELECT id FROM ring;
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');

DO $$
BEGIN
  IF jsonb_array_length(my_dm_calls()) <> 0 THEN
    RAISE EXCEPTION 'FAIL: a ring past its window is still offered';
  END IF;
  BEGIN
    PERFORM answer_dm_call((SELECT id FROM stale_ring));
    RAISE EXCEPTION 'FAIL: a ring past its window was answered';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_ended' THEN RAISE; END IF;
  END;
END $$;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000305');

DO $$
DECLARE v JSONB;
BEGIN
  v := start_dm_call('11111111-aaaa-4aaa-8aaa-000000000302');
  IF (v->>'id')::UUID = (SELECT id FROM stale_ring) THEN
    RAISE EXCEPTION 'FAIL: a stale ring stood in for a new call';
  END IF;
  INSERT INTO the_call VALUES ((v->>'id')::UUID);
  RAISE NOTICE 'ok  a ring past its window cannot be answered, and a new call replaces it';
END $$;

RESET ROLE;

DO $$
BEGIN
  IF (SELECT outcome FROM dm_calls WHERE id = (SELECT id FROM stale_ring)) <> 'missed' THEN
    RAISE EXCEPTION 'FAIL: the stale ring was not closed as missed';
  END IF;
  UPDATE dm_calls SET answered_at = now() - interval '10 minutes',
                      alive_at    = now() - interval '5 minutes'
   WHERE id = (SELECT id FROM the_call);
  PERFORM app.close_stale_dm_calls();
  IF (SELECT outcome FROM dm_calls WHERE id = (SELECT id FROM the_call)) <> 'completed'
     OR (SELECT ended_at FROM dm_calls WHERE id = (SELECT id FROM the_call))
        > now() - interval '4 minutes' THEN
    RAISE EXCEPTION 'FAIL: the sweep did not end a silent call where it went quiet';
  END IF;
  RAISE NOTICE 'ok  the sweep ends a call gone silent, at the moment it went silent';
END $$;

-- ---------- the room ----------

DO $$
DECLARE v_call UUID;
BEGIN
  PERFORM set_config('request.jwt.claims',
    json_build_object('sub', '11111111-aaaa-4aaa-8aaa-000000000001', 'role', 'authenticated')::TEXT, true);
  v_call := (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000303')->>'id')::UUID;
  PERFORM set_config('request.jwt.claims', '', true);

  IF (claim_dm_call_room(v_call, '11111111-aaaa-4aaa-8aaa-000000000001')->>'allowed')::BOOLEAN IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: the caller cannot open the room of their own call';
  END IF;
  IF (claim_dm_call_room(v_call, '11111111-aaaa-4aaa-8aaa-000000000303')->>'allowed')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: the callee had the room before answering';
  END IF;
  IF (claim_dm_call_room(v_call, '11111111-aaaa-4aaa-8aaa-000000000301')->>'allowed')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: a stranger had the room';
  END IF;
  UPDATE dm_calls SET answered_at = now() WHERE id = v_call;
  IF (claim_dm_call_room(v_call, '11111111-aaaa-4aaa-8aaa-000000000303')->>'allowed')::BOOLEAN IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: the callee cannot join after answering';
  END IF;
  UPDATE dm_calls SET ended_at = now(), outcome = 'completed' WHERE id = v_call;
  RAISE NOTICE 'ok  the room is the caller''s from the ring, the callee''s from the answer';
END $$;

-- ---------- a ban hangs up ----------

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');

DO $$
DECLARE v_call UUID;
BEGIN
  v_call := (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000301')->>'id')::UUID;
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000301', NULL, NULL, true);
  IF my_dm_calls(ARRAY[v_call])->0->>'outcome' <> 'cancelled' THEN
    RAISE EXCEPTION 'FAIL: a ban left the banned member''s call ringing';
  END IF;
  PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-000000000301', NULL, NULL, false);
  RAISE NOTICE 'ok  a ban hangs up every call the member is in';
END $$;

-- ---------- a block hangs up ----------
-- Ended as the blocker hanging up would end it: a ring they were getting is
-- declined, one they were making is cancelled.

DO $$
DECLARE v_in UUID; v_out UUID;
BEGIN
  v_in := (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000301')->>'id')::UUID;
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');
  INSERT INTO member_blocks (blocker_id, blocked_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000001');
  IF my_dm_calls(ARRAY[v_in])->0->>'outcome' IS DISTINCT FROM 'declined' THEN
    RAISE EXCEPTION 'FAIL: blocking the caller left their call ringing: %', my_dm_calls(ARRAY[v_in]);
  END IF;
  DELETE FROM member_blocks WHERE blocker_id = '11111111-aaaa-4aaa-8aaa-000000000301';

  v_out := (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000001')->>'id')::UUID;
  INSERT INTO member_blocks (blocker_id, blocked_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301', '11111111-aaaa-4aaa-8aaa-000000000001');
  IF my_dm_calls(ARRAY[v_out])->0->>'outcome' IS DISTINCT FROM 'cancelled' THEN
    RAISE EXCEPTION 'FAIL: blocking the callee left the call ringing: %', my_dm_calls(ARRAY[v_out]);
  END IF;
  DELETE FROM member_blocks WHERE blocker_id = '11111111-aaaa-4aaa-8aaa-000000000301';
  PERFORM pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');
  RAISE NOTICE 'ok  a block hangs up a call ringing either way';
END $$;

-- ---------- which changes push the callee ----------

RESET ROLE;
DELETE FROM rung;
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');
TRUNCATE the_call;
INSERT INTO the_call SELECT (start_dm_call('11111111-aaaa-4aaa-8aaa-000000000303')->>'id')::UUID;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');
DO $$
BEGIN
  PERFORM answer_dm_call((SELECT id FROM the_call));
  PERFORM dm_call_alive((SELECT id FROM the_call));
  PERFORM end_dm_call((SELECT id FROM the_call));
END $$;
RESET ROLE;

DO $$
BEGIN
  IF (SELECT count(*) FROM rung WHERE user_ids = ARRAY['11111111-aaaa-4aaa-8aaa-000000000303'::UUID]) <> 2
     OR (SELECT count(*) FROM rung) <> 2 THEN
    RAISE EXCEPTION 'FAIL: a ring and its answer should push the callee twice, got %',
      (SELECT jsonb_agg(user_ids) FROM rung);
  END IF;
  RAISE NOTICE 'ok  the ring and the end of the ring push the callee; the heartbeat and hang-up do not';
END $$;

-- Muted, a person does not ring.
INSERT INTO notification_prefs (user_id, scope, scope_id, level)
VALUES ('11111111-aaaa-4aaa-8aaa-000000000303', 'dm', '11111111-aaaa-4aaa-8aaa-000000000001', 'none');
DELETE FROM rung;
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');
DO $$ BEGIN
  PERFORM end_dm_call((start_dm_call('11111111-aaaa-4aaa-8aaa-000000000303')->>'id')::UUID);
END $$;
RESET ROLE;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM rung) THEN
    RAISE EXCEPTION 'FAIL: a muted conversation rang the phone';
  END IF;
  RAISE NOTICE 'ok  a conversation muted to none does not ring';
END $$;

DELETE FROM notification_prefs WHERE user_id = '11111111-aaaa-4aaa-8aaa-000000000303';
DO $$ BEGIN EXECUTE (SELECT def FROM real_ring); END $$;
DELETE FROM push_config WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001';

-- ============================================================
-- 035: stopping a ring never ends an answered call
-- ============================================================
-- amy (301) rings cal (303). Rows written directly: the spam cap and the
-- conversation rule are start_dm_call's, tested above.

RESET ROLE;

UPDATE dm_calls SET ended_at = now(), outcome = 'cancelled'
 WHERE ended_at IS NULL AND answered_at IS NULL
   AND '11111111-aaaa-4aaa-8aaa-000000000301' IN (caller_id, callee_id);
UPDATE dm_calls SET ended_at = now(), outcome = 'completed'
 WHERE ended_at IS NULL
   AND '11111111-aaaa-4aaa-8aaa-000000000301' IN (caller_id, callee_id);
CREATE TEMP TABLE ring35 (id UUID);
WITH made AS (
  INSERT INTO dm_calls (caller_id, callee_id, answered_at)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301',
          '11111111-aaaa-4aaa-8aaa-000000000303', now())
  RETURNING id)
INSERT INTO ring35 SELECT id FROM made;
GRANT SELECT ON ring35 TO authenticated;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');
SET LOCAL ROLE authenticated;
DO $$
DECLARE v JSONB;
BEGIN
  -- Decline pressed on one device after another answered.
  v := end_dm_ring((SELECT id FROM ring35));
  IF v->>'ended_at' IS NOT NULL OR v->>'answered_at' IS NULL THEN
    RAISE EXCEPTION 'FAIL: stopping the ring ended an answered call: %', v;
  END IF;
  RAISE NOTICE 'ok  stopping a ring leaves an answered call going';
END $$;
RESET ROLE;

UPDATE dm_calls SET ended_at = now(), outcome = 'completed'
 WHERE id = (SELECT id FROM ring35);
TRUNCATE ring35;
WITH made AS (
  INSERT INTO dm_calls (caller_id, callee_id)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301',
          '11111111-aaaa-4aaa-8aaa-000000000303')
  RETURNING id)
INSERT INTO ring35 SELECT id FROM made;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000303');
SET LOCAL ROLE authenticated;
DO $$
DECLARE v JSONB;
BEGIN
  v := end_dm_ring((SELECT id FROM ring35));
  IF v->>'outcome' IS DISTINCT FROM 'declined' THEN
    RAISE EXCEPTION 'FAIL: the callee stopping a ring is not a decline: %', v;
  END IF;
  -- Already over: answered as it is, not rewritten.
  IF end_dm_ring((SELECT id FROM ring35))->>'outcome' IS DISTINCT FROM 'declined' THEN
    RAISE EXCEPTION 'FAIL: a second stop rewrote the call';
  END IF;
  BEGIN
    PERFORM answer_dm_call((SELECT id FROM ring35));
    RAISE EXCEPTION 'FAIL: a declined call was answered';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_ended' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  stopping an unanswered ring declines it, once';
END $$;
RESET ROLE;

TRUNCATE ring35;
WITH made AS (
  INSERT INTO dm_calls (caller_id, callee_id, started_at)
  VALUES ('11111111-aaaa-4aaa-8aaa-000000000301',
          '11111111-aaaa-4aaa-8aaa-000000000303', now() - interval '20 seconds')
  RETURNING id)
INSERT INTO ring35 SELECT id FROM made;

-- Neither end of it: nobody else learns the call exists.
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000302');
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM end_dm_ring((SELECT id FROM ring35));
    RAISE EXCEPTION 'FAIL: a stranger stopped somebody''s ring';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'call_not_found' THEN RAISE; END IF;
  END;
END $$;
RESET ROLE;

SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000301');
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  IF end_dm_ring((SELECT id FROM ring35))->>'outcome' IS DISTINCT FROM 'missed' THEN
    RAISE EXCEPTION 'FAIL: the caller giving up after a real ring is not missed';
  END IF;
  RAISE NOTICE 'ok  the caller giving up is missed, and only the two ends may stop it';
END $$;
RESET ROLE;


-- ============================================================
-- 31. Channel order (010)
-- ============================================================
-- A new channel goes last in its section, and `reorder_channels` deals the
-- channels it is given back into the places they held — so a private channel
-- the caller cannot see neither moves nor blocks a move. Alice is a server
-- admin outside `order-hidden`; Nia holds no role.

RESET ROLE;

DO $$
DECLARE
  v_last INTEGER;
  v_new  INTEGER;
BEGIN
  SELECT max("position") INTO v_last FROM channels
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND channel_type = 'text';
  INSERT INTO channels (id, server_id, name, channel_type) VALUES
    ('aaaa1111-0000-4000-8000-0000000003c1', 'aaaa0000-0000-4000-8000-000000000001',
     'order-a', 'text');
  SELECT "position" INTO v_new FROM channels
   WHERE id = 'aaaa1111-0000-4000-8000-0000000003c1';
  IF v_new <> COALESCE(v_last + 1, 0) THEN
    RAISE EXCEPTION 'FAIL: a new channel went to % rather than after %', v_new, v_last;
  END IF;
  RAISE NOTICE 'ok  a new channel goes last in its section';
END $$;

-- Created in this order, so they sit in it: a, hidden, b, c. As Bob, whom
-- making a private channel seats in it, so Alice is not.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('aaaa1111-0000-4000-8000-0000000003c2', 'aaaa0000-0000-4000-8000-000000000001',
   'order-hidden', 'text', true);
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000003c3', 'aaaa0000-0000-4000-8000-000000000001',
   'order-b', 'text'),
  ('aaaa1111-0000-4000-8000-0000000003c4', 'aaaa0000-0000-4000-8000-000000000001',
   'order-c', 'text');

-- The four `order-` channels by position, as one string.
CREATE FUNCTION pg_temp.order_names() RETURNS TEXT LANGUAGE sql AS $$
  SELECT string_agg(name, ',' ORDER BY "position", name)
    FROM channels
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001'
     AND name LIKE 'order-%'
$$;

DO $$ BEGIN
  IF pg_temp.order_names() <> 'order-a,order-hidden,order-b,order-c' THEN
    RAISE EXCEPTION 'FAIL: the fixture is in the wrong order: %', pg_temp.order_names();
  END IF;
END $$;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v_others TEXT;
  v_after  TEXT;
  v_list   JSONB;
BEGIN
  -- Everything Alice can see that is not being moved, before and after.
  SELECT string_agg(id::text, ',' ORDER BY "position", name) INTO v_others
    FROM channels WHERE channel_type = 'text' AND name NOT LIKE 'order-%';

  PERFORM reorder_channels(ARRAY[
    'aaaa1111-0000-4000-8000-0000000003c4',
    'aaaa1111-0000-4000-8000-0000000003c3',
    'aaaa1111-0000-4000-8000-0000000003c1']::uuid[]);

  SELECT string_agg(id::text, ',' ORDER BY "position", name) INTO v_after
    FROM channels WHERE channel_type = 'text' AND name NOT LIKE 'order-%';
  IF v_after IS DISTINCT FROM v_others THEN
    RAISE EXCEPTION 'FAIL: reordering three channels moved others';
  END IF;

  -- get_server_details lists them in the new order.
  SELECT jsonb_agg(c->>'name') INTO v_list
    FROM jsonb_array_elements(get_server_details()->'channels') c
   WHERE c->>'name' LIKE 'order-%';
  IF v_list <> '["order-c","order-b","order-a"]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: get_server_details lists %', v_list;
  END IF;
  RAISE NOTICE 'ok  a manager reorders a section, and the list follows';
END $$;

RESET ROLE;
DO $$ BEGIN
  IF pg_temp.order_names() <> 'order-c,order-hidden,order-b,order-a' THEN
    RAISE EXCEPTION 'FAIL: a private channel the mover cannot see moved: %',
      pg_temp.order_names();
  END IF;
  RAISE NOTICE 'ok  a private channel the mover cannot see keeps its place';
END $$;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM reorder_channels(ARRAY[
      'aaaa1111-0000-4000-8000-0000000003c2',
      'aaaa1111-0000-4000-8000-0000000003c1']::uuid[]);
    RAISE EXCEPTION 'FAIL: a manager moved a private channel they cannot see';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%channel_not_found%' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM reorder_channels(ARRAY[
      'bbbb1111-0000-4000-8000-000000000001',
      'aaaa1111-0000-4000-8000-0000000003c1']::uuid[]);
    RAISE EXCEPTION 'FAIL: a manager moved another server''s channel';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%channel_not_found%' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM reorder_channels(ARRAY[
      'aaaa1111-0000-4000-8000-0000000003c1',
      'aaaa1111-0000-4000-8000-0000000003c1']::uuid[]);
    RAISE EXCEPTION 'FAIL: a channel was given twice';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%duplicate_channel%' THEN RAISE; END IF;
  END;
  -- Only through the function: a row-by-row order would collide with the
  -- channels the writer cannot see.
  BEGIN
    UPDATE channels SET "position" = 0
     WHERE id = 'aaaa1111-0000-4000-8000-0000000003c1';
    RAISE EXCEPTION 'FAIL: a manager wrote a position directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  reorder_channels refuses what the caller cannot see, and is the only writer';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-0000000000b1","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM reorder_channels(ARRAY[
      'aaaa1111-0000-4000-8000-0000000003c1',
      'aaaa1111-0000-4000-8000-0000000003c3']::uuid[]);
    RAISE EXCEPTION 'FAIL: a member without MANAGE_CHANNELS reordered channels';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%not_authorized%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  reordering takes MANAGE_CHANNELS';
END $$;

RESET ROLE;

-- ============================================================
-- 32. The machine's file ceiling (011)
-- ============================================================
-- Storage's FILE_SIZE_LIMIT is set by the console and recorded through
-- `app.set_file_ceiling`. No server may be set above it, a lowered ceiling
-- brings them down, and the old 500 MB cap is gone.

DO $$
DECLARE v_limit BIGINT;
BEGIN
  DELETE FROM app.file_ceiling;
  IF max_file_bytes() <> 52428800 THEN
    RAISE EXCEPTION 'FAIL: with nothing recorded the ceiling reads %', max_file_bytes();
  END IF;

  PERFORM app.set_file_ceiling(2147483648);  -- 2 GB, past the old 500 MB cap
  UPDATE servers SET max_attachment_bytes = 1073741824
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  SELECT file_size_limit INTO v_limit FROM storage.buckets
   WHERE id = 'chat-aaaa0000-0000-4000-8000-000000000001';
  IF v_limit <> 1073741824 THEN
    RAISE EXCEPTION 'FAIL: a 1 GB setting left the bucket at %', v_limit;
  END IF;
  RAISE NOTICE 'ok  a server can be set past 500 MB under a ceiling that allows it';

  BEGIN
    UPDATE servers SET max_attachment_bytes = 3221225472
     WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: a server was set above the ceiling';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  but not past the ceiling';

  PERFORM app.set_file_ceiling(104857600);  -- 100 MB
  SELECT max_attachment_bytes INTO v_limit FROM servers
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  IF v_limit <> 104857600 THEN
    RAISE EXCEPTION 'FAIL: lowering the ceiling left a server at %', v_limit;
  END IF;
  SELECT file_size_limit INTO v_limit FROM storage.buckets
   WHERE id = 'chat-aaaa0000-0000-4000-8000-000000000001';
  IF v_limit <> 104857600 THEN
    RAISE EXCEPTION 'FAIL: lowering the ceiling left the bucket at %', v_limit;
  END IF;
  SELECT max_attachment_bytes INTO v_limit FROM servers
   WHERE id = 'bbbb0000-0000-4000-8000-000000000001';
  IF v_limit <> 26214400 THEN
    RAISE EXCEPTION 'FAIL: lowering the ceiling moved a server under it, to %', v_limit;
  END IF;
  RAISE NOTICE 'ok  a lower ceiling brings down only the servers above it';

  -- Saving every limit at once resends a value that is already over a
  -- ceiling recorded after it was set. That must not block the save.
  ALTER TABLE servers DISABLE TRIGGER servers_under_file_ceiling;
  UPDATE servers SET max_attachment_bytes = 209715200
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  ALTER TABLE servers ENABLE TRIGGER servers_under_file_ceiling;
  UPDATE servers SET max_attachment_bytes = 209715200, message_history_cap = 5
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';
  RAISE NOTICE 'ok  an unchanged value over the ceiling still saves';
  UPDATE servers SET max_attachment_bytes = 104857600, message_history_cap = 0
   WHERE id = 'aaaa0000-0000-4000-8000-000000000001';

  INSERT INTO servers (id, name, livekit_url) VALUES
    ('cccc0000-0000-4000-8000-0000000000f1', 'Ceiling', 'ws://lan.test:7880');
  PERFORM app.set_file_ceiling(10485760);  -- 10 MB, under the 25 MB default
  INSERT INTO servers (id, name, livekit_url) VALUES
    ('cccc0000-0000-4000-8000-0000000000f2', 'Ceiling 2', 'ws://lan.test:7880');
  SELECT max_attachment_bytes INTO v_limit FROM servers
   WHERE id = 'cccc0000-0000-4000-8000-0000000000f2';
  IF v_limit <> 10485760 THEN
    RAISE EXCEPTION 'FAIL: a new server under a 10 MB ceiling got %', v_limit;
  END IF;
  RAISE NOTICE 'ok  a new server starts under the ceiling';
  DELETE FROM servers WHERE id IN ('cccc0000-0000-4000-8000-0000000000f1',
                                   'cccc0000-0000-4000-8000-0000000000f2');
  PERFORM app.set_file_ceiling(104857600);
END $$;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF (get_server_details()->>'max_file_bytes')::BIGINT <> 104857600 THEN
    RAISE EXCEPTION 'FAIL: get_server_details says the ceiling is %',
      get_server_details()->>'max_file_bytes';
  END IF;
  RAISE NOTICE 'ok  a member is told the ceiling';

  BEGIN
    PERFORM app.set_file_ceiling(1);
    RAISE EXCEPTION 'FAIL: a member set the ceiling';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM 1 FROM app.file_ceiling;
    RAISE EXCEPTION 'FAIL: a member read the ceiling table';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  and cannot set it';
END $$;

RESET ROLE;

-- ============================================================
-- 19. One owner per server (013)
-- ============================================================
-- Dave joined Alpha in section 12 through a plain invite, on a server whose
-- fixture admins were inserted by hand and so never passed through
-- registration. That makes him the first person *registered* on Alpha — which
-- is the whole rule, and it must hold whether the invite named a role or not.

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT (SELECT is_owner FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-00000000000a') THEN
    RAISE EXCEPTION 'FAIL: the first person registered did not become the owner';
  END IF;
  IF (SELECT is_owner FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000001') THEN
    RAISE EXCEPTION 'FAIL: an admin inserted by hand reads as owner';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM member_role_list
                  WHERE user_id = '11111111-aaaa-4aaa-8aaa-00000000000a' AND is_owner) THEN
    RAISE EXCEPTION 'FAIL: the roster view does not say who the owner is';
  END IF;
  RAISE NOTICE 'ok  the first person in owns the server, and everybody can see it';
END $$;

-- Alice holds ADMINISTRATOR, which since 018 has let her hand out a role at
-- her own rank. The owner role is above her rank and, more to the point, is
-- not hers to hand out at any rank: not to a member, and not through an
-- invite.
DO $$
DECLARE v_owner UUID := (SELECT id FROM roles
                          WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_owner);
BEGIN
  BEGIN
    INSERT INTO member_roles (user_id, role_id)
    VALUES ('11111111-aaaa-4aaa-8aaa-000000000002', v_owner);
    RAISE EXCEPTION 'FAIL: an admin handed out the owner role';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO invites (server_id, created_by, role_id)
    VALUES ('aaaa0000-0000-4000-8000-000000000001',
            '11111111-aaaa-4aaa-8aaa-000000000001', v_owner);
    RAISE EXCEPTION 'FAIL: an admin minted an invite that grants ownership';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  nobody hands out the owner role';
END $$;

-- Nor edits it. RLS filters the row out rather than raising, so the tell is
-- that nothing changed.
DO $$
DECLARE v_count INTEGER;
BEGIN
  UPDATE roles SET name = 'Boss'
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_owner;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'FAIL: an admin renamed the owner role';
  END IF;
  DELETE FROM roles
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_owner;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'FAIL: an admin deleted the owner role';
  END IF;
  BEGIN
    PERFORM moderate_user('11111111-aaaa-4aaa-8aaa-00000000000a', NULL, NULL, true);
    RAISE EXCEPTION 'FAIL: an admin banned the owner';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%cannot_moderate_admin%' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM transfer_ownership('11111111-aaaa-4aaa-8aaa-000000000001');
    RAISE EXCEPTION 'FAIL: an admin took ownership for herself';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%not_owner%' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM delete_server();
    RAISE EXCEPTION 'FAIL: an admin deleted the server';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%not_owner%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  the owner role, and the owner, are beyond an admin''s reach';
END $$;

-- Even by the service role, which is what registration and every edge
-- function run as: the trigger, not the policy, is what keeps it singular.
RESET ROLE;
SET LOCAL ROLE service_role;
DO $$
BEGIN
  BEGIN
    INSERT INTO member_roles (user_id, role_id)
    SELECT '11111111-aaaa-4aaa-8aaa-000000000002', id FROM roles
     WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_owner;
    RAISE EXCEPTION 'FAIL: a server has two owners';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%owner_is_singular%' THEN RAISE; END IF;
  END;
  BEGIN
    DELETE FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-00000000000a';
    RAISE EXCEPTION 'FAIL: the owner left, and the server has nobody who can end it';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%owner_cannot_leave%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  one owner, who cannot leave without passing it on';
END $$;
RESET ROLE;

-- Passing it on. Dave hands Alpha to Bob and is left an admin, not a member:
-- stepping down from owning the place is not stepping down from running it.
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-00000000000a","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM transfer_ownership('11111111-aaaa-4aaa-8aaa-00000000000a');
    RAISE EXCEPTION 'FAIL: the owner transferred the server to themselves';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%cannot_transfer_to_self%' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM transfer_ownership('22222222-bbbb-4bbb-8bbb-000000000001');
    RAISE EXCEPTION 'FAIL: a server was handed to somebody on another server';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%user_not_found%' THEN RAISE; END IF;
  END;

  PERFORM transfer_ownership('11111111-aaaa-4aaa-8aaa-000000000002');

  IF NOT (SELECT is_owner FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-000000000002') THEN
    RAISE EXCEPTION 'FAIL: the new owner is not the owner';
  END IF;
  IF (SELECT is_owner FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-00000000000a') THEN
    RAISE EXCEPTION 'FAIL: the old owner is still the owner';
  END IF;
  IF NOT (SELECT is_server_admin FROM users WHERE id = '11111111-aaaa-4aaa-8aaa-00000000000a') THEN
    RAISE EXCEPTION 'FAIL: the old owner was not left an admin';
  END IF;
  IF NOT app.has_perm('ADMINISTRATOR') THEN
    RAISE EXCEPTION 'FAIL: the old owner''s permissions did not follow the cache';
  END IF;

  -- Once. The role moved, and with it the right to move it.
  BEGIN
    PERFORM transfer_ownership('11111111-aaaa-4aaa-8aaa-000000000001');
    RAISE EXCEPTION 'FAIL: a former owner transferred the server again';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%not_owner%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  ownership moves once, and leaves an admin behind';
END $$;

-- Ending it. Bob, now the owner, deletes Alpha. That marks it (057): from then
-- on nobody is a member, and the purge takes its rows afterwards, members and
-- owner included — the one delete of an owner's row that is allowed.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_id UUID;
BEGIN
  v_id := delete_server();
  IF v_id <> 'aaaa0000-0000-4000-8000-000000000001' THEN
    RAISE EXCEPTION 'FAIL: delete_server answered with the wrong server: %', v_id;
  END IF;
  RAISE NOTICE 'ok  the owner can end the server';
END $$;

-- Bob again, at once: the server is no longer his to delete, or to read.
DO $$
BEGIN
  IF app.server_id() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: the owner is still a member of a server being deleted';
  END IF;
  BEGIN
    PERFORM delete_server();
    RAISE EXCEPTION 'FAIL: a server was deleted twice';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%not_owner%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a server is deleted once';
END $$;

-- Alice, a member who did nothing: locked out of the server and of everybody
-- in it the moment it is marked.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_n INTEGER;
BEGIN
  IF app.server_id() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a member is still a member of a server being deleted';
  END IF;
  IF get_server_details() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a server being deleted still describes itself';
  END IF;
  IF role_counts() IS NOT NULL OR EXISTS (SELECT 1 FROM app.my_channel_overrides()) THEN
    RAISE EXCEPTION 'FAIL: a server being deleted still counts its roles or overrides';
  END IF;
  SELECT (SELECT count(*) FROM servers) + (SELECT count(*) FROM channels)
       + (SELECT count(*) FROM messages) + (SELECT count(*) FROM roles)
       + (SELECT count(*) FROM member_roles)
       + (SELECT count(*) FROM users)
    INTO v_n;
  IF v_n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a member of a server being deleted still reads % of its rows', v_n;
  END IF;
  BEGIN
    INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, key_version, signature)
    VALUES ('aaaa1111-0000-4000-8000-000000000001', auth.uid(), 'x', 'n', 1, 's');
    RAISE EXCEPTION 'FAIL: a member wrote to a server being deleted';
  EXCEPTION WHEN insufficient_privilege OR check_violation OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  marked, nobody is a member any more';
END $$;

RESET ROLE;
DO $$
BEGIN
  IF (SELECT deleting_since FROM servers
       WHERE id = 'aaaa0000-0000-4000-8000-000000000001') IS NULL THEN
    RAISE EXCEPTION 'FAIL: the server was not marked';
  END IF;
  IF EXISTS (SELECT 1 FROM invites WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001')
     OR EXISTS (SELECT 1 FROM webhooks WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001')
     OR EXISTS (SELECT 1 FROM listing_tokens WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a way into a server being deleted is still open';
  END IF;

  -- Out of time before the first piece: nothing goes, and it says so.
  IF purge_deleted_servers(0) <> 1 THEN
    RAISE EXCEPTION 'FAIL: the purge did not count the server still waiting';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM users WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a purge with no time deleted members';
  END IF;

  IF purge_deleted_servers() <> 0 THEN
    RAISE EXCEPTION 'FAIL: the purge left the server waiting';
  END IF;
  IF current_setting('rift.purge', true) = 'on'
     OR current_setting('rift.retention', true) = 'on' THEN
    RAISE EXCEPTION 'FAIL: the purge left the rest of the transaction quiet';
  END IF;
  IF EXISTS (SELECT 1 FROM servers WHERE id = 'aaaa0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: the server is still there';
  END IF;
  IF EXISTS (SELECT 1 FROM users WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: the cascade stopped at the owner';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM servers WHERE id = 'bbbb0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: deleting one server took another with it';
  END IF;
  RAISE NOTICE 'ok  and it takes everything of its own with it, and nothing else';
END $$;


-- ============================================================
-- 20. Key work found by the database (012)
-- ============================================================
-- Its own server, Gamma, so nothing above has to be undone first: ann, ben
-- and cat with chat keys, dan without one, and six hundred more, because the
-- whole point is what happens past the 500 a batch holds and the 1000 rows
-- PostgREST used to cut the keyring at. Asked as the superuser — in production
-- only the service role calls these.
RESET ROLE;

INSERT INTO auth.users (id)
SELECT ('77777777-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid
  FROM generate_series(1, 604) i;
INSERT INTO servers (id, name, livekit_url) VALUES
  ('eeee0000-0000-4000-8000-000000000001', 'Gamma', 'ws://lan.test:7880');
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('eeee1111-0000-4000-8000-000000000001', 'eeee0000-0000-4000-8000-000000000001', 'general', 'text');
-- 1 ann, 2 ben, 3 cat, 4 dan (no chat key), 5–604 the crowd.
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
SELECT ('77777777-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid,
       'eeee0000-0000-4000-8000-000000000001', 'g' || i, 'G' || i, 'pk-g' || i, 'sid-g' || i,
       CASE WHEN i = 4 THEN NULL ELSE 'chat-g' || i END
  FROM generate_series(1, 604) i;

-- Seal version [v] of Gamma's #general to users [from]..[to] (ann wraps).
CREATE FUNCTION pg_temp.seal(v INTEGER, from_i INTEGER, to_i INTEGER) RETURNS VOID
  LANGUAGE sql AS $$
  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  SELECT 'eeee1111-0000-4000-8000-000000000001', v,
         ('77777777-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid,
         '77777777-eeee-4eee-8eee-000000000001', 'eph', 'ct-' || v, 'n'
    FROM generate_series(from_i, to_i) i
   WHERE i <> 4
$$;

DO $$
DECLARE
  v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
  v_ben CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000002';
  v_r   JSONB;
  v_job JSONB;
BEGIN
  -- No key yet: ann may mint it, herself first, in a batch of 500.
  v_r := channel_key_work(v_ann);
  v_job := v_r -> 'work' -> 0;
  IF jsonb_array_length(v_r -> 'work') <> 1 OR (v_job ->> 'key_version')::int <> 0 THEN
    RAISE EXCEPTION 'FAIL: a channel with no key offered %', v_r;
  END IF;
  IF jsonb_array_length(v_job -> 'members_missing') <> 500
     OR (v_job -> 'members_missing' -> 0 ->> 'user_id')::uuid <> v_ann
     OR NOT (v_r -> 'more')::boolean THEN
    RAISE EXCEPTION 'FAIL: the first key''s batch was not 500 with its minter first';
  END IF;
  IF v_job -> 'members_missing' @> '[{"user_id":"77777777-eeee-4eee-8eee-000000000004"}]' THEN
    RAISE EXCEPTION 'FAIL: somebody with no chat key was offered a key';
  END IF;
  RAISE NOTICE 'ok  a first key comes in a batch of 500, its minter first';

  -- Ann holds the lease, so ben is told there is nothing to do.
  IF jsonb_array_length(channel_key_work(v_ben) -> 'work') <> 0 THEN
    RAISE EXCEPTION 'FAIL: two members were handed the same channel''s work';
  END IF;
  RAISE NOTICE 'ok  a channel''s work goes to one member at a time';
END $$;

-- Ann mints version 1 for the first batch, then heals the rest.
SELECT pg_temp.seal(1, 1, 501);

DO $$
DECLARE
  v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
  v_ben CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000002';
  v_r   JSONB;
BEGIN
  v_r := channel_key_work(v_ann);
  IF jsonb_array_length(v_r -> 'work') <> 1
     OR (v_r -> 'work' -> 0 ->> 'key_version')::int <> 1
     OR (v_r -> 'work' -> 0 ->> 'rotate')::boolean
     OR jsonb_array_length(v_r -> 'work' -> 0 -> 'members_missing') <> 103
     OR v_r -> 'work' -> 0 -> 'my_key' ->> 'ciphertext' <> 'ct-1' THEN
    RAISE EXCEPTION 'FAIL: the rest of version 1 was not offered for healing: %', v_r;
  END IF;
  RAISE NOTICE 'ok  the minter heals the rest from its own sealed key';

  -- Opening the channel: ben's own key is there, and the healing list is not
  -- his, because ann is on it.
  v_r := channel_key_state('eeee1111-0000-4000-8000-000000000001', v_ben);
  IF (v_r ->> 'current_version')::int <> 1
     OR jsonb_array_length(v_r -> 'my_keys') <> 1
     OR jsonb_array_length(v_r -> 'members_missing') <> 0 THEN
    RAISE EXCEPTION 'FAIL: opening a channel under somebody else''s lease answered %', v_r;
  END IF;
  RAISE NOTICE 'ok  opening a channel does not hand out work somebody is doing';
END $$;

SELECT pg_temp.seal(1, 502, 604);

-- A second version for everyone: past a thousand keyring rows, which is where
-- the TypeScript started reading part of the table.
SELECT pg_temp.seal(2, 1, 604);

DO $$
DECLARE
  v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
  v_cat CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000003';
  v_r   JSONB;
BEGIN
  v_r := channel_key_work(v_ann);
  IF jsonb_array_length(v_r -> 'work') <> 0 THEN
    RAISE EXCEPTION 'FAIL: work offered where there is none: %', v_r;
  END IF;
  IF EXISTS (SELECT 1 FROM app.channel_key_leases
              WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a lease outlived its work';
  END IF;
  RAISE NOTICE 'ok  a channel with nothing to do lets its lease go';

  v_r := channel_key_state('eeee1111-0000-4000-8000-000000000001', v_cat);
  IF (v_r ->> 'current_version')::int <> 2
     OR jsonb_array_length(v_r -> 'my_keys') <> 2 THEN
    RAISE EXCEPTION 'FAIL: a member''s keys went missing past a thousand rows: %', v_r;
  END IF;
  RAISE NOTICE 'ok  a member''s own keys come back whole however big the keyring';
END $$;

-- Cat is banned. The next pass rotates, sealing to everybody but her, the
-- rotator first. Version 2 is made an hour old first: everything here is
-- written in one transaction, and a younger key holds a removal back (014).
UPDATE channel_keyring SET created_at = now() - interval '2 hours'
 WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001' AND key_version = 2;
-- A version's age is read from when it was minted (047).
UPDATE app.channel_key_minted SET minted_at = now() - interval '2 hours'
 WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001' AND key_version = 2;
UPDATE users SET is_banned = true WHERE id = '77777777-eeee-4eee-8eee-000000000003';

DO $$
DECLARE
  v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
  v_job JSONB;
BEGIN
  v_job := channel_key_work(v_ann) -> 'work' -> 0;
  IF NOT (v_job ->> 'rotate')::boolean OR NOT (v_job ->> 'link')::boolean
     OR (v_job ->> 'key_version')::int <> 2
     OR (v_job -> 'members_missing' -> 0 ->> 'user_id')::uuid <> v_ann
     OR v_job -> 'members_missing' @> '[{"user_id":"77777777-eeee-4eee-8eee-000000000003"}]' THEN
    RAISE EXCEPTION 'FAIL: a ban did not rotate the key past the banned: %', v_job;
  END IF;
  RAISE NOTICE 'ok  a ban rotates, in batches, past the banned member';
END $$;

-- The rotation lands in full (cat left out), and a newcomer arrives after it.
SELECT pg_temp.seal(3, 1, 2);
SELECT pg_temp.seal(3, 5, 604);
INSERT INTO auth.users (id) VALUES ('77777777-eeee-4eee-8eee-000000000999');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
VALUES ('77777777-eeee-4eee-8eee-000000000999', 'eeee0000-0000-4000-8000-000000000001',
        'gnew', 'Gnew', 'pk-gnew', 'sid-gnew', 'chat-gnew');

DO $$
DECLARE
  v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
  v_r   JSONB;
BEGIN
  -- Released by the rotation's own pass? Not necessarily — ask as ann, who
  -- holds it either way.
  v_r := channel_key_work(v_ann);
  IF jsonb_array_length(v_r -> 'work') <> 3
     OR (SELECT array_agg((j ->> 'key_version')::int ORDER BY o)
           FROM jsonb_array_elements(v_r -> 'work') WITH ORDINALITY AS t(j, o))
        <> ARRAY[3, 2, 1] THEN
    RAISE EXCEPTION 'FAIL: a newcomer was not offered the current key and then the old ones, newest first: %', v_r;
  END IF;
  RAISE NOTICE 'ok  a newcomer is offered every older version, newest first';
END $$;

-- Opened up from private at version 2: versions 1 and 2 stay with whoever had
-- them.
UPDATE channels SET rotate_from_key_version = 2
 WHERE id = 'eeee1111-0000-4000-8000-000000000001';

DO $$
DECLARE v_r JSONB;
BEGIN
  v_r := channel_key_work('77777777-eeee-4eee-8eee-000000000001');
  IF jsonb_array_length(v_r -> 'work') <> 1
     OR (v_r -> 'work' -> 0 ->> 'key_version')::int <> 3 THEN
    RAISE EXCEPTION 'FAIL: a channel''s private stretch was offered to a newcomer: %', v_r;
  END IF;
  RAISE NOTICE 'ok  nothing at or below the opening mark is offered';
END $$;

-- None of it is anybody's to call but the service role.
DO $$
BEGIN
  IF has_function_privilege('authenticated', 'channel_key_work(uuid)', 'EXECUTE')
     OR has_function_privilege('authenticated', 'channel_key_state(uuid, uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a member can ask for somebody else''s key work';
  END IF;
  RAISE NOTICE 'ok  key work is the service role''s to ask for';
END $$;


-- ============================================================
-- 21. Each channel key opens the one before it (013)
-- ============================================================
-- Gamma as section 20 left it: versions 1 and 2 sealed to everyone, 3 to all
-- but cat (banned), and an opening mark at 2.
RESET ROLE;

DO $$
DECLARE v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
BEGIN
  IF store_channel_key_link('eeee1111-0000-4000-8000-000000000001', 3, v_ann, 'ct', 'n') THEN
    RAISE EXCEPTION 'FAIL: a link was stored across a channel''s opening';
  END IF;
  RAISE NOTICE 'ok  no link across the end of a private stretch';

  UPDATE channels SET rotate_from_key_version = NULL
   WHERE id = 'eeee1111-0000-4000-8000-000000000001';
  IF NOT store_channel_key_link('eeee1111-0000-4000-8000-000000000001', 3, v_ann, 'ct', 'n') THEN
    RAISE EXCEPTION 'FAIL: the link for the version just minted was refused';
  END IF;
  IF store_channel_key_link('eeee1111-0000-4000-8000-000000000001', 3, v_ann, 'ct2', 'n') THEN
    RAISE EXCEPTION 'FAIL: a version took a second link';
  END IF;
  IF store_channel_key_link('eeee1111-0000-4000-8000-000000000001', 2, v_ann, 'ct', 'n') THEN
    RAISE EXCEPTION 'FAIL: a link was added to an older version afterwards';
  END IF;
  -- Cat holds 2 but not 3, so she cannot have sealed one under the other.
  IF store_channel_key_link('eeee1111-0000-4000-8000-000000000001', 3,
       '77777777-eeee-4eee-8eee-000000000003', 'ct', 'n') THEN
    RAISE EXCEPTION 'FAIL: a link was taken from somebody without both keys';
  END IF;
  RAISE NOTICE 'ok  one link, for the version just minted, from somebody holding both';
END $$;

-- A bot granted from version 4: the rotation into it must stay unlinked.
INSERT INTO auth.users (id) VALUES ('77777777-eeee-4eee-8eee-0000000000b0');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES ('77777777-eeee-4eee-8eee-0000000000b0', 'eeee0000-0000-4000-8000-000000000001',
        'gbot', 'GBot', 'pk-gbot', 'sid-gbot', 'chat-gbot', true);
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
VALUES ('eeee1111-0000-4000-8000-000000000001', '77777777-eeee-4eee-8eee-0000000000b0',
        '77777777-eeee-4eee-8eee-000000000001', 4);
SELECT pg_temp.seal(4, 1, 2);
SELECT pg_temp.seal(4, 5, 604);
INSERT INTO channel_keyring
  (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
SELECT 'eeee1111-0000-4000-8000-000000000001', 4, u, '77777777-eeee-4eee-8eee-000000000001',
       'eph', 'ct-4', 'n'
  FROM unnest(ARRAY['77777777-eeee-4eee-8eee-0000000000b0',
                    '77777777-eeee-4eee-8eee-000000000999']::UUID[]) u;
-- And somebody who joins after all of it.
INSERT INTO auth.users (id) VALUES ('77777777-eeee-4eee-8eee-000000000998');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
VALUES ('77777777-eeee-4eee-8eee-000000000998', 'eeee0000-0000-4000-8000-000000000001',
        'gnew2', 'Gnew2', 'pk-gnew2', 'sid-gnew2', 'chat-gnew2');

DO $$
DECLARE
  v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
  v_r   JSONB;
BEGIN
  IF store_channel_key_link('eeee1111-0000-4000-8000-000000000001', 4, v_ann, 'ct', 'n') THEN
    RAISE EXCEPTION 'FAIL: a link was stored into the version a bot''s grant starts at';
  END IF;
  RAISE NOTICE 'ok  no link into a bot''s first version';

  -- The newcomer is owed 4, then the top of each linked stretch: 3, and 1.
  -- Not 2, which 3's link opens.
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work(v_ann);
  IF (SELECT array_agg((j ->> 'key_version')::int ORDER BY o)
        FROM jsonb_array_elements(v_r -> 'work') WITH ORDINALITY AS t(j, o))
     <> ARRAY[4, 3, 1] THEN
    RAISE EXCEPTION 'FAIL: a newcomer was offered a version a link already opens: %', v_r;
  END IF;
  RAISE NOTICE 'ok  a newcomer is sealed the top of each linked stretch, and nothing below';

  v_r := channel_key_state('eeee1111-0000-4000-8000-000000000001', v_ann);
  IF v_r -> 'links' <> '[{"key_version": 3, "ciphertext": "ct", "nonce": "n"}]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: opening a channel did not hand over its links: %', v_r -> 'links';
  END IF;
  RAISE NOTICE 'ok  opening a channel hands over its links';
END $$;

-- Ben drops what the chain covers, and only that.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000002","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  IF prune_channel_keys('eeee1111-0000-4000-8000-000000000001', ARRAY[1, 3]) <> 0 THEN
    RAISE EXCEPTION 'FAIL: a row was dropped that no link reaches';
  END IF;
  IF prune_channel_keys('eeee1111-0000-4000-8000-000000000001', ARRAY[2, 3]) <> 0 THEN
    RAISE EXCEPTION 'FAIL: a row was dropped along with the only row that opens it';
  END IF;
  IF prune_channel_keys('eeee1111-0000-4000-8000-000000000001', ARRAY[2]) <> 1 THEN
    RAISE EXCEPTION 'FAIL: a row the chain covers was kept';
  END IF;
  RAISE NOTICE 'ok  a member drops a row only when a link reaches it from one they keep';
END $$;

RESET ROLE;
DO $$
BEGIN
  IF (SELECT count(*) FROM channel_keyring
       WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001' AND key_version = 2) <> 602 THEN
    RAISE EXCEPTION 'FAIL: pruning reached past the caller''s own row';
  END IF;
  IF has_function_privilege('authenticated',
       'store_channel_key_link(uuid, integer, uuid, text, text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a member can store a link without the mint it belongs to';
  END IF;
  RAISE NOTICE 'ok  pruning touches the caller''s rows only, and links come with a mint';
END $$;


-- ============================================================
-- 22. One key change an hour for removals (014)
-- ============================================================
-- Gamma's #general is at version 4, minted in this transaction, so it is
-- younger than an hour. Ben is banned.
RESET ROLE;
UPDATE users SET is_banned = true WHERE id = '77777777-eeee-4eee-8eee-000000000002';
INSERT INTO auth.users (id) VALUES ('77777777-eeee-4eee-8eee-0000000000b1');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES ('77777777-eeee-4eee-8eee-0000000000b1', 'eeee0000-0000-4000-8000-000000000001',
        'gbot2', 'GBot2', 'pk-gbot2', 'sid-gbot2', 'chat-gbot2', true);

DO $$
DECLARE
  v_ann CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000001';
  v_r   JSONB;
  v_due TIMESTAMPTZ;
BEGIN
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work(v_ann);
  IF v_r -> 'work' @> '[{"rotate": true}]' THEN
    RAISE EXCEPTION 'FAIL: a ban changed a key younger than an hour: %', v_r;
  END IF;
  SELECT due_at INTO v_due FROM app.key_rotations_due
   WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001';
  IF v_due IS DISTINCT FROM now() + interval '1 hour' THEN
    RAISE EXCEPTION 'FAIL: the held-back change was not recorded for an hour on, got %', v_due;
  END IF;
  RAISE NOTICE 'ok  a ban waits until the key is an hour old, and says when';

  UPDATE channel_keyring SET created_at = now() - interval '61 minutes'
   WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001' AND key_version = 4;
  UPDATE app.channel_key_minted SET minted_at = now() - interval '61 minutes'
   WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001' AND key_version = 4;
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work(v_ann);
  IF NOT v_r -> 'work' @> '[{"rotate": true, "link": true, "key_version": 4}]' THEN
    RAISE EXCEPTION 'FAIL: a ban did not change a key past the hour: %', v_r;
  END IF;
  RAISE NOTICE 'ok  past the hour, the ban changes the key';

  -- An addition does not wait: a bot granted from 5 takes the change now,
  -- young key or not, and the removal goes with it.
  UPDATE channel_keyring SET created_at = now()
   WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001' AND key_version = 4;
  INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
  SELECT 'eeee1111-0000-4000-8000-000000000001', id, v_ann, 5
    FROM users WHERE username = 'gbot2';
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work(v_ann);
  IF NOT v_r -> 'work' @> '[{"rotate": true, "link": false, "key_version": 4}]' THEN
    RAISE EXCEPTION 'FAIL: a grant waited on the removal spacing: %', v_r;
  END IF;
  DELETE FROM bot_channel_keys WHERE from_key_version = 5;
  RAISE NOTICE 'ok  a grant changes the key at once, ban or no ban';
END $$;

-- When it falls due, the server is rung once and the record goes.
DO $$
DECLARE v_rung INTEGER;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($2, $3)';

  UPDATE app.key_rotations_due SET due_at = now() + interval '1 minute';
  IF app.ring_due_rotations() <> 0 THEN
    RAISE EXCEPTION 'FAIL: a change was rung before it was due';
  END IF;
  UPDATE app.key_rotations_due SET due_at = now() - interval '1 second';
  v_rung := app.ring_due_rotations();
  IF v_rung <> 1
     OR (SELECT count(*) FROM pg_temp.said
          WHERE event = 'sweep' AND topic = 'server:eeee0000-0000-4000-8000-000000000001') <> 1
     OR EXISTS (SELECT 1 FROM app.key_rotations_due) THEN
    RAISE EXCEPTION 'FAIL: a due change was not rung once and forgotten (rang %)', v_rung;
  END IF;

  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  a change falling due rings its server once';
END $$;


-- ============================================================
-- 23. Channels that are not encrypted (015)
-- ============================================================
-- Gamma's #general: ann made a moderator, g5 an ordinary member. Ben is still
-- banned and still sealed into the current version from section 22.
RESET ROLE;
INSERT INTO member_roles (user_id, role_id)
SELECT '77777777-eeee-4eee-8eee-000000000001', id FROM roles
 WHERE server_id = 'eeee0000-0000-4000-8000-000000000001' AND name = 'Moderator';
UPDATE channel_keyring SET created_at = now() - interval '2 hours'
 WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001';
UPDATE app.channel_key_minted SET minted_at = now() - interval '2 hours'
 WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001';

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000005","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, key_version)
    VALUES ('eeee1111-0000-4000-8000-000000000001', 'in the clear', 0);
    RAISE EXCEPTION 'FAIL: a member posted in the clear in an encrypted channel';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, key_version, poll)
    VALUES ('eeee1111-0000-4000-8000-000000000001', 'in the clear', 0,
            jsonb_build_object('options', 2, 'multiple', false,
                               'closes_at', (now() + interval '1 day')::TEXT));
    RAISE EXCEPTION 'FAIL: a member posted a poll in the clear in an encrypted channel';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM set_channel_encrypted('eeee1111-0000-4000-8000-000000000001', false);
    RAISE EXCEPTION 'FAIL: a member without MANAGE_CHANNELS turned encryption off';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%not_authorized%' THEN RAISE; END IF;
  END;
  BEGIN
    UPDATE channels SET is_encrypted = false
     WHERE id = 'eeee1111-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: is_encrypted was writable by hand';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  only a channel manager turns encryption off, and only through the function';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF set_channel_encrypted('eeee1111-0000-4000-8000-000000000001', false) ->> 'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a moderator could not turn encryption off';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM messages
                  WHERE channel_id = 'eeee1111-0000-4000-8000-000000000001'
                    AND is_system AND ciphertext LIKE '%turned encryption off%') THEN
    RAISE EXCEPTION 'FAIL: turning encryption off said nothing in the channel';
  END IF;
  IF (SELECT c ->> 'is_encrypted' FROM jsonb_array_elements(get_server_details() -> 'channels') c
       WHERE c ->> 'id' = 'eeee1111-0000-4000-8000-000000000001') <> 'false' THEN
    RAISE EXCEPTION 'FAIL: clients are not told the channel is unencrypted';
  END IF;
  RAISE NOTICE 'ok  a moderator turns it off, the channel is told, and so is every client';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000005","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  INSERT INTO messages (channel_id, ciphertext, key_version)
  VALUES ('eeee1111-0000-4000-8000-000000000001', 'in the clear', 0);
  -- 019: a poll too, which the channel's other messages being clear made
  -- impossible to post sealed.
  INSERT INTO messages (channel_id, ciphertext, key_version, poll)
  VALUES ('eeee1111-0000-4000-8000-000000000001', 'in the clear', 0,
          jsonb_build_object('options', 2, 'multiple', false,
                             'closes_at', (now() + interval '1 day')::TEXT));
  RAISE NOTICE 'ok  members post in the clear once it is off, polls included';
END $$;

RESET ROLE;
DO $$
DECLARE v_r JSONB;
BEGIN
  -- Ben is banned and sealed into a key two hours old: an encrypted channel
  -- would change it now. This one does not.
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work('77777777-eeee-4eee-8eee-000000000001');
  IF v_r -> 'work' @> '[{"rotate": true}]' THEN
    RAISE EXCEPTION 'FAIL: an unencrypted channel changed its key: %', v_r;
  END IF;
  RAISE NOTICE 'ok  an unencrypted channel never changes its key';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  PERFORM set_channel_encrypted('eeee1111-0000-4000-8000-000000000001', true);
END $$;

RESET ROLE;
DO $$
DECLARE v_r JSONB;
BEGIN
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work('77777777-eeee-4eee-8eee-000000000001');
  IF NOT v_r -> 'work' @> '[{"rotate": true}]' THEN
    RAISE EXCEPTION 'FAIL: turning encryption back on left a banned member''s key in place: %', v_r;
  END IF;
  RAISE NOTICE 'ok  turning it back on changes the key past whoever was removed meanwhile';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  PERFORM set_channel_encrypted('eeee1111-0000-4000-8000-000000000001', false);
  PERFORM set_channel_private('eeee1111-0000-4000-8000-000000000001', true);
  IF NOT (SELECT is_encrypted FROM channels WHERE id = 'eeee1111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a channel closed while unencrypted stayed unencrypted';
  END IF;
  IF set_channel_encrypted('eeee1111-0000-4000-8000-000000000001', false) ->> 'reason'
     <> 'not_public_text' THEN
    RAISE EXCEPTION 'FAIL: a private channel''s encryption was turned off';
  END IF;
  RAISE NOTICE 'ok  private channels are always encrypted, closing one included';
END $$;
RESET ROLE;


-- ============================================================
-- 24. A stored file is read where it was sent (016)
-- ============================================================
-- In Gamma: g5 in a private channel, g5 and g6 in a server DM, g7 in neither.
-- Each object is g5's.
RESET ROLE;
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('eeee1111-0000-4000-8000-0000000000f1', 'eeee0000-0000-4000-8000-000000000001', 'closed', 'text', true),
  ('eeee1111-0000-4000-8000-0000000000f2', 'eeee0000-0000-4000-8000-000000000001', 'open', 'text', false);
INSERT INTO channel_members (channel_id, user_id)
VALUES ('eeee1111-0000-4000-8000-0000000000f1', '77777777-eeee-4eee-8eee-000000000005');
INSERT INTO storage.objects (bucket_id, name, owner) VALUES
  ('chat-eeee0000-0000-4000-8000-000000000001',
   'eeee1111-0000-4000-8000-0000000000f1/closed.bin', '77777777-eeee-4eee-8eee-000000000005'),
  ('chat-eeee0000-0000-4000-8000-000000000001',
   'eeee1111-0000-4000-8000-0000000000f2/open.bin', '77777777-eeee-4eee-8eee-000000000005'),
  ('chat-eeee0000-0000-4000-8000-000000000001',
   'dm_77777777-eeee-4eee-8eee-000000000005_77777777-eeee-4eee-8eee-000000000006/dm.bin',
   '77777777-eeee-4eee-8eee-000000000005'),
  ('chat-eeee0000-0000-4000-8000-000000000001',
   'elsewhere/stray.bin', '77777777-eeee-4eee-8eee-000000000005');

CREATE FUNCTION pg_temp.files_seen() RETURNS TEXT LANGUAGE sql AS $$
  SELECT string_agg(split_part(name, '/', 2), ',' ORDER BY split_part(name, '/', 2))
    FROM storage.objects
   WHERE bucket_id = 'chat-eeee0000-0000-4000-8000-000000000001'
     AND split_part(name, '/', 2) IN ('closed.bin', 'open.bin', 'dm.bin', 'stray.bin')
$$;

SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000007","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF pg_temp.files_seen() IS DISTINCT FROM 'open.bin' THEN
    RAISE EXCEPTION 'FAIL: a member in neither conversation read %', pg_temp.files_seen();
  END IF;
  RAISE NOTICE 'ok  a member outside a private channel or a DM cannot list or read its files';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000006","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF pg_temp.files_seen() IS DISTINCT FROM 'dm.bin,open.bin' THEN
    RAISE EXCEPTION 'FAIL: the other end of a DM read %', pg_temp.files_seen();
  END IF;
  RAISE NOTICE 'ok  the other end of a DM reads its files';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000005","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF pg_temp.files_seen() IS DISTINCT FROM 'closed.bin,dm.bin,open.bin,stray.bin' THEN
    RAISE EXCEPTION 'FAIL: a member in both, and the uploader, read %', pg_temp.files_seen();
  END IF;
  RAISE NOTICE 'ok  a private channel''s member reads its files, and an uploader their own';
END $$;

-- ============================================================
-- 25. A key lease is kept by doing the work (017)
-- ============================================================
-- Gamma's open channel from 24; g5 and g6 both after its key work.
RESET ROLE;
DELETE FROM app.channel_key_leases;

DO $$
DECLARE
  c  CONSTANT UUID := 'eeee1111-0000-4000-8000-0000000000f2';
  g5 CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000005';
  g6 CONSTANT UUID := '77777777-eeee-4eee-8eee-000000000006';
  v_expires TIMESTAMPTZ;
BEGIN
  IF NOT app.take_key_lease(c, g5) OR app.take_key_lease(c, g6) THEN
    RAISE EXCEPTION 'FAIL: the first to ask did not hold the work alone';
  END IF;

  -- Asking again without sealing anything keeps it, and does not extend it.
  UPDATE app.channel_key_leases
     SET expires_at = now() + interval '10 seconds',
         renewed_at = now() - interval '50 seconds'
   WHERE channel_id = c;
  IF NOT app.take_key_lease(c, g5) THEN
    RAISE EXCEPTION 'FAIL: a holder asking again was turned away from their own work';
  END IF;
  SELECT expires_at INTO v_expires FROM app.channel_key_leases WHERE channel_id = c;
  IF v_expires <> now() + interval '10 seconds' THEN
    RAISE EXCEPTION 'FAIL: asking without working renewed the lease';
  END IF;
  RAISE NOTICE 'ok  asking again without working keeps a lease but does not renew it';

  -- An entry stored is work done, and renews it.
  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES (c, 1, g6, g5, 'eph', 'ct', 'n');
  PERFORM app.take_key_lease(c, g5);
  SELECT expires_at INTO v_expires FROM app.channel_key_leases WHERE channel_id = c;
  IF v_expires <> now() + app.key_lease_length() THEN
    RAISE EXCEPTION 'FAIL: storing entries did not renew the lease';
  END IF;
  RAISE NOTICE 'ok  storing entries renews it';

  -- Not past the longest hold, however much is stored.
  UPDATE app.channel_key_leases
     SET expires_at = now() + interval '10 seconds',
         since = now() - interval '11 minutes',
         renewed_at = now() - interval '50 seconds',
         progress_at = now()
   WHERE channel_id = c;
  PERFORM app.take_key_lease(c, g5);
  SELECT expires_at INTO v_expires FROM app.channel_key_leases WHERE channel_id = c;
  IF v_expires <> now() + interval '10 seconds' THEN
    RAISE EXCEPTION 'FAIL: a lease was renewed past the longest hold';
  END IF;
  RAISE NOTICE 'ok  nobody holds it past the longest hold';

  -- Run out: its holder rests, and somebody else asking gets it.
  UPDATE app.channel_key_leases SET expires_at = now() - interval '1 second'
   WHERE channel_id = c;
  IF app.take_key_lease(c, g5) THEN
    RAISE EXCEPTION 'FAIL: a lapsed holder took the work straight back';
  END IF;
  -- Two statements: one query would read the holder from before it changed.
  IF NOT app.take_key_lease(c, g6) THEN
    RAISE EXCEPTION 'FAIL: another member could not take a lapsed lease';
  END IF;
  IF (SELECT holder FROM app.channel_key_leases WHERE channel_id = c) <> g6 THEN
    RAISE EXCEPTION 'FAIL: a lapsed lease taken stayed with its old holder';
  END IF;
  RAISE NOTICE 'ok  a lapsed lease goes to somebody else asking, not back to its holder';

  -- With nobody else asking, it comes back once the rest is over.
  UPDATE app.channel_key_leases
     SET holder = g5, expires_at = now() - app.key_lease_length() - interval '1 second'
   WHERE channel_id = c;
  IF NOT app.take_key_lease(c, g5) THEN
    RAISE EXCEPTION 'FAIL: a rested holder could not take the work again';
  END IF;
  RAISE NOTICE 'ok  a rested holder takes it again';
END $$;


-- ============================================================
-- 26. A server's own icon (021)
-- ============================================================
-- In Gamma: ann made its admin, ben a member who is not one. The `ffff…`
-- folder stands for any other server on the project.
RESET ROLE;
UPDATE users SET is_banned = false, kicked_at = NULL, is_server_admin = true
 WHERE id = '77777777-eeee-4eee-8eee-000000000001';
UPDATE users SET is_banned = false, kicked_at = NULL, is_server_admin = false
 WHERE id = '77777777-eeee-4eee-8eee-000000000002';

DO $$
BEGIN
  IF (SELECT allowed_mime_types FROM storage.buckets WHERE id = 'servers')
     IS DISTINCT FROM ARRAY['image/png'] THEN
    RAISE EXCEPTION 'FAIL: the public icon bucket takes any type, so it can host a page';
  END IF;
  RAISE NOTICE 'ok  the public icon bucket takes a PNG and nothing else';
END $$;

SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000001","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  INSERT INTO storage.objects (bucket_id, name, metadata)
  VALUES ('servers', 'eeee0000-0000-4000-8000-000000000001/icon.img',
          '{"size": 2000}'::jsonb);
  RAISE NOTICE 'ok  an admin stores an icon in their own server''s folder';

  BEGIN
    INSERT INTO storage.objects (bucket_id, name, metadata)
    VALUES ('servers', 'ffff0000-0000-4000-8000-000000000001/icon.img',
            '{"size": 2000}'::jsonb);
    RAISE EXCEPTION 'FAIL: an admin of one server stored an icon for another';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  but not in another server''s';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"77777777-eeee-4eee-8eee-000000000002","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, metadata)
    VALUES ('servers', 'eeee0000-0000-4000-8000-000000000001/mine.img',
            '{"size": 2000}'::jsonb);
    RAISE EXCEPTION 'FAIL: a member who is not an admin stored a server icon';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  DELETE FROM storage.objects
   WHERE bucket_id = 'servers'
     AND name = 'eeee0000-0000-4000-8000-000000000001/icon.img';
  RESET ROLE;
  IF NOT EXISTS (SELECT 1 FROM storage.objects
                  WHERE bucket_id = 'servers'
                    AND name = 'eeee0000-0000-4000-8000-000000000001/icon.img') THEN
    RAISE EXCEPTION 'FAIL: a member who is not an admin deleted the server icon';
  END IF;
  RAISE NOTICE 'ok  a member who is not an admin can neither store nor remove one';
END $$;

-- ---------- bounded between sweeps ----------
RESET ROLE;
DO $$
BEGIN
  FOR i IN 2..app.server_icons_per_server() LOOP
    INSERT INTO storage.objects (bucket_id, name, metadata)
    VALUES ('servers', 'eeee0000-0000-4000-8000-000000000001/' || i || '.img',
            '{"size": 2000}'::jsonb);
  END LOOP;

  BEGIN
    INSERT INTO storage.objects (bucket_id, name, metadata)
    VALUES ('servers', 'eeee0000-0000-4000-8000-000000000001/over.img',
            '{"size": 2000}'::jsonb);
    RAISE EXCEPTION 'FAIL: a server may hold icons without bound';
  EXCEPTION WHEN disk_full THEN NULL;
  END;

  -- One server's ceiling is not another's.
  INSERT INTO storage.objects (bucket_id, name, metadata)
  VALUES ('servers', 'ffff0000-0000-4000-8000-000000000001/icon.img',
          '{"size": 2000}'::jsonb);
  RAISE NOTICE 'ok  a server holds app.server_icons_per_server() icons and no more';
END $$;

-- ---------- and the one nobody names is swept ----------
DO $$
DECLARE v_orphans TEXT[];
BEGIN
  UPDATE storage.objects SET created_at = now() - interval '2 hours'
   WHERE bucket_id = 'servers';
  UPDATE servers SET icon_url = 'eeee0000-0000-4000-8000-000000000001/icon.img'
   WHERE id = 'eeee0000-0000-4000-8000-000000000001';

  SELECT array_agg(object_name) INTO v_orphans
    FROM app.orphaned_attachments() WHERE bucket = 'servers';

  IF 'eeee0000-0000-4000-8000-000000000001/icon.img' = ANY(v_orphans) THEN
    RAISE EXCEPTION 'FAIL: the icon a server shows was swept';
  END IF;
  IF NOT ('eeee0000-0000-4000-8000-000000000001/2.img' = ANY(v_orphans)
          AND 'ffff0000-0000-4000-8000-000000000001/icon.img' = ANY(v_orphans)) THEN
    RAISE EXCEPTION 'FAIL: an icon no server names is not swept';
  END IF;
  RAISE NOTICE 'ok  the sweep keeps the icon a server shows and collects the rest';
END $$;


-- ============================================================
-- 27. A bot's player belongs to its call (023)
-- ============================================================
-- In Delta: dee, who is in the private #hideout and the private #backroom
-- call; eli, who is in neither; and a music bot, in both. The bot plays to
-- the public #lounge call from #hideout, and to #backroom.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('88888888-dddd-4ddd-8ddd-000000000001'),  -- dee
  ('88888888-dddd-4ddd-8ddd-000000000002'),  -- eli
  ('88888888-dddd-4ddd-8ddd-000000000003');  -- the bot
INSERT INTO servers (id, name, livekit_url) VALUES
  ('dddd0000-0000-4000-8000-000000000001', 'Delta', 'ws://lan.test:7880');
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('dddd1111-0000-4000-8000-000000000001', 'dddd0000-0000-4000-8000-000000000001', 'general',  'text',  false),
  ('dddd1111-0000-4000-8000-000000000002', 'dddd0000-0000-4000-8000-000000000001', 'hideout',  'text',  true),
  ('dddd1111-0000-4000-8000-000000000003', 'dddd0000-0000-4000-8000-000000000001', 'lounge',   'voice', false),
  ('dddd1111-0000-4000-8000-000000000004', 'dddd0000-0000-4000-8000-000000000001', 'backroom', 'voice', true);
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key, is_bot)
VALUES
  ('88888888-dddd-4ddd-8ddd-000000000001', 'dddd0000-0000-4000-8000-000000000001',
   'dee', 'Dee', 'pk-dee', 'sid-dee', 'chat-dee', false),
  ('88888888-dddd-4ddd-8ddd-000000000002', 'dddd0000-0000-4000-8000-000000000001',
   'eli', 'Eli', 'pk-eli', 'sid-eli', 'chat-eli', false),
  ('88888888-dddd-4ddd-8ddd-000000000003', 'dddd0000-0000-4000-8000-000000000001',
   'dj', 'DJ', 'pk-dj', 'sid-dj', NULL, true);
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('dddd1111-0000-4000-8000-000000000002', '88888888-dddd-4ddd-8ddd-000000000001'),
  ('dddd1111-0000-4000-8000-000000000002', '88888888-dddd-4ddd-8ddd-000000000003'),
  ('dddd1111-0000-4000-8000-000000000004', '88888888-dddd-4ddd-8ddd-000000000001'),
  ('dddd1111-0000-4000-8000-000000000004', '88888888-dddd-4ddd-8ddd-000000000003');
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'dddd0000-0000-4000-8000-000000000001';

-- Written as the bot, so `attest_messages` stamps it the sender, and then the
-- trigger decides what is left of `call`.
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000003');
INSERT INTO messages (id, channel_id, ciphertext, key_version, blocks) VALUES
  (9901, 'dddd1111-0000-4000-8000-000000000002', '', 0,
   '{"v":1,"live":true,"call":"dddd1111-0000-4000-8000-000000000003","blocks":[
      {"type":"image","path":"dddd1111-0000-4000-8000-000000000002/cover.jpg"}]}'),
  (9902, 'dddd1111-0000-4000-8000-000000000002', '', 0,
   '{"v":1,"live":true,"call":"dddd1111-0000-4000-8000-000000000004","blocks":[]}'),
  -- A text channel is not a call.
  (9903, 'dddd1111-0000-4000-8000-000000000002', '', 0,
   '{"v":1,"live":true,"call":"dddd1111-0000-4000-8000-000000000001","blocks":[]}'),
  -- Nor is something that is not an id, nor a call on another server.
  (9904, 'dddd1111-0000-4000-8000-000000000002', '', 0,
   '{"v":1,"live":true,"call":"lounge","blocks":[]}'),
  (9905, 'dddd1111-0000-4000-8000-000000000002', '', 0,
   '{"v":1,"live":true,"call":"aaaa1111-0000-4000-8000-000000000001","blocks":[]}'),
  -- A panel that is not live plays to no call.
  (9906, 'dddd1111-0000-4000-8000-000000000002', '', 0,
   '{"v":1,"call":"dddd1111-0000-4000-8000-000000000003","blocks":[]}');
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000001');
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (9907, 'dddd1111-0000-4000-8000-000000000002', 'play-from-dee', 'n', 's', 1);

DO $$
BEGIN
  IF (SELECT blocks ->> 'call' FROM messages WHERE id = 9901)
     IS DISTINCT FROM 'dddd1111-0000-4000-8000-000000000003'
     OR (SELECT blocks ->> 'call' FROM messages WHERE id = 9902)
     IS DISTINCT FROM 'dddd1111-0000-4000-8000-000000000004' THEN
    RAISE EXCEPTION 'FAIL: a bot''s own call was taken off its player';
  END IF;
  IF EXISTS (SELECT 1 FROM messages WHERE id BETWEEN 9903 AND 9906 AND blocks ? 'call') THEN
    RAISE EXCEPTION 'FAIL: a panel kept a call that is not a voice channel on its server, or is not live';
  END IF;
  RAISE NOTICE 'ok  a live panel names a call on its server, or none';
END $$;

-- ---------- eli, in neither private channel ----------
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000002');
DO $$
DECLARE v_ids BIGINT[];
BEGIN
  SELECT array_agg(id ORDER BY id) INTO v_ids FROM messages
   WHERE channel_id = 'dddd1111-0000-4000-8000-000000000002';
  IF v_ids IS DISTINCT FROM ARRAY[9901]::BIGINT[] THEN
    RAISE EXCEPTION 'FAIL: outside #hideout, the public call''s player and nothing else should read: %', v_ids;
  END IF;
  RAISE NOTICE 'ok  a public call''s player reads from a private channel, and the rest of it does not';

  SELECT array_agg(id) INTO v_ids
    FROM call_live_messages('dddd1111-0000-4000-8000-000000000003');
  IF v_ids IS DISTINCT FROM ARRAY[9901]::BIGINT[] THEN
    RAISE EXCEPTION 'FAIL: the call''s players were %, not its one', v_ids;
  END IF;
  IF EXISTS (SELECT 1 FROM call_live_messages('dddd1111-0000-4000-8000-000000000004')) THEN
    RAISE EXCEPTION 'FAIL: a private call''s player reached somebody who cannot join it';
  END IF;
  IF EXISTS (SELECT 1 FROM channel_live_messages('dddd1111-0000-4000-8000-000000000002')) THEN
    RAISE EXCEPTION 'FAIL: a private channel''s bar opened to somebody outside it';
  END IF;
  RAISE NOTICE 'ok  a call''s players come back to who can see the call';

  IF NOT app.can_read_attachment('dddd1111-0000-4000-8000-000000000002/cover.jpg') THEN
    RAISE EXCEPTION 'FAIL: the call could not read its player''s cover';
  END IF;
  IF app.can_read_attachment('dddd1111-0000-4000-8000-000000000002/other.jpg') THEN
    RAISE EXCEPTION 'FAIL: a player''s call read a file of the channel the player does not draw';
  END IF;
  RAISE NOTICE 'ok  the call reads its player''s cover and no other file of the channel';

  INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version,
                        to_bot, reply_to, is_interaction, action_id)
  VALUES ('dddd1111-0000-4000-8000-000000000002', 'skip', 'n', 's', 0,
          '88888888-dddd-4ddd-8ddd-000000000003', 9901, true, 'skip');
  RAISE NOTICE 'ok  somebody who can see the call presses its player';

  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version,
                          to_bot, reply_to, is_interaction, action_id)
    VALUES ('dddd1111-0000-4000-8000-000000000002', 'skip', 'n', 's', 0,
            '88888888-dddd-4ddd-8ddd-000000000003', 9902, true, 'skip');
    RAISE EXCEPTION 'FAIL: a private call''s player was pressed from outside it';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version,
                          to_bot, reply_to, is_interaction, action_id)
    VALUES ('dddd1111-0000-4000-8000-000000000002', 'skip', 'n', 's', 0,
            '88888888-dddd-4ddd-8ddd-000000000003', 9906, true, 'skip');
    RAISE EXCEPTION 'FAIL: a panel playing to no call was pressed from outside its channel';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, to_bot)
    VALUES ('dddd1111-0000-4000-8000-000000000002', '/play', 'n', 's', 0,
            '88888888-dddd-4ddd-8ddd-000000000003');
    RAISE EXCEPTION 'FAIL: somebody outside a private channel posted in it through its player';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  and nothing else: not a private call''s, not a panel with no call, not a message';
END $$;

-- ---------- dee, in both ----------
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000001');
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM call_live_messages('dddd1111-0000-4000-8000-000000000004')
                  WHERE id = 9902) THEN
    RAISE EXCEPTION 'FAIL: a private call''s player did not reach somebody in the call';
  END IF;
  RAISE NOTICE 'ok  a private call''s player reaches the people who can join it';
END $$;

-- ---------- mallory, on another server ----------
SELECT pg_temp.as_member('22222222-bbbb-4bbb-8bbb-000000000001');
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM messages WHERE id IN (9901, 9902))
     OR EXISTS (SELECT 1 FROM call_live_messages('dddd1111-0000-4000-8000-000000000003')) THEN
    RAISE EXCEPTION 'FAIL: another server''s member read a call''s player';
  END IF;
  RAISE NOTICE 'ok  another server''s member reads no call''s player';
END $$;

-- ---------- a player that stops is the call's no longer ----------
RESET ROLE;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000003');
UPDATE messages SET blocks = '{"v":1,"blocks":[]}' WHERE id = 9901;
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000002');
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM messages WHERE id = 9901) THEN
    RAISE EXCEPTION 'FAIL: a player redrawn without its live mark still read outside its channel';
  END IF;
  IF app.can_read_attachment('dddd1111-0000-4000-8000-000000000002/cover.jpg') THEN
    RAISE EXCEPTION 'FAIL: a player that stopped still opened its cover to the call';
  END IF;
  RAISE NOTICE 'ok  a player that stops goes back to its channel''s readers';
END $$;

RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;
DO $$
BEGIN
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime has never run here — nothing to deliver from';
    RETURN;
  END IF;
  -- #hideout is private, so its players' news reaches the call's topic as
  -- well: the server's for the public #lounge, its own for #backroom.
  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'server:dddd0000-0000-4000-8000-000000000001'
                    AND event = 'message' AND payload->>'id' = '9901') THEN
    RAISE EXCEPTION 'FAIL: a player in a private channel was not told to its public call';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'server:dddd0000-0000-4000-8000-000000000001'
                    AND event = 'message_changed' AND payload->>'message_id' = '9901') THEN
    RAISE EXCEPTION 'FAIL: a player that stopped was not told to its call';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM realtime.messages
                  WHERE topic = 'channel:dddd1111-0000-4000-8000-000000000004'
                    AND event = 'message' AND payload->>'id' = '9902') THEN
    RAISE EXCEPTION 'FAIL: a private call''s player was not told to its own topic';
  END IF;
  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE topic = 'server:dddd0000-0000-4000-8000-000000000001'
                AND payload->>'id' IN ('9902', '9907')) THEN
    RAISE EXCEPTION 'FAIL: a private call''s player, or #hideout''s own message, reached the server''s topic';
  END IF;
  RAISE NOTICE 'ok  a player''s news reaches its call''s topic, and no further';
END $$;

-- ============================================================
-- 28. Only a bot draws a panel, edits included (024)
-- ============================================================
-- dee sends the bot a command from #hideout: a plain row of her own, the one
-- kind a private channel holds. Writing blocks onto it afterwards would have
-- put her interface in the bar of everybody in the public call, and opened
-- whatever file of #hideout it named to them.
RESET ROLE;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000001');
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_id BIGINT;
BEGIN
  INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, to_bot)
  VALUES ('dddd1111-0000-4000-8000-000000000002', '/play', 'n', 's', 0,
          '88888888-dddd-4ddd-8ddd-000000000003')
  RETURNING id INTO v_id;
  PERFORM set_config('rift_test.command', v_id::TEXT, true);
  BEGIN
    UPDATE messages SET blocks =
      '{"v":1,"live":true,"call":"dddd1111-0000-4000-8000-000000000003","blocks":[
         {"type":"image","path":"dddd1111-0000-4000-8000-000000000002/secret.jpg"}]}'
     WHERE id = v_id;
    RAISE EXCEPTION 'FAIL: a member drew a panel onto their own message';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a member cannot write blocks onto a message of their own';
END $$;

RESET ROLE;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000002');
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM messages
              WHERE id = current_setting('rift_test.command')::BIGINT)
     OR app.can_read_attachment('dddd1111-0000-4000-8000-000000000002/secret.jpg') THEN
    RAISE EXCEPTION 'FAIL: outside #hideout, a member''s message or its file read through the call';
  END IF;
  RAISE NOTICE 'ok  so nothing of #hideout reaches the call through one';
END $$;

-- The bot still redraws its own, and plays to the call again.
RESET ROLE;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000003');
SET LOCAL ROLE authenticated;
UPDATE messages SET blocks =
  '{"v":1,"live":true,"call":"dddd1111-0000-4000-8000-000000000003","blocks":[]}'
 WHERE id = 9901;
DO $$
BEGIN
  IF (SELECT blocks ->> 'call' FROM messages WHERE id = 9901)
     IS DISTINCT FROM 'dddd1111-0000-4000-8000-000000000003' THEN
    RAISE EXCEPTION 'FAIL: a bot could not redraw its own player';
  END IF;
  RAISE NOTICE 'ok  a bot still redraws its own panel';
END $$;

-- A row that is not a bot's names no call, however it was written: here past
-- every policy, as the table's owner.
RESET ROLE;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000001');
DO $$
DECLARE
  v_id BIGINT;
BEGIN
  INSERT INTO messages (channel_id, ciphertext, key_version, blocks)
  VALUES ('dddd1111-0000-4000-8000-000000000002', '', 0,
          '{"v":1,"live":true,"call":"dddd1111-0000-4000-8000-000000000003","blocks":[]}')
  RETURNING id INTO v_id;
  IF (SELECT blocks ? 'call' FROM messages WHERE id = v_id) THEN
    RAISE EXCEPTION 'FAIL: a member''s row named a call';
  END IF;
  RAISE NOTICE 'ok  a call is a bot''s to name';
END $$;

-- ── member_sidebar: the five requests, in one ───────────────
RESET ROLE;
SELECT pg_temp.as_member('88888888-dddd-4ddd-8ddd-000000000001');
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v JSONB := member_sidebar(51);
  v_ids UUID[];
BEGIN
  IF (v -> 'people') IS DISTINCT FROM (
       SELECT COALESCE(jsonb_agg(to_jsonb(m) - 'ordinality' ORDER BY m.ordinality), '[]')
         FROM list_members(p_bots => FALSE, p_limit => 51) WITH ORDINALITY AS m) THEN
    RAISE EXCEPTION 'FAIL: the sidebar''s people are not list_members''s';
  END IF;
  IF (v -> 'bots') IS DISTINCT FROM (
       SELECT COALESCE(jsonb_agg(to_jsonb(m) - 'ordinality' ORDER BY m.ordinality), '[]')
         FROM list_members(p_bots => TRUE, p_limit => 51) WITH ORDINALITY AS m) THEN
    RAISE EXCEPTION 'FAIL: the sidebar''s bots are not list_members''s';
  END IF;
  IF jsonb_array_length(v -> 'people') = 0 THEN
    RAISE EXCEPTION 'FAIL: the sidebar found nobody, so proved nothing';
  END IF;
  IF (v -> 'counts') IS DISTINCT FROM member_counts() THEN
    RAISE EXCEPTION 'FAIL: the sidebar''s counts are not member_counts''s';
  END IF;

  SELECT array_agg((e ->> 'id')::UUID) INTO v_ids
    FROM jsonb_array_elements((v -> 'bots') || (v -> 'people')) e;
  IF (SELECT count(*) FROM jsonb_array_elements(v -> 'assignments'))
     <> (SELECT count(*) FROM member_roles_for(v_ids)) THEN
    RAISE EXCEPTION 'FAIL: the sidebar''s assignments are not member_roles_for''s';
  END IF;
  IF (SELECT count(*) FROM jsonb_array_elements(v -> 'roles') r
       WHERE (r ->> 'server_id')::UUID IS DISTINCT FROM app.server_id()) > 0 THEN
    RAISE EXCEPTION 'FAIL: the sidebar showed another server''s role';
  END IF;
  IF jsonb_array_length(v -> 'roles') <> (SELECT count(*) FROM roles) THEN
    RAISE EXCEPTION 'FAIL: the sidebar''s roles are not what the member can read';
  END IF;
  RAISE NOTICE 'ok  the sidebar is the five requests it replaces';
END $$;

RESET ROLE;
SET LOCAL ROLE anon;
DO $$
BEGIN
  PERFORM member_sidebar();
  RAISE EXCEPTION 'FAIL: anon read the member sidebar';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  anon cannot read the member sidebar';
END $$;


-- ============================================================
-- 29. Permissions per channel (027)
-- ============================================================
-- In Foxtrot: fay (Admin), ivy (Moderator), jay (Keepers: manages channels and
-- nothing else), gus (Writers, and Quiet), hal (no roles), kim (banned).
-- #news is text, #stage voice.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('99999999-f0f0-4f0f-8f0f-000000000001'),  -- fay
  ('99999999-f0f0-4f0f-8f0f-000000000002'),  -- ivy
  ('99999999-f0f0-4f0f-8f0f-000000000003'),  -- jay
  ('99999999-f0f0-4f0f-8f0f-000000000004'),  -- gus
  ('99999999-f0f0-4f0f-8f0f-000000000005'),  -- hal
  ('99999999-f0f0-4f0f-8f0f-000000000006');  -- kim
INSERT INTO servers (id, name, livekit_url) VALUES
  ('f0f00000-0000-4000-8000-000000000001', 'Foxtrot', 'ws://lan.test:7880');
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('f0f01111-0000-4000-8000-000000000001', 'f0f00000-0000-4000-8000-000000000001', 'news',  'text'),
  ('f0f01111-0000-4000-8000-000000000002', 'f0f00000-0000-4000-8000-000000000001', 'stage', 'voice');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key, is_banned)
SELECT ('99999999-f0f0-4f0f-8f0f-00000000000' || n)::UUID,
       'f0f00000-0000-4000-8000-000000000001', name, initcap(name),
       'pk-' || name, 'sid-' || name, 'chat-' || name, name = 'kim'
  FROM (VALUES (1, 'fay'), (2, 'ivy'), (3, 'jay'), (4, 'gus'), (5, 'hal'), (6, 'kim')) v(n, name);
-- @everyone here cannot attach, so jay has a bit he does not hold.
UPDATE roles SET permissions = permissions & ~app.perm('ATTACH_FILES')
 WHERE server_id = 'f0f00000-0000-4000-8000-000000000001' AND is_everyone;
INSERT INTO roles (id, server_id, name, position, permissions) VALUES
  ('f0f02222-0000-4000-8000-000000000001', 'f0f00000-0000-4000-8000-000000000001', 'Writers', 10, 0),
  ('f0f02222-0000-4000-8000-000000000002', 'f0f00000-0000-4000-8000-000000000001', 'Quiet',   11, 0),
  ('f0f02222-0000-4000-8000-000000000003', 'f0f00000-0000-4000-8000-000000000001', 'Keepers', 100,
   app.perm('MANAGE_CHANNELS')),
  ('f0f02222-0000-4000-8000-000000000004', 'f0f00000-0000-4000-8000-000000000001', 'Higher',  250, 0);
INSERT INTO member_roles (user_id, role_id)
SELECT '99999999-f0f0-4f0f-8f0f-000000000001'::UUID, id FROM roles
 WHERE server_id = 'f0f00000-0000-4000-8000-000000000001' AND name = 'Admin'
UNION ALL
SELECT '99999999-f0f0-4f0f-8f0f-000000000002'::UUID, id FROM roles
 WHERE server_id = 'f0f00000-0000-4000-8000-000000000001' AND name = 'Moderator'
UNION ALL
SELECT '99999999-f0f0-4f0f-8f0f-000000000003'::UUID, 'f0f02222-0000-4000-8000-000000000003'::UUID
UNION ALL
SELECT '99999999-f0f0-4f0f-8f0f-000000000004'::UUID, 'f0f02222-0000-4000-8000-000000000001'::UUID
UNION ALL
SELECT '99999999-f0f0-4f0f-8f0f-000000000004'::UUID, 'f0f02222-0000-4000-8000-000000000002'::UUID
UNION ALL
SELECT '99999999-f0f0-4f0f-8f0f-000000000006'::UUID, 'f0f02222-0000-4000-8000-000000000001'::UUID;
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'f0f00000-0000-4000-8000-000000000001';

-- ---------- nothing set: the channel is the server ----------
DO $$
BEGIN
  IF app.channel_permissions_of('f0f01111-0000-4000-8000-000000000001',
                                '99999999-f0f0-4f0f-8f0f-000000000005')
     <> app.permissions_of('99999999-f0f0-4f0f-8f0f-000000000005') THEN
    RAISE EXCEPTION 'FAIL: a channel with no overrides is not the server''s bits';
  END IF;
  IF app.channel_permissions_of('f0f01111-0000-4000-8000-000000000001',
                                '11111111-aaaa-4aaa-8aaa-000000000002') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a member of another server has bits in this channel';
  END IF;
  RAISE NOTICE 'ok  with no overrides a channel answers as the server does';
END $$;

-- ---------- who may write them ----------
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000005');  -- hal
DO $$
DECLARE v_everyone UUID;
BEGIN
  SELECT id INTO v_everyone FROM roles WHERE is_everyone;
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                          0, app.perm('SEND_MESSAGES')) ->> 'reason' <> 'forbidden' THEN
    RAISE EXCEPTION 'FAIL: a member who cannot manage the channel set an override';
  END IF;
  BEGIN
    INSERT INTO channel_overrides (channel_id, role_id, deny)
    VALUES ('f0f01111-0000-4000-8000-000000000001', v_everyone, app.perm('SEND_MESSAGES'));
    RAISE EXCEPTION 'FAIL: a member wrote channel_overrides directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  an override is written by a channel''s managers, through the call';
END $$;

SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000002');  -- ivy
DO $$
DECLARE v_everyone UUID;
BEGIN
  SELECT id INTO v_everyone FROM roles WHERE is_everyone;
  -- #news: only Writers post.
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                          0, app.perm('SEND_MESSAGES') | app.perm('ADD_REACTIONS')
                             | app.perm('MENTION_ALL')) ->> 'reason' <> 'ok'
     OR set_channel_override('f0f01111-0000-4000-8000-000000000001',
                             'f0f02222-0000-4000-8000-000000000001',
                             app.perm('SEND_MESSAGES'), 0) ->> 'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a moderator could not make #news read-only';
  END IF;
  -- #stage: nobody speaks.
  IF set_channel_override('f0f01111-0000-4000-8000-000000000002', v_everyone,
                          0, app.perm('SPEAK')) ->> 'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a moderator could not take speaking off #stage';
  END IF;

  -- A role at or above her own.
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001',
                          'f0f02222-0000-4000-8000-000000000004',
                          0, app.perm('SEND_MESSAGES')) ->> 'reason' <> 'forbidden' THEN
    RAISE EXCEPTION 'FAIL: a moderator shaped a role above her own';
  END IF;
  -- A bit a channel has no say in, one of the other kind, both answers at once.
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                          app.perm('VIEW_CHANNEL'), 0) ->> 'reason' <> 'invalid'
     OR set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                             app.perm('BAN_MEMBERS'), 0) ->> 'reason' <> 'invalid'
     OR set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                             app.perm('SPEAK'), 0) ->> 'reason' <> 'invalid'
     OR set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                             app.perm('PIN_MESSAGES'), app.perm('PIN_MESSAGES'))
          ->> 'reason' <> 'invalid' THEN
    RAISE EXCEPTION 'FAIL: an override outside the channel''s own bits was accepted';
  END IF;
  RAISE NOTICE 'ok  a moderator overrides the channel''s bits on roles below her';
END $$;

RESET ROLE;
DO $$
BEGIN
  PERFORM pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000002');
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001',
                          (SELECT id FROM roles r
                            WHERE r.server_id = 'aaaa0000-0000-4000-8000-000000000001'
                              AND r.is_everyone),
                          0, app.perm('SEND_MESSAGES')) ->> 'reason' <> 'no_such_role' THEN
    RAISE EXCEPTION 'FAIL: an override named another server''s role';
  END IF;
  RAISE NOTICE 'ok  an override names a role of the channel''s own server';
END $$;

-- jay manages channels but cannot attach, so cannot give it either.
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000003');
DO $$
DECLARE v_everyone UUID;
BEGIN
  SELECT id INTO v_everyone FROM roles WHERE is_everyone;
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                          app.perm('ATTACH_FILES'),
                          app.perm('SEND_MESSAGES') | app.perm('ADD_REACTIONS')
                          | app.perm('MENTION_ALL')) ->> 'reason' <> 'forbidden' THEN
    RAISE EXCEPTION 'FAIL: a manager allowed a bit he does not hold';
  END IF;
  -- ...but the bits he does hold are his to move, whatever else is on the row.
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001', v_everyone,
                          0, app.perm('SEND_MESSAGES') | app.perm('ADD_REACTIONS')
                             | app.perm('MENTION_ALL') | app.perm('CREATE_POLLS'))
       ->> 'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a manager could not deny a bit he holds';
  END IF;
  RAISE NOTICE 'ok  a manager moves only the bits he holds himself';
END $$;

-- fay (an admin) gives #news's Writers the file they lack, and takes pinning
-- off the Moderator role there.
SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000001');
DO $$
BEGIN
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001',
                          'f0f02222-0000-4000-8000-000000000001',
                          app.perm('SEND_MESSAGES') | app.perm('ATTACH_FILES')
                          | app.perm('CREATE_POLLS'), 0) ->> 'reason' <> 'ok'
     OR set_channel_override('f0f01111-0000-4000-8000-000000000001',
                             'f0f02222-0000-4000-8000-000000000002',
                             0, app.perm('SEND_MESSAGES')) ->> 'reason' <> 'ok'
     OR set_channel_override('f0f01111-0000-4000-8000-000000000001',
                             (SELECT id FROM roles WHERE name = 'Moderator'),
                             0, app.perm('PIN_MESSAGES')) ->> 'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an admin could not set an override';
  END IF;
  RAISE NOTICE 'ok  an admin sets any role''s override';
END $$;

-- ---------- what each of them may do now ----------
SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000005');  -- hal
DO $$
BEGIN
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
    VALUES ('f0f01111-0000-4000-8000-000000000001', 'hal-news', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a member posted in a channel that denies @everyone';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF app.can_attach('f0f01111-0000-4000-8000-000000000001/a.jpg')
     OR app.can_attach('dm_x/a.jpg') THEN
    RAISE EXCEPTION 'FAIL: hal may attach where nobody gave it him';
  END IF;
  IF (SELECT (c ->> 'my_permissions')::BIGINT & app.perm('SEND_MESSAGES')
        FROM jsonb_array_elements(get_server_details() -> 'channels') c
       WHERE c ->> 'id' = 'f0f01111-0000-4000-8000-000000000001') <> 0 THEN
    RAISE EXCEPTION 'FAIL: the server details offer hal the composer in #news';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM channel_overrides
                  WHERE channel_id = 'f0f01111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a member cannot read the overrides of a channel he sees';
  END IF;
  RAISE NOTICE 'ok  a read-only channel refuses a member''s post and says so';
END $$;

SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000004');  -- gus
INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version, mentions_all)
VALUES ('f0f01111-0000-4000-8000-000000000001', 'gus-news', 'n', 's', 1, true);
DO $$
BEGIN
  -- Writers allows and Quiet denies: between his own roles, allow wins.
  IF NOT app.has_channel_perm('f0f01111-0000-4000-8000-000000000001', 'SEND_MESSAGES') THEN
    RAISE EXCEPTION 'FAIL: a deny on one role beat an allow on another';
  END IF;
  IF (SELECT mentions_all FROM messages WHERE ciphertext = 'gus-news') THEN
    RAISE EXCEPTION 'FAIL: @all rang a channel that does not give it him';
  END IF;
  IF NOT app.can_attach('f0f01111-0000-4000-8000-000000000001/a.jpg') THEN
    RAISE EXCEPTION 'FAIL: a channel''s allow did not give a bit the server lacks';
  END IF;
  BEGIN
    INSERT INTO message_reactions (message_id, user_id, emoji)
    VALUES ((SELECT id FROM messages WHERE ciphertext = 'gus-news'), auth.uid(), '👍');
    RAISE EXCEPTION 'FAIL: a reaction landed where @everyone may not react';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a role the channel allows posts, and only what it allows';
END $$;

-- The details fold every channel's overrides in one pass (058); each answer
-- must be the one the per-channel rule gives, for gus (an allow and a deny
-- between his roles) and hal (@everyone's alone).
DO $$
DECLARE v_who UUID;
BEGIN
  FOREACH v_who IN ARRAY ARRAY['99999999-f0f0-4f0f-8f0f-000000000004',
                               '99999999-f0f0-4f0f-8f0f-000000000005']::UUID[] LOOP
    PERFORM pg_temp.as_member(v_who::TEXT);
    IF EXISTS (
      SELECT 1 FROM jsonb_array_elements(get_server_details() -> 'channels') c
       WHERE (c ->> 'my_permissions')::BIGINT
             IS DISTINCT FROM app.channel_permissions_of((c ->> 'id')::UUID, v_who)) THEN
      RAISE EXCEPTION 'FAIL: the details and the per-channel rule disagree for %', v_who;
    END IF;
  END LOOP;
  RAISE NOTICE 'ok  the details give each channel the bits the rule gives';
END $$;

SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000002');  -- ivy
DO $$
BEGIN
  IF app.can_pin_in('f0f01111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a role''s deny did not take pinning off it here';
  END IF;
  IF NOT app.has_channel_perm('f0f01111-0000-4000-8000-000000000001', 'MANAGE_MESSAGES') THEN
    RAISE EXCEPTION 'FAIL: a deny of one bit took another';
  END IF;
  RAISE NOTICE 'ok  a role''s deny takes that bit in that channel alone';
END $$;

-- ---------- an old message, where you can no longer post (028) ----------
-- hal's from before #news went read-only, and a bot's panel there. Written as
-- the owner of the table; the sender trigger takes each from the claims.
RESET ROLE;
INSERT INTO auth.users (id) VALUES ('99999999-f0f0-4f0f-8f0f-000000000007');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES ('99999999-f0f0-4f0f-8f0f-000000000007', 'f0f00000-0000-4000-8000-000000000001',
        'newsbot', 'NewsBot', 'pk-newsbot', 'sid-newsbot', 'chat-newsbot', true);
SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000005');  -- hal
INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
VALUES ('f0f01111-0000-4000-8000-000000000001', 'hal-old', 'n', 's', 1);
SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000007');  -- newsbot
INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
VALUES ('f0f01111-0000-4000-8000-000000000001', 'bot-panel', 'n', 's', 1);
SET LOCAL ROLE authenticated;

SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000005');  -- hal
DO $$
BEGIN
  BEGIN
    UPDATE messages SET nonce = 'n2' WHERE ciphertext = 'hal-old';
    RAISE EXCEPTION 'FAIL: a member rewrote an old message where he cannot post';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  read-only stops edits as well as posts';
END $$;

SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000004');  -- gus
DO $$
DECLARE v_n INT;
BEGIN
  UPDATE messages SET nonce = 'n2' WHERE ciphertext = 'gus-news';
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: a member the channel lets post could not edit there';
  END IF;
  RAISE NOTICE 'ok  whoever may post in a channel may edit there';
END $$;

SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000007');  -- newsbot
DO $$
DECLARE v_n INT;
BEGIN
  UPDATE messages SET nonce = 'n2' WHERE ciphertext = 'bot-panel';
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: a bot could not redraw its panel in a read-only channel';
  END IF;
  RAISE NOTICE 'ok  a bot still redraws its own panel in a read-only channel';
END $$;

SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000001');  -- fay
INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
VALUES ('f0f01111-0000-4000-8000-000000000001', 'fay-news', 'n', 's', 1);

RESET ROLE;
DO $$
BEGIN
  IF user_has_channel_permission('99999999-f0f0-4f0f-8f0f-000000000005',
                                 'f0f01111-0000-4000-8000-000000000002', 'SPEAK')
     OR NOT user_has_channel_permission('99999999-f0f0-4f0f-8f0f-000000000005',
                                        'f0f01111-0000-4000-8000-000000000002', 'CONNECT')
     OR NOT user_has_channel_permission('99999999-f0f0-4f0f-8f0f-000000000001',
                                        'f0f01111-0000-4000-8000-000000000002', 'SPEAK') THEN
    RAISE EXCEPTION 'FAIL: #stage does not keep everyone but its admin quiet';
  END IF;
  -- kim is banned, and Writers allows posting: still nothing.
  IF app.channel_permissions_of('f0f01111-0000-4000-8000-000000000001',
                                '99999999-f0f0-4f0f-8f0f-000000000006') <> 0 THEN
    RAISE EXCEPTION 'FAIL: an override handed a banned member a bit';
  END IF;
  RAISE NOTICE 'ok  a call asks the channel, and a ban leaves nothing to allow';
END $$;

SET LOCAL ROLE anon;
DO $$
BEGIN
  PERFORM set_channel_override('f0f01111-0000-4000-8000-000000000001',
                               'f0f02222-0000-4000-8000-000000000001', 0, 0);
  RAISE EXCEPTION 'FAIL: anon reached set_channel_override';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  anon cannot set an override';
END $$;
RESET ROLE;
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  PERFORM user_has_channel_permission('99999999-f0f0-4f0f-8f0f-000000000005',
                                      'f0f01111-0000-4000-8000-000000000002', 'SPEAK');
  RAISE EXCEPTION 'FAIL: a member asked about somebody else''s channel bits';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  only the service role asks about another member';
END $$;

-- Both zero is "inherit": the row goes.
SELECT pg_temp.as_member('99999999-f0f0-4f0f-8f0f-000000000001');
DO $$
BEGIN
  -- Called first, on its own: Postgres would run the EXISTS beside it before
  -- the call, and find the row the call was about to remove.
  IF set_channel_override('f0f01111-0000-4000-8000-000000000001',
                          'f0f02222-0000-4000-8000-000000000002', 0, 0) ->> 'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an admin could not clear an override';
  END IF;
  IF EXISTS (SELECT 1 FROM channel_overrides
              WHERE role_id = 'f0f02222-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: clearing an override left its row';
  END IF;
  RAISE NOTICE 'ok  an override set back to inherit is gone';
END $$;
RESET ROLE;


-- ============================================================
-- An invite that needs a Rift account (030)
-- ============================================================
-- Only an admin marks a link "needs a Rift account"; joining through one
-- needs a tag, which central vouches for and `register` checks before it
-- gets here. A ban keeps the tag, a kick does not, and the same account
-- arriving with a new identity takes its old membership over — unless that
-- membership is the owner's. Nobody but the service role reads a tag.

-- ── joining with a tag ──────────────────────────────────────────────────
-- Gamma is new and empty, so the first person through becomes its owner.
INSERT INTO servers (id, name, livekit_url)
VALUES ('cccc0000-0000-4000-8000-000000000001', 'Gamma', 'ws://lan.test:7880');
INSERT INTO invites (server_id, code, max_uses, needs_account) VALUES
  ('cccc0000-0000-4000-8000-000000000001', 'gam-acct', NULL, true),
  ('cccc0000-0000-4000-8000-000000000001', 'gam-open', NULL, false);
INSERT INTO auth.users (id) VALUES
  ('33330000-0000-4000-8000-000000000001'),
  ('33330000-0000-4000-8000-000000000002'),
  ('33330000-0000-4000-8000-000000000003'),
  ('33330000-0000-4000-8000-000000000004'),
  ('33330000-0000-4000-8000-000000000005'),
  ('33330000-0000-4000-8000-000000000006');

-- An admin and a plain member who are not people joining: put in by hand,
-- as the fixtures at the top are, so the first person *through a link* is
-- still the one who becomes the owner.
INSERT INTO auth.users (id) VALUES
  ('33330000-0000-4000-8000-0000000000a1'),
  ('33330000-0000-4000-8000-0000000000b2');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, is_server_admin)
VALUES
  ('33330000-0000-4000-8000-0000000000a1', 'cccc0000-0000-4000-8000-000000000001',
   'gadmin', 'GAdmin', 'pk-ga', 'sid-ga', true),
  ('33330000-0000-4000-8000-0000000000b2', 'cccc0000-0000-4000-8000-000000000001',
   'gplain', 'GPlain', 'pk-gp', 'sid-gp', false);
INSERT INTO member_roles (user_id, role_id)
SELECT '33330000-0000-4000-8000-0000000000a1', r.id FROM roles r
 WHERE r.server_id = 'cccc0000-0000-4000-8000-000000000001' AND r.name = 'Admin';
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'cccc0000-0000-4000-8000-000000000001';

-- ── who may mark a link ─────────────────────────────────────────────────
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('33330000-0000-4000-8000-0000000000b2');  -- gplain
DO $$
BEGIN
  INSERT INTO invites (server_id, created_by, needs_account)
  VALUES ('cccc0000-0000-4000-8000-000000000001',
          '33330000-0000-4000-8000-0000000000b2', true);
  RAISE EXCEPTION 'FAIL: a member who is not an admin marked a link';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  only an admin makes a link that needs an account';
END $$;
-- ...while the same member may still make an ordinary one, so the refusal
-- above is about the mark and nothing else.
INSERT INTO invites (server_id, created_by)
VALUES ('cccc0000-0000-4000-8000-000000000001',
        '33330000-0000-4000-8000-0000000000b2');

SELECT pg_temp.as_member('33330000-0000-4000-8000-0000000000a1');  -- gadmin
INSERT INTO invites (server_id, created_by, needs_account)
VALUES ('cccc0000-0000-4000-8000-000000000001',
        '33330000-0000-4000-8000-0000000000a1', true);
RESET ROLE;
UPDATE invites SET code = 'acct-alpha'
 WHERE created_by = '33330000-0000-4000-8000-0000000000a1' AND needs_account;

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('33330000-0000-4000-8000-0000000000b2');  -- gplain
DO $$
BEGIN
  IF set_invite_needs_account('acct-alpha', false) ->> 'reason' <> 'not_admin' THEN
    RAISE EXCEPTION 'FAIL: a member who is not an admin unmarked a link';
  END IF;
  RAISE NOTICE 'ok  only an admin changes whether a link needs an account';
END $$;
SELECT pg_temp.as_member('33330000-0000-4000-8000-0000000000a1');  -- gadmin
DO $$
BEGIN
  IF set_invite_needs_account('acct-alpha', false) ->> 'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an admin could not unmark a link';
  END IF;
  RAISE NOTICE 'ok  an admin unmarks a link';
END $$;
RESET ROLE;
DO $$
BEGIN
  IF (SELECT needs_account FROM invites WHERE code = 'acct-alpha') THEN
    RAISE EXCEPTION 'FAIL: unmarking a link left it marked';
  END IF;
END $$;
DELETE FROM invites WHERE code = 'acct-alpha';

DO $$
DECLARE v JSONB;
BEGIN
  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000001',
                     'pk-g1', 'sid-g1', 'gowner', 'G1');
  IF v ->> 'reason' IS DISTINCT FROM 'account_required' THEN
    RAISE EXCEPTION 'FAIL: a link that needs an account let a bare identity in: %', v;
  END IF;
  IF (SELECT uses FROM invites WHERE code = 'gam-acct') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a refused join used the link up';
  END IF;
  RAISE NOTICE 'ok  a link that needs an account refuses an identity without one';

  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000001',
                     'pk-g1', 'sid-g1', 'gowner', 'G1', 'tag-owner');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: an account with a tag could not join: %', v;
  END IF;
  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000002',
                     'pk-g2', 'sid-g2', 'gmember', 'G2', 'tag-m');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: a second account could not join: %', v;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM member_account_tags
                  WHERE user_id = '33330000-0000-4000-8000-000000000002'
                    AND server_id = 'cccc0000-0000-4000-8000-000000000001'
                    AND tag = 'tag-m') THEN
    RAISE EXCEPTION 'FAIL: a member who joined with a tag has none';
  END IF;
  RAISE NOTICE 'ok  an account joins and its tag is kept';
END $$;

-- ── a ban keeps the tag, a kick does not ────────────────────────────────
DO $$
DECLARE v JSONB;
BEGIN
  UPDATE users SET is_banned = true WHERE id = '33330000-0000-4000-8000-000000000002';
  IF NOT EXISTS (SELECT 1 FROM banned_tags
                  WHERE server_id = 'cccc0000-0000-4000-8000-000000000001'
                    AND tag = 'tag-m') THEN
    RAISE EXCEPTION 'FAIL: a ban did not keep the tag';
  END IF;
  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000003',
                     'pk-g3', 'sid-g3', 'gnew', 'G3', 'tag-m');
  IF v ->> 'reason' IS DISTINCT FROM 'user_banned' THEN
    RAISE EXCEPTION 'FAIL: a banned account came back with a new identity: %', v;
  END IF;
  -- The same tag on a link that does not need an account is still that account.
  v := register_user('gam-open', '33330000-0000-4000-8000-000000000003',
                     'pk-g3', 'sid-g3', 'gnew', 'G3', 'tag-m');
  IF v ->> 'reason' IS DISTINCT FROM 'user_banned' THEN
    RAISE EXCEPTION 'FAIL: a banned tag got in through an open link: %', v;
  END IF;
  RAISE NOTICE 'ok  a ban holds against the account, not the identity';

  UPDATE users SET is_banned = false WHERE id = '33330000-0000-4000-8000-000000000002';
  IF EXISTS (SELECT 1 FROM banned_tags WHERE tag = 'tag-m') THEN
    RAISE EXCEPTION 'FAIL: an unban left the tag banned';
  END IF;
  UPDATE users SET is_banned = true, kicked_at = now()
   WHERE id = '33330000-0000-4000-8000-000000000002';
  IF EXISTS (SELECT 1 FROM banned_tags WHERE tag = 'tag-m') THEN
    RAISE EXCEPTION 'FAIL: a kick banned the tag';
  END IF;
  UPDATE users SET is_banned = false, kicked_at = NULL
   WHERE id = '33330000-0000-4000-8000-000000000002';
  RAISE NOTICE 'ok  an unban or a kick leaves the tag free';
END $$;

-- ── the same account with a new identity ───────────────────────────────
INSERT INTO member_roles (user_id, role_id)
SELECT '33330000-0000-4000-8000-000000000002', r.id FROM roles r
 WHERE r.server_id = 'cccc0000-0000-4000-8000-000000000001' AND r.name = 'Moderator';

DO $$
DECLARE v JSONB;
BEGIN
  -- Refused for another reason: nothing is taken over.
  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000004',
                     'pk-g4', 'sid-g4', 'gowner', 'G4', 'tag-m');
  IF v ->> 'reason' IS DISTINCT FROM 'username_taken' THEN
    RAISE EXCEPTION 'FAIL: expected username_taken, got %', v;
  END IF;
  IF (SELECT is_banned FROM users WHERE id = '33330000-0000-4000-8000-000000000002')
     OR NOT EXISTS (SELECT 1 FROM member_account_tags
                     WHERE user_id = '33330000-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: a refused join took the old membership over';
  END IF;
  RAISE NOTICE 'ok  a refused join leaves the old membership alone';

  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000004',
                     'pk-g4', 'sid-g4', 'gtaker', 'G4', 'tag-m');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: the same account with a new identity was refused: %', v;
  END IF;
  IF NOT (SELECT is_banned AND kicked_at IS NOT NULL AND left_at IS NOT NULL
            FROM users WHERE id = '33330000-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: the old membership was not left';
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles
              WHERE user_id = '33330000-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: the old membership kept its roles';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM member_account_tags
                  WHERE tag = 'tag-m'
                    AND user_id = '33330000-0000-4000-8000-000000000004') THEN
    RAISE EXCEPTION 'FAIL: the new identity does not hold the tag';
  END IF;
  RAISE NOTICE 'ok  the same account with a new identity takes its membership over';

  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000005',
                     'pk-g5', 'sid-g5', 'gsteal', 'G5', 'tag-owner');
  IF v ->> 'reason' IS DISTINCT FROM 'account_in_use' THEN
    RAISE EXCEPTION 'FAIL: the owner''s membership was taken over: %', v;
  END IF;
  IF (SELECT is_banned FROM users WHERE id = '33330000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a refused take-over touched the owner';
  END IF;
  RAISE NOTICE 'ok  the owner''s membership is never taken over';
END $$;

-- ── banning the identity that was taken over bans the account ──────────
-- The old identity is the one whose messages a moderator sees, so it is the
-- one they ban. The account, now under the new identity, goes with it.
DO $$
BEGIN
  UPDATE users SET is_banned = true, kicked_at = NULL, left_at = NULL
   WHERE id = '33330000-0000-4000-8000-000000000002';
  IF NOT EXISTS (SELECT 1 FROM banned_tags WHERE tag = 'tag-m') THEN
    RAISE EXCEPTION 'FAIL: banning the old identity did not ban the account';
  END IF;
  IF NOT (SELECT is_banned FROM users WHERE id = '33330000-0000-4000-8000-000000000004') THEN
    RAISE EXCEPTION 'FAIL: the account stayed in under its new identity';
  END IF;
  RAISE NOTICE 'ok  banning an identity the account left bans the account';
END $$;

-- ── a member who left, in privacy mode, comes back through the link ─────
DO $$
DECLARE v JSONB;
BEGIN
  INSERT INTO auth.users (id) VALUES ('33330000-0000-4000-8000-000000000007');
  v := register_user('gam-open', '33330000-0000-4000-8000-000000000007',
                     'pk-g7', 'sid-g7', 'gprivate', 'G7');
  UPDATE users SET is_banned = true, kicked_at = now(), left_at = now()
   WHERE id = '33330000-0000-4000-8000-000000000007';
  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000007',
                     'pk-g7', 'sid-g7', 'gprivate', 'G7');
  IF v ->> 'reason' IS DISTINCT FROM 'readmitted' THEN
    RAISE EXCEPTION 'FAIL: a member who left could not come back without an account: %', v;
  END IF;
  RAISE NOTICE 'ok  somebody already a member is not asked for an account';
END $$;

-- ── coming back after leaving, and a banned member who is deleted ──────
DO $$
DECLARE v JSONB;
BEGIN
  v := register_user('gam-open', '33330000-0000-4000-8000-000000000006',
                     'pk-g6', 'sid-g6', 'greturn', 'G6');
  UPDATE users SET is_banned = true, kicked_at = now(), left_at = now()
   WHERE id = '33330000-0000-4000-8000-000000000006';
  v := register_user('gam-acct', '33330000-0000-4000-8000-000000000006',
                     'pk-g6', 'sid-g6', 'greturn', 'G6', 'tag-r');
  IF v ->> 'reason' IS DISTINCT FROM 'readmitted' THEN
    RAISE EXCEPTION 'FAIL: somebody who left could not come back: %', v;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM member_account_tags
                  WHERE user_id = '33330000-0000-4000-8000-000000000006'
                    AND tag = 'tag-r') THEN
    RAISE EXCEPTION 'FAIL: coming back with a tag did not keep it';
  END IF;
  RAISE NOTICE 'ok  somebody coming back with an account keeps its tag';

  UPDATE users SET is_banned = true WHERE id = '33330000-0000-4000-8000-000000000004';
  DELETE FROM users WHERE id = '33330000-0000-4000-8000-000000000004';
  IF NOT EXISTS (SELECT 1 FROM banned_tags WHERE tag = 'tag-m') THEN
    RAISE EXCEPTION 'FAIL: a ban went with the member row';
  END IF;
  RAISE NOTICE 'ok  a ban outlives the member it was made against';
END $$;

-- ── nobody reads a tag ──────────────────────────────────────────────────
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('11111111-aaaa-4aaa-8aaa-000000000001');  -- alice, an admin
DO $$
BEGIN
  PERFORM 1 FROM member_account_tags;
  RAISE EXCEPTION 'FAIL: a member read the account tags';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  no member reads an account tag';
END $$;
DO $$
BEGIN
  PERFORM 1 FROM banned_tags;
  RAISE EXCEPTION 'FAIL: a member read the banned tags';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  no member reads a banned tag';
END $$;
RESET ROLE;


-- ============================================================
-- One account, one live identity (031)
-- ============================================================
-- A ban of one identity bans the account's others (`users_ban_keeps_tag`),
-- and so it must never reach somebody `moderate_user` refuses: an admin, or
-- a holder of BAN_MEMBERS. Found Nov 16 2026: an identity of the account
-- coming back (the kicked path) left the account's live one in, so the two
-- were in at once, and a moderator banning the plain one banned an admin.
-- Now coming back takes the live one over, as a new identity does, and the
-- trigger leaves alone whoever the caller could not have banned.

INSERT INTO servers (id, name, livekit_url)
VALUES ('e5e50000-0000-4000-8000-000000000001', 'Epsilon', 'ws://lan.test:7880');
INSERT INTO invites (server_id, code, max_uses, needs_account) VALUES
  ('e5e50000-0000-4000-8000-000000000001', 'eps-acct', NULL, true),
  ('e5e50000-0000-4000-8000-000000000001', 'eps-open', NULL, false);
INSERT INTO auth.users (id)
SELECT ('e5e51111-0000-4000-8000-0000000000' || n)::uuid
  FROM unnest(ARRAY['01','02','03','04','05','06','07','a1','a2','a3','a4']) n;

-- ── coming back takes the account's live identity over ─────────────────
DO $$
DECLARE v JSONB;
BEGIN
  -- The owner first (the first person through a link), with an account.
  v := register_user('eps-acct', 'e5e51111-0000-4000-8000-000000000001',
                     'pk-e1', 'sid-e1', 'eowner', 'E1', 'tag-eo');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: setup, the owner could not join: %', v;
  END IF;

  -- An identity without an account, which then leaves...
  v := register_user('eps-open', 'e5e51111-0000-4000-8000-000000000002',
                     'pk-e2', 'sid-e2', 'eold', 'E2');
  UPDATE users SET is_banned = true, kicked_at = now(), left_at = now()
   WHERE id = 'e5e51111-0000-4000-8000-000000000002';
  -- ...a new one of the same person, with an account...
  v := register_user('eps-acct', 'e5e51111-0000-4000-8000-000000000003',
                     'pk-e3', 'sid-e3', 'enew', 'E3', 'tag-er');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: setup, the new identity could not join: %', v;
  END IF;
  -- ...and the old one back, vouched for by the same account.
  v := register_user('eps-acct', 'e5e51111-0000-4000-8000-000000000002',
                     'pk-e2', 'sid-e2', 'eold', 'E2', 'tag-er');
  IF v ->> 'reason' IS DISTINCT FROM 'readmitted' THEN
    RAISE EXCEPTION 'FAIL: the old identity could not come back: %', v;
  END IF;
  IF NOT (SELECT is_banned AND kicked_at IS NOT NULL AND left_at IS NOT NULL
            FROM users WHERE id = 'e5e51111-0000-4000-8000-000000000003') THEN
    RAISE EXCEPTION 'FAIL: an identity came back and the account''s live one stayed in';
  END IF;
  IF (SELECT is_banned FROM users WHERE id = 'e5e51111-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: the identity that came back is not in';
  END IF;
  RAISE NOTICE 'ok  an identity coming back with its account takes the live one over';
END $$;

-- ── ...also when it comes back without a pass, by the tag it kept ──────
DO $$
DECLARE v JSONB;
BEGIN
  v := register_user('eps-acct', 'e5e51111-0000-4000-8000-000000000004',
                     'pk-e4', 'sid-e4', 'eq1', 'E4', 'tag-eq');
  UPDATE users SET is_banned = true, kicked_at = now(), left_at = now()
   WHERE id = 'e5e51111-0000-4000-8000-000000000004';
  v := register_user('eps-acct', 'e5e51111-0000-4000-8000-000000000005',
                     'pk-e5', 'sid-e5', 'eq2', 'E5', 'tag-eq');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: setup, the second identity could not join: %', v;
  END IF;
  -- Back through a link that asks nothing, so no pass: its kept tag says
  -- whose it is, but the seed alone does not move the account back (044).
  v := register_user('eps-open', 'e5e51111-0000-4000-8000-000000000004',
                     'pk-e4', 'sid-e4', 'eq1', 'E4');
  IF v ->> 'reason' IS DISTINCT FROM 'account_moved' THEN
    RAISE EXCEPTION 'FAIL: an old identity with no pass was not refused: %', v;
  END IF;
  IF (SELECT is_banned FROM users WHERE id = 'e5e51111-0000-4000-8000-000000000005')
     OR (SELECT kicked_at IS NULL FROM users WHERE id = 'e5e51111-0000-4000-8000-000000000004') THEN
    RAISE EXCEPTION 'FAIL: a refused return changed either membership';
  END IF;
  RAISE NOTICE 'ok  an old identity with no pass does not push the live one out (044)';
  -- With the account's pass it does.
  v := register_user('eps-open', 'e5e51111-0000-4000-8000-000000000004',
                     'pk-e4', 'sid-e4', 'eq1', 'E4', 'tag-eq');
  IF v ->> 'reason' IS DISTINCT FROM 'readmitted' THEN
    RAISE EXCEPTION 'FAIL: the first identity could not come back with its pass: %', v;
  END IF;
  IF NOT (SELECT is_banned AND kicked_at IS NOT NULL
            FROM users WHERE id = 'e5e51111-0000-4000-8000-000000000005') THEN
    RAISE EXCEPTION 'FAIL: an identity came back with its pass and the live one stayed in';
  END IF;
  IF (v -> 'left') IS DISTINCT FROM '["e5e51111-0000-4000-8000-000000000005"]'::JSONB THEN
    RAISE EXCEPTION 'FAIL: the take-over did not name who left: %', v;
  END IF;
  RAISE NOTICE 'ok  an identity coming back with its pass takes the live one over';
END $$;

-- ── ...but never the owner's ───────────────────────────────────────────
DO $$
DECLARE v JSONB;
BEGIN
  v := register_user('eps-open', 'e5e51111-0000-4000-8000-000000000006',
                     'pk-e6', 'sid-e6', 'eownold', 'E6');
  UPDATE users SET is_banned = true, kicked_at = now(), left_at = now()
   WHERE id = 'e5e51111-0000-4000-8000-000000000006';
  v := register_user('eps-acct', 'e5e51111-0000-4000-8000-000000000006',
                     'pk-e6', 'sid-e6', 'eownold', 'E6', 'tag-eo');
  IF v ->> 'reason' IS DISTINCT FROM 'account_in_use' THEN
    RAISE EXCEPTION 'FAIL: coming back took the owner''s membership over: %', v;
  END IF;
  IF (SELECT is_banned FROM users WHERE id = 'e5e51111-0000-4000-8000-000000000001')
     OR (SELECT kicked_at IS NULL FROM users WHERE id = 'e5e51111-0000-4000-8000-000000000006') THEN
    RAISE EXCEPTION 'FAIL: a refused return changed either membership';
  END IF;
  RAISE NOTICE 'ok  coming back never takes the owner''s membership over';
END $$;

-- ── a banned account's identity does not come back by its kept tag ─────
DO $$
DECLARE v JSONB;
BEGIN
  v := register_user('eps-open', 'e5e51111-0000-4000-8000-000000000007',
                     'pk-e7', 'sid-e7', 'ekick', 'E7');
  INSERT INTO member_account_tags (user_id, server_id, tag)
  VALUES ('e5e51111-0000-4000-8000-000000000007',
          'e5e50000-0000-4000-8000-000000000001', 'tag-eb');
  UPDATE users SET is_banned = true, kicked_at = now(), left_at = now()
   WHERE id = 'e5e51111-0000-4000-8000-000000000007';
  INSERT INTO banned_tags (server_id, tag)
  VALUES ('e5e50000-0000-4000-8000-000000000001', 'tag-eb');
  v := register_user('eps-open', 'e5e51111-0000-4000-8000-000000000007',
                     'pk-e7', 'sid-e7', 'ekick', 'E7');
  IF v ->> 'reason' IS DISTINCT FROM 'user_banned' THEN
    RAISE EXCEPTION 'FAIL: an identity of a banned account came back: %', v;
  END IF;
  RAISE NOTICE 'ok  an identity of a banned account does not come back';
END $$;

-- ── the ban reaches nobody moderate_user would refuse ──────────────────
-- Put in by hand: an admin, a peer holding BAN_MEMBERS and a plain member,
-- all one account (as a server could hold them from before 031), and a
-- moderator who bans the plain one.
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, is_server_admin)
VALUES
  ('e5e51111-0000-4000-8000-0000000000a1', 'e5e50000-0000-4000-8000-000000000001',
   'emod', 'EMod', 'pk-ea1', 'sid-ea1', false),
  ('e5e51111-0000-4000-8000-0000000000a2', 'e5e50000-0000-4000-8000-000000000001',
   'eadmin', 'EAdmin', 'pk-ea2', 'sid-ea2', true),
  ('e5e51111-0000-4000-8000-0000000000a3', 'e5e50000-0000-4000-8000-000000000001',
   'epeer', 'EPeer', 'pk-ea3', 'sid-ea3', false),
  ('e5e51111-0000-4000-8000-0000000000a4', 'e5e50000-0000-4000-8000-000000000001',
   'ealt', 'EAlt', 'pk-ea4', 'sid-ea4', false);
UPDATE roles SET permissions = permissions | app.perm('BAN_MEMBERS')
 WHERE server_id = 'e5e50000-0000-4000-8000-000000000001' AND name = 'Moderator';
INSERT INTO member_roles (user_id, role_id)
SELECT u.id, r.id FROM roles r
  JOIN (VALUES ('e5e51111-0000-4000-8000-0000000000a1'::uuid, 'Moderator'),
               ('e5e51111-0000-4000-8000-0000000000a2'::uuid, 'Admin'),
               ('e5e51111-0000-4000-8000-0000000000a3'::uuid, 'Moderator')) u(id, role)
    ON r.name = u.role
 WHERE r.server_id = 'e5e50000-0000-4000-8000-000000000001';
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'e5e50000-0000-4000-8000-000000000001';
INSERT INTO member_account_tags (user_id, server_id, tag)
SELECT id, 'e5e50000-0000-4000-8000-000000000001', 'tag-ez' FROM users
 WHERE id IN ('e5e51111-0000-4000-8000-0000000000a2',
              'e5e51111-0000-4000-8000-0000000000a3',
              'e5e51111-0000-4000-8000-0000000000a4');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('e5e51111-0000-4000-8000-0000000000a1');  -- emod
DO $$
BEGIN
  PERFORM moderate_user('e5e51111-0000-4000-8000-0000000000a4', NULL, NULL, true);
END $$;
RESET ROLE;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM banned_tags WHERE tag = 'tag-ez') THEN
    RAISE EXCEPTION 'FAIL: setup, the ban did not keep the tag';
  END IF;
  IF (SELECT is_banned FROM users WHERE id = 'e5e51111-0000-4000-8000-0000000000a2') THEN
    RAISE EXCEPTION 'FAIL: banning a plain identity banned an admin of the same account';
  END IF;
  IF (SELECT is_banned FROM users WHERE id = 'e5e51111-0000-4000-8000-0000000000a3') THEN
    RAISE EXCEPTION 'FAIL: banning a plain identity banned a holder of BAN_MEMBERS';
  END IF;
  RAISE NOTICE 'ok  an account''s ban reaches nobody a moderator could not ban';
END $$;


-- ============================================================
-- 032: rank on assigning, webhooks by their bit, admins' invites
-- ============================================================
-- A server of its own, since Alpha is gone by now: zoe (Admin, 300), zed
-- (given Admin as well, so the two are equals) and zia (a plain member, who
-- may invite). And three roles of the test's own: one above Admin, and two a
-- channel manager could hold, with and without the webhook bit.
RESET ROLE;
INSERT INTO servers (id, name, livekit_url)
VALUES ('a0320000-0000-4000-8000-000000000001', 'Zeta', 'ws://lan.test:7880');
INSERT INTO channels (id, server_id, name, channel_type)
VALUES ('a0321111-0000-4000-8000-000000000001', 'a0320000-0000-4000-8000-000000000001',
        'general', 'text');
INSERT INTO auth.users (id) VALUES
  ('a0322222-0000-4000-8000-000000000001'),
  ('a0322222-0000-4000-8000-000000000002'),
  ('a0322222-0000-4000-8000-000000000003');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id)
VALUES
  ('a0322222-0000-4000-8000-000000000001', 'a0320000-0000-4000-8000-000000000001',
   'zoe', 'Zoe', 'pk-zoe', 'sid-zoe'),
  ('a0322222-0000-4000-8000-000000000002', 'a0320000-0000-4000-8000-000000000001',
   'zed', 'Zed', 'pk-zed', 'sid-zed'),
  ('a0322222-0000-4000-8000-000000000003', 'a0320000-0000-4000-8000-000000000001',
   'zia', 'Zia', 'pk-zia', 'sid-zia');
INSERT INTO member_roles (user_id, role_id)
SELECT 'a0322222-0000-4000-8000-000000000001', id FROM roles
 WHERE server_id = 'a0320000-0000-4000-8000-000000000001' AND name = 'Admin';
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'a0320000-0000-4000-8000-000000000001';
INSERT INTO roles (id, server_id, name, position, permissions) VALUES
  ('aaaa3232-0000-4000-8000-000000000001', 'a0320000-0000-4000-8000-000000000001',
   'R032 High', 350, 0),
  ('aaaa3232-0000-4000-8000-000000000002', 'a0320000-0000-4000-8000-000000000001',
   'R032 Channels', 150, app.perm('MANAGE_CHANNELS')),
  ('aaaa3232-0000-4000-8000-000000000003', 'a0320000-0000-4000-8000-000000000001',
   'R032 Hooks', 160, app.perm('MANAGE_CHANNELS') | app.perm('MANAGE_WEBHOOKS'));
INSERT INTO member_roles (user_id, role_id)
SELECT 'a0322222-0000-4000-8000-000000000002', id FROM roles
 WHERE server_id = 'a0320000-0000-4000-8000-000000000001'
   AND name IN ('Admin', 'Moderator')
ON CONFLICT DO NOTHING;

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0322222-0000-4000-8000-000000000001');  -- zoe
DO $$
DECLARE
  v_admin UUID;
  v_n     INTEGER;
BEGIN
  SELECT id INTO v_admin FROM roles
   WHERE server_id = 'a0320000-0000-4000-8000-000000000001' AND name = 'Admin';

  DELETE FROM member_roles
   WHERE user_id = 'a0322222-0000-4000-8000-000000000002' AND role_id = v_admin;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 0 THEN
    RAISE EXCEPTION 'FAIL: one admin took Admin off another';
  END IF;

  DELETE FROM member_roles
   WHERE user_id = 'a0322222-0000-4000-8000-000000000002'
     AND role_id IN (SELECT id FROM roles
                      WHERE server_id = 'a0320000-0000-4000-8000-000000000001'
                        AND name = 'Moderator');
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: an admin could not take a role below her off a fellow admin';
  END IF;

  BEGIN
    INSERT INTO member_roles (user_id, role_id)
    VALUES ('a0322222-0000-4000-8000-000000000003',
            'aaaa3232-0000-4000-8000-000000000001');
    RAISE EXCEPTION 'FAIL: an admin handed out a role above her own';
  EXCEPTION WHEN insufficient_privilege OR raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;

  -- Her own rank is still hers to give, or a server's only admin could never
  -- make a second.
  INSERT INTO member_roles (user_id, role_id)
  VALUES ('a0322222-0000-4000-8000-000000000003', v_admin);
  RAISE NOTICE 'ok  an admin gives roles up to her rank and takes off only those below it';
END $$;
RESET ROLE;
-- zia back to a plain member, zed to one with channels alone.
DELETE FROM member_roles
 WHERE user_id IN ('a0322222-0000-4000-8000-000000000002',
                   'a0322222-0000-4000-8000-000000000003')
   AND role_id IN (SELECT id FROM roles
                    WHERE server_id = 'a0320000-0000-4000-8000-000000000001'
                      AND name = 'Admin');
INSERT INTO member_roles (user_id, role_id)
VALUES ('a0322222-0000-4000-8000-000000000002', 'aaaa3232-0000-4000-8000-000000000002');
INSERT INTO webhooks (id, server_id, channel_id, created_by, name, secret_hash)
VALUES ('aaaa3232-0000-4000-8000-0000000000a1', 'a0320000-0000-4000-8000-000000000001',
        'a0321111-0000-4000-8000-000000000001', 'a0322222-0000-4000-8000-000000000001',
        'R032 deploys', 'r032-hash');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0322222-0000-4000-8000-000000000002');  -- zed
DO $$
DECLARE v_n INTEGER;
BEGIN
  IF NOT (SELECT app.can_manage_channels()) THEN
    RAISE EXCEPTION 'FAIL: setup, zed does not manage channels';
  END IF;
  IF create_webhook('a0321111-0000-4000-8000-000000000001', 'sneaky') ->> 'reason'
     <> 'forbidden' THEN
    RAISE EXCEPTION 'FAIL: a channel manager without MANAGE_WEBHOOKS made a webhook';
  END IF;
  IF EXISTS (SELECT 1 FROM webhooks) THEN
    RAISE EXCEPTION 'FAIL: a channel manager without MANAGE_WEBHOOKS listed webhooks';
  END IF;
  DELETE FROM webhooks WHERE id = 'aaaa3232-0000-4000-8000-0000000000a1';
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a channel manager without MANAGE_WEBHOOKS revoked a webhook';
  END IF;
END $$;
RESET ROLE;
INSERT INTO member_roles (user_id, role_id)
VALUES ('a0322222-0000-4000-8000-000000000002', 'aaaa3232-0000-4000-8000-000000000003');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0322222-0000-4000-8000-000000000002');  -- zed
DO $$
BEGIN
  IF create_webhook('a0321111-0000-4000-8000-000000000001', 'allowed') ->> 'reason'
     <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a channel manager with MANAGE_WEBHOOKS could not make one';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM webhooks
                  WHERE id = 'aaaa3232-0000-4000-8000-0000000000a1') THEN
    RAISE EXCEPTION 'FAIL: a channel manager with MANAGE_WEBHOOKS could not list them';
  END IF;
  RAISE NOTICE 'ok  webhooks ask MANAGE_WEBHOOKS as well as channels';
END $$;
RESET ROLE;

-- One link zed made, and one left behind by somebody since kicked.
INSERT INTO invites (server_id, created_by, code) VALUES
  ('a0320000-0000-4000-8000-000000000001', 'a0322222-0000-4000-8000-000000000002',
   'r032-zeds'),
  ('a0320000-0000-4000-8000-000000000001', NULL, 'r032-orphan');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0322222-0000-4000-8000-000000000003');  -- zia
DO $$
DECLARE v_n INTEGER;
BEGIN
  IF EXISTS (SELECT 1 FROM invites WHERE code LIKE 'r032-%') THEN
    RAISE EXCEPTION 'FAIL: a member saw invites she did not make';
  END IF;
  DELETE FROM invites WHERE code LIKE 'r032-%';
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a member revoked invites she did not make';
  END IF;
END $$;
SELECT pg_temp.as_member('22222222-bbbb-4bbb-8bbb-000000000001');  -- mallory
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM invites WHERE code LIKE 'r032-%') THEN
    RAISE EXCEPTION 'FAIL: another server saw this one''s invites';
  END IF;
END $$;
SELECT pg_temp.as_member('a0322222-0000-4000-8000-000000000001');  -- zoe
DO $$
DECLARE v_n INTEGER;
BEGIN
  SELECT count(*) INTO v_n FROM invites WHERE code LIKE 'r032-%';
  IF v_n <> 2 THEN
    RAISE EXCEPTION 'FAIL: an admin saw % of the server''s 2 test invites', v_n;
  END IF;
  DELETE FROM invites WHERE code LIKE 'r032-%';
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 2 THEN
    RAISE EXCEPTION 'FAIL: an admin revoked % of 2 invites', v_n;
  END IF;
  RAISE NOTICE 'ok  an admin sees and revokes every invite; a member only her own';
END $$;
RESET ROLE;


-- ============================================================
-- A mention rings the phone it names (033)
-- ============================================================
-- Only members caught up in a channel are rung for an ordinary message: one
-- with something unread there reads it all when it wakes. A mention is rung
-- whatever is unread, or "@you urgent" after somebody's "hi" reached nobody.

-- A server of its own, since Alpha is gone by now: ada (Admin, so she may
-- name everyone), ben and cal (plain members).
RESET ROLE;
INSERT INTO servers (id, name, livekit_url)
VALUES ('a0330000-0000-4000-8000-000000000001', 'Eta', 'ws://lan.test:7880');
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000f3',
   'a0330000-0000-4000-8000-000000000001', 'rings', 'text');
INSERT INTO auth.users (id) VALUES
  ('a0332222-0000-4000-8000-000000000001'),
  ('a0332222-0000-4000-8000-000000000002'),
  ('a0332222-0000-4000-8000-000000000003');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id)
VALUES
  ('a0332222-0000-4000-8000-000000000001', 'a0330000-0000-4000-8000-000000000001',
   'ada', 'Ada', 'pk-ada', 'sid-ada'),
  ('a0332222-0000-4000-8000-000000000002', 'a0330000-0000-4000-8000-000000000001',
   'ben', 'Ben', 'pk-ben', 'sid-ben'),
  ('a0332222-0000-4000-8000-000000000003', 'a0330000-0000-4000-8000-000000000001',
   'cal', 'Cal', 'pk-cal', 'sid-cal');
INSERT INTO member_roles (user_id, role_id)
SELECT 'a0332222-0000-4000-8000-000000000001', id FROM roles
 WHERE server_id = 'a0330000-0000-4000-8000-000000000001' AND name = 'Admin';
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'a0330000-0000-4000-8000-000000000001';

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"a0332222-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (93301, 'aaaa1111-0000-4000-8000-0000000000f3', 'hi', 'n', 's', 1);
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version, mentions) VALUES
  (93302, 'aaaa1111-0000-4000-8000-0000000000f3', '@cal urgent', 'n', 's', 1,
   ARRAY['a0332222-0000-4000-8000-000000000003']::uuid[]);
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (93303, 'aaaa1111-0000-4000-8000-0000000000f3', 'still here', 'n', 's', 1);
-- Members may name everyone by default (MENTION_ALL); who may is
-- `validate_message_mentions`'s to decide, and tested with it.
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version, mentions_all) VALUES
  (93304, 'aaaa1111-0000-4000-8000-0000000000f3', '@everyone', 'n', 's', 1, true);

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"a0332222-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version, mentions_all) VALUES
  (93305, 'aaaa1111-0000-4000-8000-0000000000f3', '@everyone', 'n', 's', 1, true);

DO $$
DECLARE
  v_cal CONSTANT UUID := 'a0332222-0000-4000-8000-000000000003';
  v_ada CONSTANT UUID := 'a0332222-0000-4000-8000-000000000001';
  v_ben   CONSTANT UUID := 'a0332222-0000-4000-8000-000000000002';
  v_rung  UUID[];
BEGIN
  -- Ada and Cal have unread here since 93301, so neither is caught up.
  SELECT app.channel_ring_targets(m) INTO v_rung FROM messages m WHERE m.id = 93302;
  IF v_rung IS NULL OR NOT v_cal = ANY (v_rung) THEN
    RAISE EXCEPTION 'FAIL: a mention did not ring the member it named (%)', v_rung;
  END IF;
  IF v_ada = ANY (v_rung) THEN
    RAISE EXCEPTION 'FAIL: a mention rang a member it did not name';
  END IF;

  SELECT app.channel_ring_targets(m) INTO v_rung FROM messages m WHERE m.id = 93303;
  IF cardinality(COALESCE(v_rung, '{}')) <> 0 THEN
    RAISE EXCEPTION 'FAIL: an ordinary message rang members with unread (%)', v_rung;
  END IF;

  SELECT app.channel_ring_targets(m) INTO v_rung FROM messages m WHERE m.id = 93304;
  IF v_rung IS NULL OR NOT (v_ada = ANY (v_rung) AND v_cal = ANY (v_rung))
     OR v_ben = ANY (v_rung) THEN
    RAISE EXCEPTION 'FAIL: a member''s "everyone" did not ring the others (%)', v_rung;
  END IF;

  SELECT app.channel_ring_targets(m) INTO v_rung FROM messages m WHERE m.id = 93305;
  IF v_rung IS NULL OR NOT (v_ben = ANY (v_rung) AND v_cal = ANY (v_rung))
     OR v_ada = ANY (v_rung) THEN
    RAISE EXCEPTION 'FAIL: "everyone" did not ring everybody but its sender (%)', v_rung;
  END IF;
  RAISE NOTICE 'ok  a mention rings the members it names, caught up or not';
END $$;

-- Only the trigger asks it.
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM app.channel_ring_targets(m) FROM messages m WHERE m.id = 93302;
    RAISE EXCEPTION 'FAIL: a member can ask whom a message rings';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  who a message rings is the trigger''s to ask';
END $$;
RESET ROLE;


-- ============================================================
-- Unread mentions are counted (034)
-- ============================================================
-- The same channel as above: 93301 "hi" and 93303 from ben, 93302 naming cal,
-- 93304 (ben) and 93305 (ada) naming everyone. A chip for a mentions-only
-- channel counts these, not every message, and the app can only draw it if
-- the server says which unread messages named you.

SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000003');  -- cal
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_c CONSTANT TEXT := 'aaaa1111-0000-4000-8000-0000000000f3';
  v_counts JSONB := unread_counts();
BEGIN
  IF (v_counts->'channels'->>v_c)::INT <> 5 THEN
    RAISE EXCEPTION 'FAIL: cal has % unread, expected 5', v_counts->'channels'->>v_c;
  END IF;
  IF (v_counts->'mentions'->>v_c)::INT IS DISTINCT FROM 3 THEN
    RAISE EXCEPTION 'FAIL: cal has % unread mentions, expected 3 (his and two "everyone")',
      v_counts->'mentions'->>v_c;
  END IF;
  RAISE NOTICE 'ok  unread mentions count what names you and what names everyone';
END $$;
RESET ROLE;

SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000001');  -- ada
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_c CONSTANT TEXT := 'aaaa1111-0000-4000-8000-0000000000f3';
  v_counts JSONB := unread_counts();
BEGIN
  -- Her own "everyone" is not unread for her, so only ben's names her.
  IF (v_counts->'mentions'->>v_c)::INT IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'FAIL: ada has % unread mentions, expected 1',
      v_counts->'mentions'->>v_c;
  END IF;

  PERFORM mark_read('channel', v_c::UUID);
  v_counts := unread_counts();
  IF v_counts->'mentions' ? v_c OR v_counts->'channels' ? v_c THEN
    RAISE EXCEPTION 'FAIL: a read channel still counts mentions (%)', v_counts;
  END IF;
  IF jsonb_typeof(v_counts->'mentions') <> 'object' THEN
    RAISE EXCEPTION 'FAIL: mentions should be an empty object, not %', v_counts->'mentions';
  END IF;
  RAISE NOTICE 'ok  your own mentions and a read channel count none';
END $$;
RESET ROLE;


-- ============================================================
-- 037: the server tells a call about a clip, once a minute
-- ============================================================
-- note_clip_allowed is the edge function's, as the service role; a member
-- reaches neither it nor the table.

SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000001');  -- ada
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM note_clip_allowed('a0332222-0000-4000-8000-000000000001');
    RAISE EXCEPTION 'FAIL: a member took a clip notice by hand';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM 1 FROM clip_notices;
    RAISE EXCEPTION 'FAIL: a member read when others clipped';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  only the server takes a clip notice';
END $$;
RESET ROLE;

SET LOCAL ROLE service_role;
DO $$
BEGIN
  IF NOT note_clip_allowed('a0332222-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a first clip notice was refused';
  END IF;
  IF note_clip_allowed('a0332222-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a second clip notice inside the minute was taken';
  END IF;
END $$;
RESET ROLE;
UPDATE clip_notices SET noted_at = now() - interval '61 seconds'
 WHERE user_id = 'a0332222-0000-4000-8000-000000000001';
SET LOCAL ROLE service_role;
DO $$
BEGIN
  IF NOT note_clip_allowed('a0332222-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a clip notice a minute later was refused';
  END IF;
  RAISE NOTICE 'ok  one clip notice a minute per member';
END $$;
RESET ROLE;

-- ============================================================
-- 30. Sending a bot away names a bot (041)
-- ============================================================
-- Before 041 both answered `ok` for a person, and the edge functions then
-- removed that person from the call or rewrote their permissions.

RESET ROLE;
-- On Eta, since Alpha is gone by now: ada is its Admin, ben a member, and
-- this adds a bot.
INSERT INTO auth.users (id) VALUES ('a0332222-0000-4000-8000-0000000000b9');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, is_bot)
VALUES ('a0332222-0000-4000-8000-0000000000b9', 'a0330000-0000-4000-8000-000000000001',
        'eta-bot', 'Eta Bot', 'pk-eta-bot', 'sid-eta-bot', true);
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000000f1',
   'a0330000-0000-4000-8000-000000000001', 'bot-booth', 'voice');
INSERT INTO bot_voice_grants (channel_id, bot_id, granted_by)
VALUES ('aaaa1111-0000-4000-8000-0000000000f1', 'a0332222-0000-4000-8000-0000000000b9',
        'a0332222-0000-4000-8000-000000000001');
SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"a0332222-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := dismiss_bot_from_voice('a0332222-0000-4000-8000-000000000001',
                                     'aaaa1111-0000-4000-8000-0000000000f1');
  IF v_result->>'reason' <> 'no_such_bot' THEN
    RAISE EXCEPTION 'FAIL: a member could send a person away from a call: %', v_result;
  END IF;
  v_result := dismiss_bot_from_voice('a0332222-0000-4000-8000-0000000000b9',
                                     'aaaa1111-0000-4000-8000-0000000000f1');
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a member could no longer send a bot away: %', v_result;
  END IF;
  RAISE NOTICE 'ok  only a bot can be sent away from a call (041)';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"a0332222-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_result JSONB;
BEGIN
  v_result := revoke_bot_voice_listen('a0332222-0000-4000-8000-000000000002',
                                      'aaaa1111-0000-4000-8000-0000000000f1');
  IF v_result->>'reason' <> 'no_such_bot' THEN
    RAISE EXCEPTION 'FAIL: an admin could take a person''s hearing as a bot''s: %', v_result;
  END IF;
  RAISE NOTICE 'ok  only a bot''s hearing can be taken that way (041)';
END $$;

-- A ban hides a listening bot without touching its grant, so the lists change
-- with no row changing: the ban and the unban ring for themselves.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;

DO $$
DECLARE v_before INTEGER; v_after INTEGER;
BEGIN
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime has never run here — nothing to deliver from';
    RETURN;
  END IF;
  SELECT count(*) INTO v_before FROM realtime.messages
   WHERE topic = 'server:a0330000-0000-4000-8000-000000000001' AND event = 'voice_bots';
  UPDATE users SET is_banned = true WHERE id = 'a0332222-0000-4000-8000-0000000000b9';
  UPDATE users SET is_banned = false WHERE id = 'a0332222-0000-4000-8000-0000000000b9';
  SELECT count(*) INTO v_after FROM realtime.messages
   WHERE topic = 'server:a0330000-0000-4000-8000-000000000001' AND event = 'voice_bots';
  IF v_after - v_before <> 2 THEN
    RAISE EXCEPTION 'FAIL: a listening bot''s ban and unban rang % times, not twice',
      v_after - v_before;
  END IF;
  RAISE NOTICE 'ok  a listening bot''s ban and unban tell the sidebar (041)';
END $$;

-- ============================================================
-- 31. Changing a private channel's members by name (042)
-- ============================================================
-- `set_channel_members` removed whoever the list left out, so a list read
-- wrong became a channel emptied. This one touches only who it names.

RESET ROLE;
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('aaaa1111-0000-4000-8000-0000000000f4',
   'a0330000-0000-4000-8000-000000000001', 'quiet-room', 'voice', true),
  ('aaaa1111-0000-4000-8000-0000000000f5',
   'a0330000-0000-4000-8000-000000000001', 'open-room', 'text', false);
INSERT INTO channel_members (channel_id, user_id, can_manage) VALUES
  ('aaaa1111-0000-4000-8000-0000000000f4', 'a0332222-0000-4000-8000-000000000001', true),
  ('aaaa1111-0000-4000-8000-0000000000f4', 'a0332222-0000-4000-8000-000000000002', false),
  ('aaaa1111-0000-4000-8000-0000000000f4', 'a0332222-0000-4000-8000-000000000003', false);
SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"a0332222-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM change_channel_members('aaaa1111-0000-4000-8000-0000000000f4',
      '{}'::UUID[], ARRAY['a0332222-0000-4000-8000-000000000003']::UUID[]);
    RAISE EXCEPTION 'FAIL: a member without the manage bit removed somebody';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  only whoever runs a private channel changes its members (042)';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"a0332222-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v_room CONSTANT UUID := 'aaaa1111-0000-4000-8000-0000000000f4';
  v_result JSONB;
  v_seats  UUID[];
BEGIN
  -- Removing one person leaves everybody it does not name, and nobody is
  -- named to stay.
  v_result := change_channel_members(v_room, '{}'::UUID[],
    ARRAY['a0332222-0000-4000-8000-000000000003']::UUID[]);
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: removing one member was refused: %', v_result;
  END IF;
  RESET ROLE;
  SELECT array_agg(user_id ORDER BY user_id) INTO v_seats
    FROM channel_members WHERE channel_id = v_room;
  IF v_seats IS DISTINCT FROM ARRAY['a0332222-0000-4000-8000-000000000001',
                                    'a0332222-0000-4000-8000-000000000002']::UUID[] THEN
    RAISE EXCEPTION 'FAIL: removing cal left %', v_seats;
  END IF;
  SET LOCAL ROLE authenticated;

  -- Adding back and removing another in one call; a bot named to be added is
  -- not seated.
  v_result := change_channel_members(v_room,
    ARRAY['a0332222-0000-4000-8000-000000000003',
          'a0332222-0000-4000-8000-0000000000b9']::UUID[],
    ARRAY['a0332222-0000-4000-8000-000000000002']::UUID[]);
  IF v_result->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an add and a remove together were refused: %', v_result;
  END IF;
  RESET ROLE;
  SELECT array_agg(user_id ORDER BY user_id) INTO v_seats
    FROM channel_members WHERE channel_id = v_room;
  IF v_seats IS DISTINCT FROM ARRAY['a0332222-0000-4000-8000-000000000001',
                                    'a0332222-0000-4000-8000-000000000003']::UUID[] THEN
    RAISE EXCEPTION 'FAIL: adding cal and removing ben left %', v_seats;
  END IF;
  SET LOCAL ROLE authenticated;

  v_result := change_channel_members('aaaa1111-0000-4000-8000-0000000000f5',
    ARRAY['a0332222-0000-4000-8000-000000000002']::UUID[], '{}'::UUID[]);
  IF v_result->>'reason' <> 'no_such_channel' THEN
    RAISE EXCEPTION 'FAIL: a public channel took a member list: %', v_result;
  END IF;
  RAISE NOTICE 'ok  members are added and removed by name, nobody else touched (042)';
END $$;
RESET ROLE;

-- ============================================================
-- 043: calls keep their region, and the sweep is spaced
-- ============================================================

DO $$
DECLARE
  -- Eta, from the 033 tests above: Ada and Ben.
  v_server  UUID := 'a0330000-0000-4000-8000-000000000001';
  v_channel UUID := 'aaaa1111-0000-4000-8000-0000000004a3';
  v_owner   UUID := 'a0332222-0000-4000-8000-000000000001';
  v_other   UUID := 'a0332222-0000-4000-8000-000000000002';
  v_far     UUID;
  v_def     UUID;
  v_call    UUID;
  v_got     JSONB;
BEGIN
  INSERT INTO channels (id, server_id, name, channel_type)
  VALUES (v_channel, v_server, 'calls-043', 'voice');
  INSERT INTO livekit_nodes (server_id, label, url)
  VALUES (v_server, 'Frankfurt 043', 'ws://fra043.test:7880') RETURNING id INTO v_far;
  INSERT INTO livekit_node_secrets (node_id, livekit_api_key, livekit_secret_key)
  VALUES (v_far, 'APIfra', 'secret-fra');
  SELECT id INTO v_def FROM livekit_nodes WHERE server_id = v_server AND is_default;

  -- A row claimed a moment ago is kept: its room may not exist yet.
  DELETE FROM voice_rooms WHERE channel_id = v_channel;
  INSERT INTO voice_rooms (channel_id, node_id, opened_at) VALUES (v_channel, v_far, now());
  PERFORM release_idle_voice_node(ARRAY[v_channel]);
  IF NOT EXISTS (SELECT 1 FROM voice_rooms WHERE channel_id = v_channel) THEN
    RAISE EXCEPTION 'FAIL: a call claimed a moment ago was let go';
  END IF;
  UPDATE voice_rooms SET opened_at = now() - interval '1 minute' WHERE channel_id = v_channel;
  PERFORM release_idle_voice_node(ARRAY[v_channel]);
  IF EXISTS (SELECT 1 FROM voice_rooms WHERE channel_id = v_channel) THEN
    RAISE EXCEPTION 'FAIL: an ended call kept its region';
  END IF;
  RAISE NOTICE 'ok  the roster lets a call''s region go only once it is not new (043)';

  -- An answered DM call stays where it is when asked to move home.
  INSERT INTO dm_calls (caller_id, callee_id, answered_at, node_id)
  VALUES (v_owner, v_other, now(), v_far) RETURNING id INTO v_call;
  v_got := claim_dm_call_room(v_call, v_owner, NULL, true);
  IF (v_got->'node'->>'id')::UUID IS DISTINCT FROM v_far THEN
    RAISE EXCEPTION 'FAIL: an answered call was moved: %', v_got;
  END IF;
  -- One nobody has answered yet still goes home.
  UPDATE dm_calls SET answered_at = NULL WHERE id = v_call;
  v_got := claim_dm_call_room(v_call, v_owner, NULL, true);
  IF (v_got->'node'->>'id')::UUID IS DISTINCT FROM v_def THEN
    RAISE EXCEPTION 'FAIL: an unanswered call did not go home: %', v_got;
  END IF;
  RAISE NOTICE 'ok  a DM call is moved home only before it is answered (043)';

  -- Once a minute, whoever asks.
  DELETE FROM app.attachment_sweep_runs;
  IF claim_attachment_sweep() IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: the first sweep was refused';
  END IF;
  IF claim_attachment_sweep() IS NOT FALSE THEN
    RAISE EXCEPTION 'FAIL: a second sweep in the same minute ran';
  END IF;
  UPDATE app.attachment_sweep_runs SET last_at = now() - interval '2 minutes';
  IF claim_attachment_sweep() IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: a sweep a minute later was refused';
  END IF;
  RAISE NOTICE 'ok  the attachment sweep runs at most once a minute (043)';
END $$;
RESET ROLE;

-- ============================================================
-- 044: what the review of 026–043 found
-- ============================================================
-- On Eta: ada is made its owner here, ben an admin; cal is a plain member,
-- and eta-bot a bot.

RESET ROLE;
INSERT INTO member_roles (user_id, role_id)
SELECT 'a0332222-0000-4000-8000-000000000001', id FROM roles
 WHERE server_id = 'a0330000-0000-4000-8000-000000000001' AND is_owner;
INSERT INTO member_roles (user_id, role_id)
SELECT 'a0332222-0000-4000-8000-000000000002', id FROM roles
 WHERE server_id = 'a0330000-0000-4000-8000-000000000001' AND name = 'Admin';
INSERT INTO roles (id, server_id, name, position, permissions) VALUES
  ('a0335555-0000-4000-8000-000000000001', 'a0330000-0000-4000-8000-000000000001',
   'Senior 044', 350, 0);
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'a0330000-0000-4000-8000-000000000001';

-- A channel nobody may post in, and a panel of eta-bot's in it.
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('aaaa1111-0000-4000-8000-0000000004a4',
   'a0330000-0000-4000-8000-000000000001', 'news-044', 'text');
INSERT INTO channel_overrides (channel_id, role_id, deny)
SELECT 'aaaa1111-0000-4000-8000-0000000004a4', id, app.perm('SEND_MESSAGES')
  FROM roles WHERE server_id = 'a0330000-0000-4000-8000-000000000001' AND is_everyone;
SELECT pg_temp.as_member('a0332222-0000-4000-8000-0000000000b9');
INSERT INTO messages (id, channel_id, ciphertext, key_version, blocks) VALUES
  (94401, 'aaaa1111-0000-4000-8000-0000000004a4', '', 0, '{"v":1,"blocks":[]}');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000003');  -- cal
DO $$
BEGIN
  INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version,
                        to_bot, reply_to, is_interaction, action_id)
  VALUES ('aaaa1111-0000-4000-8000-0000000004a4', 'skip', 'n', 's', 0,
          'a0332222-0000-4000-8000-0000000000b9', 94401, true, 'skip');
  RAISE NOTICE 'ok  a member who may not post presses a panel (044)';

  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version,
                          to_bot, is_interaction, action_id)
    VALUES ('aaaa1111-0000-4000-8000-0000000004a4', 'junk', 'n', 's', 0,
            'a0332222-0000-4000-8000-0000000000b9', true, 'x');
    RAISE EXCEPTION 'FAIL: a press with no panel went into a channel nobody may post in';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version,
                          to_bot, reply_to, is_interaction, action_id)
    VALUES ('aaaa1111-0000-4000-8000-0000000004a4', 'junk', 'n', 's', 0,
            'a0332222-0000-4000-8000-0000000000b9', 93301, true, 'x');
    RAISE EXCEPTION 'FAIL: a press on a message that is no panel of the bot went in';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
    VALUES ('aaaa1111-0000-4000-8000-0000000004a4', 'hi', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a member posted where nobody may';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  and nothing else: not a press on no panel, not a message (044)';
END $$;
SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000003');
INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version,
                      to_bot, reply_to, is_interaction, action_id)
VALUES ('aaaa1111-0000-4000-8000-0000000004a4', 'skip', 'n', 's', 0,
        'a0332222-0000-4000-8000-0000000000b9', 94401, true, 'skip');
RESET ROLE;

-- The cap counts presses apart from messages.
DO $$
DECLARE v_presses INTEGER;
BEGIN
  UPDATE channels SET history_cap = 1 WHERE id = 'aaaa1111-0000-4000-8000-0000000004a4';
  PERFORM app.enforce_retention();
  IF NOT EXISTS (SELECT 1 FROM messages WHERE id = 94401) THEN
    RAISE EXCEPTION 'FAIL: presses pushed the panel out of a capped channel';
  END IF;
  SELECT count(*) INTO v_presses FROM messages
   WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000004a4' AND is_interaction;
  IF v_presses <> 1 THEN
    RAISE EXCEPTION 'FAIL: the cap left % presses, not 1', v_presses;
  END IF;
  UPDATE channels SET history_cap = NULL WHERE id = 'aaaa1111-0000-4000-8000-0000000004a4';
  RAISE NOTICE 'ok  a history cap counts presses apart from messages (044)';
END $$;

-- The retention pass deletes a DM without ringing anybody.
SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000003');
-- With triggers off for the insert: they stamp `created_at` with now().
SET LOCAL session_replication_role = replica;
INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature,
                         key_version, created_at)
VALUES ('a0332222-0000-4000-8000-000000000003', 'a0332222-0000-4000-8000-000000000001',
        'old', 'n', 's', 1, now() - interval '10 days');
SET LOCAL session_replication_role = origin;
DO $$
DECLARE v_before INTEGER := 0; v_after INTEGER := 0;
BEGIN
  IF app.realtime_ready() THEN
    SELECT count(*) INTO v_before FROM realtime.messages WHERE event = 'dm_changed';
  END IF;
  UPDATE servers SET dm_retention_days = 1 WHERE id = 'a0330000-0000-4000-8000-000000000001';
  PERFORM app.enforce_retention();
  IF EXISTS (SELECT 1 FROM dm_messages
              WHERE sender_id = 'a0332222-0000-4000-8000-000000000003' AND ciphertext = 'old') THEN
    RAISE EXCEPTION 'FAIL: setup, the old DM was not deleted';
  END IF;
  -- The pass's mark does not outlive it, or every delete after it in the
  -- same transaction would be silent too.
  IF current_setting('rift.retention', true) = 'on' THEN
    RAISE EXCEPTION 'FAIL: the retention pass left its mark set';
  END IF;
  UPDATE servers SET dm_retention_days = NULL WHERE id = 'a0330000-0000-4000-8000-000000000001';
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime has never run here — the DM ring is not counted';
    RETURN;
  END IF;
  SELECT count(*) INTO v_after FROM realtime.messages WHERE event = 'dm_changed';
  IF v_after <> v_before THEN
    RAISE EXCEPTION 'FAIL: the retention pass rang % times for a DM it deleted',
      v_after - v_before;
  END IF;
  RAISE NOTICE 'ok  the retention pass deletes a DM without ringing (044)';
END $$;

-- ── invites: seen to rank, and the role given only while its maker may ──
INSERT INTO invites (server_id, code, role_id, created_by) VALUES
  ('a0330000-0000-4000-8000-000000000001', 'eta-044-senior',
   'a0335555-0000-4000-8000-000000000001', 'a0332222-0000-4000-8000-000000000001');
INSERT INTO invites (server_id, code, role_id, created_by)
SELECT 'a0330000-0000-4000-8000-000000000001', 'eta-044-admin', id,
       'a0332222-0000-4000-8000-000000000002'
  FROM roles WHERE server_id = 'a0330000-0000-4000-8000-000000000001' AND name = 'Admin';
INSERT INTO auth.users (id) VALUES
  ('a0334444-0000-4000-8000-000000000001'),
  ('a0334444-0000-4000-8000-000000000002');

SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000002');  -- ben, an admin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM invites WHERE code = 'eta-044-senior') THEN
    RAISE EXCEPTION 'FAIL: an admin read a link for a role above their own';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM invites WHERE code = 'eta-044-admin') THEN
    RAISE EXCEPTION 'FAIL: an admin could not read a link for their own rank';
  END IF;
  RAISE NOTICE 'ok  an admin sees the links for roles at or below their rank (044)';
END $$;
RESET ROLE;

DO $$
DECLARE v JSONB;
BEGIN
  -- Made by the owner, who may give it: the role comes with the link.
  v := register_user('eta-044-senior', 'a0334444-0000-4000-8000-000000000001',
                     'pk-e44a', 'sid-e44a', 'e44a', 'E44A');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: setup, joining through the senior link: %', v;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM member_roles
                  WHERE user_id = 'a0334444-0000-4000-8000-000000000001'
                    AND role_id = 'a0335555-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a link from somebody who may give its role did not give it';
  END IF;

  -- Ben is no longer an admin: his link lets people in with no role.
  DELETE FROM member_roles
   WHERE user_id = 'a0332222-0000-4000-8000-000000000002'
     AND role_id IN (SELECT id FROM roles WHERE server_id = 'a0330000-0000-4000-8000-000000000001'
                                            AND name = 'Admin');
  PERFORM app.sync_permission_cache('a0332222-0000-4000-8000-000000000002');
  v := register_user('eta-044-admin', 'a0334444-0000-4000-8000-000000000002',
                     'pk-e44b', 'sid-e44b', 'e44b', 'E44B');
  IF v ->> 'reason' IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'FAIL: setup, joining through a demoted admin''s link: %', v;
  END IF;
  IF EXISTS (SELECT 1 FROM member_roles WHERE user_id = 'a0334444-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: a demoted admin''s link still gave out Admin';
  END IF;
  RAISE NOTICE 'ok  a link gives its role only while its maker may (044)';

  -- A new member has no cursor for a private channel, and gets one when seated.
  IF EXISTS (SELECT 1 FROM read_state
              WHERE user_id = 'a0334444-0000-4000-8000-000000000002'
                AND scope_id = 'aaaa1111-0000-4000-8000-0000000000f4') THEN
    RAISE EXCEPTION 'FAIL: a new member was handed a private channel''s cursor';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM read_state
                  WHERE user_id = 'a0334444-0000-4000-8000-000000000002'
                    AND scope_id = 'aaaa1111-0000-4000-8000-0000000000f3') THEN
    RAISE EXCEPTION 'FAIL: a new member has no cursor for a public channel';
  END IF;
  INSERT INTO channel_members (channel_id, user_id)
  VALUES ('aaaa1111-0000-4000-8000-0000000000f4', 'a0334444-0000-4000-8000-000000000002');
  IF NOT EXISTS (SELECT 1 FROM read_state
                  WHERE user_id = 'a0334444-0000-4000-8000-000000000002'
                    AND scope_id = 'aaaa1111-0000-4000-8000-0000000000f4') THEN
    RAISE EXCEPTION 'FAIL: a seat in a private channel came with no cursor';
  END IF;
  RAISE NOTICE 'ok  a private channel''s cursor comes with its seat (044)';
END $$;

-- ── a claim renews the region it finds ──────────────────────────────────
DO $$
DECLARE v_at TIMESTAMPTZ;
BEGIN
  DELETE FROM voice_rooms WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000004a3';
  INSERT INTO voice_rooms (channel_id, node_id, opened_at)
  SELECT 'aaaa1111-0000-4000-8000-0000000004a3', id, now() - interval '5 minutes'
    FROM livekit_nodes WHERE server_id = 'a0330000-0000-4000-8000-000000000001' AND is_default;
  PERFORM app.claim_voice_node('aaaa1111-0000-4000-8000-0000000004a3');
  SELECT opened_at INTO v_at FROM voice_rooms
   WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000004a3';
  IF v_at < now() - interval '1 second' THEN
    RAISE EXCEPTION 'FAIL: a claim left an old row''s time as it was: %', v_at;
  END IF;
  PERFORM release_idle_voice_node(ARRAY['aaaa1111-0000-4000-8000-0000000004a3']::UUID[]);
  IF NOT EXISTS (SELECT 1 FROM voice_rooms
                  WHERE channel_id = 'aaaa1111-0000-4000-8000-0000000004a3') THEN
    RAISE EXCEPTION 'FAIL: the roster let go of a region just claimed again';
  END IF;
  RAISE NOTICE 'ok  a claim renews a region it finds, so the roster keeps it (044)';
END $$;

-- ── the console's notice goes to the console's server alone ─────────────
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000001');  -- ada, Eta's owner
DO $$
BEGIN
  IF app.console_update() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: another server''s admin was told of the console update';
  END IF;
  RAISE NOTICE 'ok  only the console''s own server hears of a console update (044)';
END $$;
RESET ROLE;

-- ── an upload is named for a conversation the uploader is in ────────────
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('a0332222-0000-4000-8000-000000000002');  -- ben, not in quiet-room
DO $$
BEGIN
  IF app.can_attach('aaaa1111-0000-4000-8000-0000000000f4/x.bin') THEN
    RAISE EXCEPTION 'FAIL: an upload was named for a private channel the uploader is not in';
  END IF;
  IF NOT app.can_attach('aaaa1111-0000-4000-8000-0000000000f3/x.bin') THEN
    RAISE EXCEPTION 'FAIL: an upload to a public channel was refused';
  END IF;
  IF app.can_attach('dm_a0332222-0000-4000-8000-000000000001_a0332222-0000-4000-8000-000000000003/x.bin') THEN
    RAISE EXCEPTION 'FAIL: an upload was named for somebody else''s DM';
  END IF;
  IF NOT app.can_attach('dm_a0332222-0000-4000-8000-000000000001_a0332222-0000-4000-8000-000000000002/x.bin') THEN
    RAISE EXCEPTION 'FAIL: an upload to the uploader''s own DM was refused';
  END IF;
  RAISE NOTICE 'ok  an upload is named for a conversation the uploader is in (044)';
END $$;
RESET ROLE;

-- ── a node's webhook stamp is the server's to write ───────
-- `livekit_webhook` writes it on the service role; an admin reads it with the
-- rest of the row, and cannot set it to hide a node whose webhook never comes.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_heard TIMESTAMPTZ;
BEGIN
  SELECT webhook_heard_at INTO v_heard FROM livekit_nodes
   WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001' AND is_default;
  BEGIN
    UPDATE livekit_nodes SET webhook_heard_at = now()
     WHERE server_id = 'aaaa0000-0000-4000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: an admin stamped a node''s webhook';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  an admin reads a node''s webhook stamp and cannot set it (046)';
END $$;
RESET ROLE;


-- ============================================================
-- 32. The key sweep looks only where something changed (047)
-- ============================================================
-- Its own server, Delta: ann, ben and cat sealed into #general and a private
-- room ann and ben sit in. Asked as the superuser, like section 20.
RESET ROLE;

INSERT INTO auth.users (id)
SELECT ('47474747-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid
  FROM generate_series(1, 5) i;
INSERT INTO servers (id, name, livekit_url) VALUES
  ('ee470000-0000-4000-8000-000000000001', 'Delta', 'ws://lan.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
SELECT ('47474747-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid,
       'ee470000-0000-4000-8000-000000000001', 'd' || i, 'D' || i, 'pk-d' || i, 'sid-d' || i,
       'chat-d' || i
  FROM generate_series(1, 3) i;
-- A private channel seats whoever made it, so ann makes them.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"47474747-eeee-4eee-8eee-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('ee471111-0000-4000-8000-000000000001', 'ee470000-0000-4000-8000-000000000001', 'general', 'text', false),
  ('ee471111-0000-4000-8000-000000000002', 'ee470000-0000-4000-8000-000000000001', 'room', 'text', true);
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('ee471111-0000-4000-8000-000000000002', '47474747-eeee-4eee-8eee-000000000001'),
  ('ee471111-0000-4000-8000-000000000002', '47474747-eeee-4eee-8eee-000000000002')
ON CONFLICT (channel_id, user_id) DO NOTHING;

CREATE FUNCTION pg_temp.seal47(p_channel UUID, v INTEGER, p_user UUID) RETURNS VOID
  LANGUAGE sql AS $$
  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES (p_channel, v, p_user, '47474747-eeee-4eee-8eee-000000000001', 'eph', 'ct', 'n')
$$;
SELECT pg_temp.seal47('ee471111-0000-4000-8000-000000000001', 1,
                      ('47474747-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid)
  FROM generate_series(1, 3) i;
SELECT pg_temp.seal47('ee471111-0000-4000-8000-000000000002', 1,
                      ('47474747-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid)
  FROM generate_series(1, 2) i;

DO $$
DECLARE
  v_ann CONSTANT UUID := '47474747-eeee-4eee-8eee-000000000001';
  v_r   JSONB;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM app.key_due_channels
                  WHERE channel_id = 'ee471111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a new channel was not marked for a look';
  END IF;
  v_r := channel_key_work(v_ann);
  IF jsonb_array_length(v_r -> 'work') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a settled server had key work: %', v_r;
  END IF;
  IF EXISTS (SELECT 1 FROM app.key_due_channels f JOIN channels c ON c.id = f.channel_id
              WHERE c.server_id = 'ee470000-0000-4000-8000-000000000001')
     OR EXISTS (SELECT 1 FROM app.key_due_members d JOIN channels c ON c.id = d.channel_id
                 WHERE c.server_id = 'ee470000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a look that found everything settled left its marks';
  END IF;
  RAISE NOTICE 'ok  a look that finds nothing to do clears its marks (047)';
END $$;

-- Dan joins with a key: marked in #general, not in the room he cannot read.
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
VALUES ('47474747-eeee-4eee-8eee-000000000004', 'ee470000-0000-4000-8000-000000000001',
        'd4', 'D4', 'pk-d4', 'sid-d4', 'chat-d4');

DO $$
DECLARE
  v_ann CONSTANT UUID := '47474747-eeee-4eee-8eee-000000000001';
  v_dan CONSTANT UUID := '47474747-eeee-4eee-8eee-000000000004';
  v_r   JSONB;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM app.key_due_members
                  WHERE channel_id = 'ee471111-0000-4000-8000-000000000001' AND user_id = v_dan)
     OR EXISTS (SELECT 1 FROM app.key_due_members
                 WHERE channel_id = 'ee471111-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: a new member was marked in the wrong channels';
  END IF;
  v_r := channel_key_work(v_ann);
  IF jsonb_array_length(v_r -> 'work') <> 1
     OR (v_r -> 'work' -> 0 ->> 'rotate')::boolean
     OR v_r -> 'work' -> 0 -> 'members_missing' <> jsonb_build_array(
          jsonb_build_object('user_id', v_dan, 'chat_public_key', 'chat-d4')) THEN
    RAISE EXCEPTION 'FAIL: a new member was not offered to a key holder alone: %', v_r;
  END IF;
  -- Dan cannot do it himself, and asking does not clear his mark.
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work(v_dan);
  IF jsonb_array_length(v_r -> 'work') <> 0
     OR NOT EXISTS (SELECT 1 FROM app.key_due_members WHERE user_id = v_dan) THEN
    RAISE EXCEPTION 'FAIL: somebody with no key cleared work only a holder can do';
  END IF;
  PERFORM pg_temp.seal47('ee471111-0000-4000-8000-000000000001', 1, v_dan);
  v_r := channel_key_work(v_ann);
  IF jsonb_array_length(v_r -> 'work') <> 0
     OR EXISTS (SELECT 1 FROM app.key_due_members WHERE user_id = v_dan) THEN
    RAISE EXCEPTION 'FAIL: a healed member stayed marked: %', v_r;
  END IF;
  RAISE NOTICE 'ok  a new member is a mark a key holder heals and clears (047)';
END $$;

-- Ben is banned. His keys are minutes old, so the change waits, and the mark
-- with it; a day later it is due.
UPDATE users SET is_banned = true WHERE id = '47474747-eeee-4eee-8eee-000000000002';

DO $$
DECLARE
  v_ann CONSTANT UUID := '47474747-eeee-4eee-8eee-000000000001';
  v_ben CONSTANT UUID := '47474747-eeee-4eee-8eee-000000000002';
  v_r   JSONB;
BEGIN
  IF (SELECT count(*) FROM app.key_due_members WHERE user_id = v_ben) <> 2 THEN
    RAISE EXCEPTION 'FAIL: a ban was not marked everywhere the member held a key';
  END IF;
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work(v_ann);
  IF v_r -> 'work' @> '[{"rotate": true}]'
     OR (SELECT count(*) FROM app.key_due_members WHERE user_id = v_ben) <> 2 THEN
    RAISE EXCEPTION 'FAIL: a waiting change rotated early or dropped its mark: %', v_r;
  END IF;
  UPDATE app.channel_key_minted SET minted_at = now() - interval '2 days'
   WHERE channel_id IN ('ee471111-0000-4000-8000-000000000001',
                        'ee471111-0000-4000-8000-000000000002');
  DELETE FROM app.channel_key_leases;
  v_r := channel_key_work(v_ann);
  IF NOT v_r -> 'work' @> jsonb_build_array(jsonb_build_object(
           'channel_id', 'ee471111-0000-4000-8000-000000000001', 'rotate', true))
     OR NOT v_r -> 'work' @> jsonb_build_array(jsonb_build_object(
           'channel_id', 'ee471111-0000-4000-8000-000000000002', 'rotate', true)) THEN
    RAISE EXCEPTION 'FAIL: a ban did not change the key where it was held: %', v_r;
  END IF;
  IF (SELECT count(*) FROM app.key_due_channels
       WHERE channel_id IN ('ee471111-0000-4000-8000-000000000001',
                            'ee471111-0000-4000-8000-000000000002')) <> 2 THEN
    RAISE EXCEPTION 'FAIL: a rotation did not mark its channel for everybody';
  END IF;
  RAISE NOTICE 'ok  a ban is a mark that changes the key once it is due (047)';
END $$;

-- Somebody without the current key leaves a whole-channel mark alone, and the
-- daily look marks every channel.
DO $$
DECLARE
  v_cat CONSTANT UUID := '47474747-eeee-4eee-8eee-000000000003';
BEGIN
  DELETE FROM app.channel_key_leases;
  PERFORM pg_temp.seal47('ee471111-0000-4000-8000-000000000001', 2,
                         '47474747-eeee-4eee-8eee-000000000001');
  PERFORM channel_key_work(v_cat);
  IF NOT EXISTS (SELECT 1 FROM app.key_due_channels
                  WHERE channel_id = 'ee471111-0000-4000-8000-000000000001')
     OR EXISTS (SELECT 1 FROM app.channel_key_leases WHERE holder = v_cat) THEN
    RAISE EXCEPTION 'FAIL: a member without the key took or cleared a whole-channel look';
  END IF;
  DELETE FROM app.key_due_channels;
  IF app.mark_all_key_channels() < 2 THEN
    RAISE EXCEPTION 'FAIL: the daily look did not mark every channel';
  END IF;
  RAISE NOTICE 'ok  only a key holder looks at a whole channel; the daily look marks all (047)';
END $$;

-- ============================================================
-- 33. The sweep and the retention pass look things up (048)
-- ============================================================
-- The sweep no longer runs the retention pass; between whole passes, a day
-- apart, it collects only deleted messages' files.

RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

INSERT INTO channels (id, server_id, name, channel_type, history_cap) VALUES
  ('ee471111-0000-4000-8000-000000000481', 'ee470000-0000-4000-8000-000000000001',
   'capped-048', 'text', 1);
INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
SELECT 'ee471111-0000-4000-8000-000000000481', '47474747-eeee-4eee-8eee-000000000001',
       'm' || g, 'n', 's', 1
  FROM generate_series(1, 3) AS g;

INSERT INTO storage.objects (bucket_id, name, owner, created_at) VALUES
  -- A channel that does not exist: only a whole pass collects it.
  ('chat-ee470000-0000-4000-8000-000000000001',
   'cccc1111-0000-4000-8000-000000000481/dead.bin',
   '47474747-eeee-4eee-8eee-000000000001', now() - interval '3 hours'),
  -- A deleted message's file: every sweep collects it.
  ('chat-ee470000-0000-4000-8000-000000000001',
   'ee471111-0000-4000-8000-000000000481/trashed.bin',
   '47474747-eeee-4eee-8eee-000000000001', now() - interval '3 hours'),
  -- A conversation with files and no messages left: its files go.
  ('chat-ee470000-0000-4000-8000-000000000001',
   'dm_00000000-0000-4000-8000-0000000048a1_00000000-0000-4000-8000-0000000048a2/gone.bin',
   '47474747-eeee-4eee-8eee-000000000001', now() - interval '3 hours');
INSERT INTO attachment_trash (bucket, name) VALUES
  ('chat-ee470000-0000-4000-8000-000000000001',
   'ee471111-0000-4000-8000-000000000481/trashed.bin');

DO $$
DECLARE v_found TEXT;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM app.orphaned_attachments()
                  WHERE object_name LIKE 'dm\_%0048a2/gone.bin') THEN
    RAISE EXCEPTION 'FAIL: the files of a conversation with no messages left were kept';
  END IF;

  -- A whole pass was a moment ago: only the trash.
  INSERT INTO app.attachment_sweep_runs (id, last_at, whole_at)
  VALUES (true, now(), now())
  ON CONFLICT (id) DO UPDATE SET whole_at = now();
  SELECT sweep_attachments(100000)::TEXT INTO v_found;
  IF v_found NOT LIKE '%000000000481/trashed.bin%' THEN
    RAISE EXCEPTION 'FAIL: a sweep between whole passes left a deleted message''s file';
  END IF;
  IF v_found LIKE '%000000000481/dead.bin%' THEN
    RAISE EXCEPTION 'FAIL: a sweep between whole passes read every file';
  END IF;
  IF (SELECT count(*) FROM messages
       WHERE channel_id = 'ee471111-0000-4000-8000-000000000481') <> 3 THEN
    RAISE EXCEPTION 'FAIL: the sweep ran the retention pass';
  END IF;

  -- A day later: everything, and the pass found something, so the next
  -- sweep is a whole one too.
  UPDATE app.attachment_sweep_runs SET whole_at = now() - interval '25 hours';
  SELECT sweep_attachments(100000)::TEXT INTO v_found;
  IF v_found NOT LIKE '%000000000481/dead.bin%'
     OR v_found NOT LIKE '%000000000481/trashed.bin%' THEN
    RAISE EXCEPTION 'FAIL: the daily whole pass missed a file';
  END IF;
  IF (SELECT whole_at FROM app.attachment_sweep_runs) > now() - interval '1 day' THEN
    RAISE EXCEPTION 'FAIL: a whole pass that found files counted as done';
  END IF;
  RAISE NOTICE 'ok  the sweep leaves retention to its job and reads every file once a day (048)';
END $$;

-- A whole pass that finds nothing is done for a day. Undone afterwards: the
-- files go only for this check.
SET LOCAL storage.allow_delete_query = 'true';
DO $$
DECLARE v_done TEXT;
BEGIN
  BEGIN
    DELETE FROM attachment_trash;
    DELETE FROM storage.objects;
    PERFORM sweep_attachments();
    RAISE EXCEPTION USING ERRCODE = 'P0048', MESSAGE = (
      SELECT (whole_at > now() - interval '1 minute')::TEXT
        FROM app.attachment_sweep_runs);
  EXCEPTION WHEN SQLSTATE 'P0048' THEN v_done := SQLERRM;
  END;
  IF v_done IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'FAIL: a whole pass that found nothing was not recorded';
  END IF;
  RAISE NOTICE 'ok  a whole pass that finds nothing waits a day for the next (048)';
END $$;
SET LOCAL storage.allow_delete_query = 'false';

-- The retention pass trims by count without numbering every row, and a
-- channel message it deletes rings nobody.
DO $$
DECLARE v_before INTEGER := 0; v_after INTEGER := 0;
BEGIN
  IF app.realtime_ready() THEN
    SELECT count(*) INTO v_before FROM realtime.messages WHERE event = 'message_changed';
  END IF;
  PERFORM app.enforce_retention();
  IF (SELECT array_agg(ciphertext) FROM messages
       WHERE channel_id = 'ee471111-0000-4000-8000-000000000481') <> ARRAY['m3'] THEN
    RAISE EXCEPTION 'FAIL: a cap of 1 did not keep the newest message alone';
  END IF;
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'ok  a cap keeps the newest (048); skip  Realtime has never run here';
    RETURN;
  END IF;
  SELECT count(*) INTO v_after FROM realtime.messages WHERE event = 'message_changed';
  IF v_after <> v_before THEN
    RAISE EXCEPTION 'FAIL: the retention pass rang % times for messages it deleted',
      v_after - v_before;
  END IF;
  RAISE NOTICE 'ok  a cap keeps the newest, and its deletes ring nobody (048)';
END $$;

-- ============================================================
-- 34. A role edit writes only the rows it changes, and rings once (049)
-- ============================================================
-- On Delta: d1 and d2 are given a role, then it is recoloured, given a bit,
-- and deleted; `@everyone` loses a bit. Each step is checked
-- against `app.permissions_of`, and what was said is counted with a recorder
-- in place of Realtime. Last, the retention pass's deletes (048) are checked
-- to ring nobody, which needs the same recorder.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

CREATE FUNCTION pg_temp.drift49() RETURNS INTEGER LANGUAGE sql AS $$
  SELECT count(*)::INTEGER
    FROM users u, LATERAL (SELECT app.permissions_of(u.id) AS b) p
   WHERE u.server_id = 'ee470000-0000-4000-8000-000000000001'
     AND (u.is_server_admin, u.is_channel_manager, u.can_create_tokens)
         IS DISTINCT FROM (
           (p.b & app.perm('ADMINISTRATOR')) <> 0,
           (p.b & (app.perm('ADMINISTRATOR') | app.perm('MANAGE_CHANNELS'))) <> 0,
           (p.b & (app.perm('ADMINISTRATOR') | app.perm('CREATE_INVITE'))) <> 0)
$$;

DO $$
DECLARE
  v_server UUID := 'ee470000-0000-4000-8000-000000000001';
  v_d1     UUID := '47474747-eeee-4eee-8eee-000000000001';
  v_d2     UUID := '47474747-eeee-4eee-8eee-000000000002';
  v_d3     UUID := '47474747-eeee-4eee-8eee-000000000003';
  v_role   UUID;
  v_xmin   TEXT[];
  v_members INTEGER;
  v_me      INTEGER;
  v_n       INTEGER;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';

  PERFORM app.sync_permission_caches(
    ARRAY(SELECT id FROM users WHERE server_id = v_server));
  INSERT INTO roles (server_id, name, position, permissions)
  VALUES (v_server, 'Helpers-049', 50, 0) RETURNING id INTO v_role;

  -- Two handed out in one statement: the list once, each of them once.
  DELETE FROM pg_temp.said;
  INSERT INTO member_roles (user_id, role_id) VALUES (v_d1, v_role), (v_d2, v_role);
  SELECT count(*) FILTER (WHERE event = 'members' AND topic = 'server:' || v_server),
         count(*) FILTER (WHERE event = 'me')
    INTO v_members, v_me FROM pg_temp.said;
  IF v_members <> 1 OR v_me <> 2
     OR (SELECT count(*) FROM pg_temp.said WHERE event = 'me'
          AND topic IN ('user:' || v_d1, 'user:' || v_d2)) <> 2 THEN
    RAISE EXCEPTION 'FAIL: two roles handed out rang members % and me % times', v_members, v_me;
  END IF;

  -- A colour writes nobody's row and rings the list once.
  SELECT array_agg(xmin::TEXT ORDER BY id) INTO v_xmin FROM users WHERE server_id = v_server;
  DELETE FROM pg_temp.said;
  UPDATE roles SET color = '#123456' WHERE id = v_role;
  IF (SELECT array_agg(xmin::TEXT ORDER BY id) FROM users WHERE server_id = v_server)
     IS DISTINCT FROM v_xmin THEN
    RAISE EXCEPTION 'FAIL: recolouring a role wrote its holders'' rows';
  END IF;
  SELECT count(*) FILTER (WHERE event = 'members'), count(*) FILTER (WHERE event = 'me')
    INTO v_members, v_me FROM pg_temp.said;
  IF v_members <> 1 OR v_me <> 0 THEN
    RAISE EXCEPTION 'FAIL: a colour rang members % and me % times', v_members, v_me;
  END IF;

  -- A bit: the holders move (d2, banned in section 32, holds nothing), nobody
  -- else, each told once and the list once.
  DELETE FROM pg_temp.said;
  UPDATE roles SET permissions = app.perm('MANAGE_CHANNELS') WHERE id = v_role;
  IF NOT (SELECT is_channel_manager FROM users WHERE id = v_d1)
     OR (SELECT bool_or(is_channel_manager) FROM users WHERE id IN (v_d2, v_d3))
     OR pg_temp.drift49() <> 0 THEN
    RAISE EXCEPTION 'FAIL: a role given MANAGE_CHANNELS left the flags wrong';
  END IF;
  SELECT count(*) FILTER (WHERE event = 'members'), count(*) FILTER (WHERE event = 'me')
    INTO v_members, v_me FROM pg_temp.said;
  IF v_members <> 1 OR v_me <> 2 THEN
    RAISE EXCEPTION 'FAIL: a role''s bit rang members % and me % times', v_members, v_me;
  END IF;

  -- `@everyone` loses CREATE_INVITE: every member hears it once, and the
  -- list is told once.
  DELETE FROM pg_temp.said;
  UPDATE roles SET permissions = permissions & ~app.perm('CREATE_INVITE')
   WHERE server_id = v_server AND is_everyone;
  IF (SELECT bool_or(can_create_tokens) FROM users WHERE server_id = v_server)
     OR pg_temp.drift49() <> 0 THEN
    RAISE EXCEPTION 'FAIL: @everyone losing CREATE_INVITE left the flags wrong';
  END IF;
  SELECT count(*) FILTER (WHERE event = 'members'), count(*) FILTER (WHERE event = 'me')
    INTO v_members, v_me FROM pg_temp.said;
  SELECT count(*) INTO v_n FROM users WHERE server_id = v_server;
  IF v_members <> 1 OR v_me <> v_n THEN
    RAISE EXCEPTION 'FAIL: an @everyone bit rang members % and me % times (% members)',
      v_members, v_me, v_n;
  END IF;

  -- Deleted: its holders lose what it gave, in the cascade's one statement.
  DELETE FROM pg_temp.said;
  DELETE FROM roles WHERE id = v_role;
  IF (SELECT bool_or(is_channel_manager) FROM users WHERE id IN (v_d1, v_d2))
     OR pg_temp.drift49() <> 0 THEN
    RAISE EXCEPTION 'FAIL: deleting a role left its holders'' flags behind';
  END IF;
  SELECT count(*) FILTER (WHERE event = 'members'), count(*) FILTER (WHERE event = 'me')
    INTO v_members, v_me FROM pg_temp.said;
  IF v_members > 2 OR v_me <> 2 THEN
    RAISE EXCEPTION 'FAIL: a deleted role rang members % and me % times', v_members, v_me;
  END IF;
  RAISE NOTICE 'ok  a role edit writes only the rows it moves and rings the list once (049)';

  -- 048: a message the retention pass deletes rings nobody. #capped-048
  -- keeps one; two more go in, and the pass takes them back out.
  INSERT INTO messages (channel_id, sender_id, ciphertext, nonce, signature, key_version)
  SELECT 'ee471111-0000-4000-8000-000000000481', v_d1, 'r' || g, 'n', 's', 1
    FROM generate_series(1, 2) AS g;
  DELETE FROM pg_temp.said;
  PERFORM app.enforce_retention();
  IF (SELECT count(*) FROM messages
       WHERE channel_id = 'ee471111-0000-4000-8000-000000000481') <> 1 THEN
    RAISE EXCEPTION 'FAIL: the retention pass did not trim back to the cap';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_temp.said WHERE event = 'message_changed') THEN
    RAISE EXCEPTION 'FAIL: the retention pass rang for messages it deleted';
  END IF;

  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  the retention pass''s deletes ring nobody (048)';
END $$;


-- ============================================================
-- 35. A page's reactions are counted once per message (050)
-- ============================================================
-- Its own server, Echo: e1 and e2 members, e3 banned, e4 a bot; a public
-- room and a private one only e1 sits in. Each caller asks the computed
-- column a page selects (`reaction_counts`) and the tally a ring asks
-- (`message_reaction_tallies`), and must see exactly what the reaction
-- policies would have shown them.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

INSERT INTO auth.users (id)
SELECT ('50505050-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid
  FROM generate_series(1, 4) i;
INSERT INTO servers (id, name, livekit_url) VALUES
  ('ee500000-0000-4000-8000-000000000001', 'Echo', 'ws://lan.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
SELECT ('50505050-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid,
       'ee500000-0000-4000-8000-000000000001', 'e' || i, 'E' || i, 'pk-e' || i,
       'sid-e' || i, 'chat-e' || i, i = 4
  FROM generate_series(1, 4) i;
UPDATE users SET is_banned = true WHERE id = '50505050-eeee-4eee-8eee-000000000003';
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"50505050-eeee-4eee-8eee-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('ee501111-0000-4000-8000-000000000001', 'ee500000-0000-4000-8000-000000000001', 'general', 'text', false),
  ('ee501111-0000-4000-8000-000000000002', 'ee500000-0000-4000-8000-000000000001', 'room', 'text', true);
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('ee501111-0000-4000-8000-000000000002', '50505050-eeee-4eee-8eee-000000000001')
ON CONFLICT (channel_id, user_id) DO NOTHING;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

-- 95001 public, three reactions; 95002 private; 95003 public, none; 95005
-- the bot's own. 95101 a DM from e1 to e2.
INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature, key_version)
VALUES (95001, 'ee501111-0000-4000-8000-000000000001', '50505050-eeee-4eee-8eee-000000000001', 'c', 'n', 's', 1),
       (95002, 'ee501111-0000-4000-8000-000000000002', '50505050-eeee-4eee-8eee-000000000001', 'c', 'n', 's', 1),
       (95003, 'ee501111-0000-4000-8000-000000000001', '50505050-eeee-4eee-8eee-000000000001', 'c', 'n', 's', 1),
       (95005, 'ee501111-0000-4000-8000-000000000001', '50505050-eeee-4eee-8eee-000000000004', 'c', 'n', 's', 1);
INSERT INTO message_reactions (message_id, user_id, emoji) VALUES
  (95001, '50505050-eeee-4eee-8eee-000000000001', '👍'),
  (95001, '50505050-eeee-4eee-8eee-000000000002', '👍'),
  (95001, '50505050-eeee-4eee-8eee-000000000001', '🎉'),
  (95002, '50505050-eeee-4eee-8eee-000000000001', '✅'),
  (95005, '50505050-eeee-4eee-8eee-000000000002', '👀');
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES (95101, '50505050-eeee-4eee-8eee-000000000001', '50505050-eeee-4eee-8eee-000000000002', 'c', 'n', 's', 1);
INSERT INTO dm_message_reactions (message_id, user_id, emoji) VALUES
  (95101, '50505050-eeee-4eee-8eee-000000000002', '❤');

-- What one caller sees of one message, through the column.
CREATE FUNCTION pg_temp.rc50(p_id BIGINT) RETURNS JSONB LANGUAGE sql AS $$
  SELECT reaction_counts(m) FROM messages m WHERE m.id = p_id
$$;
CREATE FUNCTION pg_temp.as50(i INTEGER) RETURNS VOID LANGUAGE sql AS $$
  SELECT set_config('request.jwt.claims', json_build_object(
    'sub', '50505050-eeee-4eee-8eee-' || lpad(i::text, 12, '0'),
    'role', 'authenticated')::text, true)
$$;
GRANT EXECUTE ON FUNCTION pg_temp.rc50(BIGINT), pg_temp.as50(INTEGER) TO authenticated;

DO $$
DECLARE
  v      JSONB;
  v_row  messages;
BEGIN
  -- Reading as the superuser here, so the row is in hand before the role
  -- changes; e2 then hands it back with another message's id.
  SELECT * INTO v_row FROM messages WHERE id = 95001;

  PERFORM pg_temp.as50(2);
  SET LOCAL ROLE authenticated;

  -- The order is the collation's, so compared as a set.
  v := reaction_counts(v_row);
  IF jsonb_array_length(v) <> 2
     OR NOT v @> '[{"emoji": "👍", "count": 2, "mine": true},
                   {"emoji": "🎉", "count": 1, "mine": false}]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: the counts for a public message came back as %', v;
  END IF;
  IF message_reaction_tallies('channel', ARRAY[95001, 95002, 95003, 95001]::BIGINT[])
     <> jsonb_build_object('95001', v) THEN
    RAISE EXCEPTION 'FAIL: the tally disagrees with the column: %',
      message_reaction_tallies('channel', ARRAY[95001, 95002, 95003]::BIGINT[]);
  END IF;
  IF reaction_counts((SELECT m FROM messages m WHERE m.id = 95003)) <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a message with no reactions is not an empty list';
  END IF;
  -- A private room e2 is not in: no counts, even for a row made up to look
  -- like one e2 can read.
  v_row.id := 95002;
  IF reaction_counts(v_row) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a made-up row read the counts of a private message';
  END IF;
  IF app.reaction_counts_of('channel', 95002) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: the counts of a private message reached a non-member';
  END IF;
  IF (SELECT reaction_counts(d) FROM dm_messages d WHERE d.id = 95101)
     <> '[{"emoji": "❤", "count": 1, "mine": true}]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a DM''s counts are wrong for its recipient';
  END IF;
  RESET ROLE;

  -- e1 sits in the private room; e3 is banned; e4, a bot, sees only its own.
  PERFORM pg_temp.as50(1);
  SET LOCAL ROLE authenticated;
  IF pg_temp.rc50(95002) IS DISTINCT FROM
     '[{"emoji": "✅", "count": 1, "mine": true}]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a member of the private room lost its counts';
  END IF;
  IF pg_temp.rc50(95001) @> '[{"mine": false}]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: mine is not the caller''s own';
  END IF;
  RESET ROLE;

  PERFORM pg_temp.as50(3);
  SET LOCAL ROLE authenticated;
  IF app.reaction_counts_of('channel', 95001) IS NOT NULL
     OR message_reaction_tallies('channel', ARRAY[95001]::BIGINT[]) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a banned member still reads the counts';
  END IF;
  RESET ROLE;

  PERFORM pg_temp.as50(4);
  SET LOCAL ROLE authenticated;
  IF app.reaction_counts_of('channel', 95001) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a bot read the counts of a message not meant for it';
  END IF;
  IF app.reaction_counts_of('channel', 95005)
     <> '[{"emoji": "👀", "count": 1, "mine": false}]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a bot lost the counts of its own message';
  END IF;
  IF app.reaction_counts_of('dm', 95101) IS NOT NULL
     OR message_reaction_tallies('dm', ARRAY[95101]::BIGINT[]) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a DM''s counts reached somebody outside it';
  END IF;
  RESET ROLE;

  -- Somebody on another server.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  SET LOCAL ROLE authenticated;
  IF app.reaction_counts_of('channel', 95001) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: another server''s member read the counts';
  END IF;
  RESET ROLE;
  PERFORM set_config('request.jwt.claims', '', true);

  IF has_function_privilege('anon', 'reaction_counts(messages)', 'EXECUTE')
     OR has_function_privilege('anon', 'app.reaction_counts_of(read_scope, bigint)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: the reaction counts are open to anon';
  END IF;
  RAISE NOTICE 'ok  a page''s reactions are counted per message, for whoever may see it (050)';
END $$;

-- ============================================================
-- 36. A conversation is read off its own index (051)
-- ============================================================
-- Echo again (section 35, whose 95101 is e1's first DM to e2), with e5:
-- e1 and e2 talk; e1 takes requests, and
-- e5 has asked (one message: the gate holds the rest until an answer). The page, the badge and both ways of marking read must give
-- what they gave before, and nobody outside a conversation gets any of it.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

INSERT INTO auth.users (id) VALUES ('50505050-eeee-4eee-8eee-000000000005');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key)
VALUES ('50505050-eeee-4eee-8eee-000000000005', 'ee500000-0000-4000-8000-000000000001',
        'e5', 'E5', 'pk-e5', 'sid-e5', 'chat-e5');
UPDATE users SET dm_policy = 'requests' WHERE id = '50505050-eeee-4eee-8eee-000000000001';

INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES (95201, '50505050-eeee-4eee-8eee-000000000001', '50505050-eeee-4eee-8eee-000000000002', 'c', 'n', 's', 1),
       (95202, '50505050-eeee-4eee-8eee-000000000002', '50505050-eeee-4eee-8eee-000000000001', 'c', 'n', 's', 1),
       (95203, '50505050-eeee-4eee-8eee-000000000002', '50505050-eeee-4eee-8eee-000000000001', 'c', 'n', 's', 1),
       (95204, '50505050-eeee-4eee-8eee-000000000001', '50505050-eeee-4eee-8eee-000000000002', 'c', 'n', 's', 1),
       (95205, '50505050-eeee-4eee-8eee-000000000002', '50505050-eeee-4eee-8eee-000000000001', 'c', 'n', 's', 1),
       (95206, '50505050-eeee-4eee-8eee-000000000005', '50505050-eeee-4eee-8eee-000000000001', 'c', 'n', 's', 1);

CREATE FUNCTION pg_temp.page51(p_peer INTEGER, p_before BIGINT, p_after BIGINT,
                               p_limit INTEGER) RETURNS BIGINT[] LANGUAGE sql AS $$
  SELECT COALESCE(array_agg(d.id), '{}') FROM dm_messages_page(
    ('50505050-eeee-4eee-8eee-' || lpad(p_peer::text, 12, '0'))::uuid,
    p_before, p_after, p_limit) d
$$;
GRANT EXECUTE ON FUNCTION pg_temp.page51(INTEGER, BIGINT, BIGINT, INTEGER) TO authenticated;

DO $$
DECLARE
  e1 CONSTANT UUID := '50505050-eeee-4eee-8eee-000000000001';
  e2 CONSTANT UUID := '50505050-eeee-4eee-8eee-000000000002';
  e5 CONSTANT UUID := '50505050-eeee-4eee-8eee-000000000005';
  v  JSONB;
  i  INTEGER;
BEGIN
  IF NOT app.dm_is_request(e5, e1) THEN
    RAISE EXCEPTION 'FAIL: setup: e5''s messages to e1 are not a request';
  END IF;
  -- The ring asks this as the server, before anybody has read anything.
  IF NOT has_unread_before(e1, 'dm', e2, 95205)
     OR NOT has_unread_before(e2, 'dm', e1, 95204)
     OR has_unread_before(e1, 'dm', e2, 95202)
     OR has_unread_before(e2, 'dm', e1, 95101) THEN
    RAISE EXCEPTION 'FAIL: has_unread_before is wrong about a conversation';
  END IF;

  PERFORM pg_temp.as50(1);
  SET LOCAL ROLE authenticated;

  -- The page: newest first, older from a before, oldest first from an after.
  IF pg_temp.page51(2, NULL, NULL, 51) <> ARRAY[95205, 95204, 95203, 95202, 95201, 95101]::BIGINT[]
     OR pg_temp.page51(2, 95204, NULL, 51) <> ARRAY[95203, 95202, 95201, 95101]::BIGINT[]
     OR pg_temp.page51(2, NULL, 95202, 51) <> ARRAY[95203, 95204, 95205]::BIGINT[]
     OR pg_temp.page51(2, NULL, NULL, 2) <> ARRAY[95205, 95204]::BIGINT[] THEN
    RAISE EXCEPTION 'FAIL: a conversation''s page came back as %',
      pg_temp.page51(2, NULL, NULL, 51);
  END IF;
  -- The request is e1's to read, as its rows always were.
  IF pg_temp.page51(5, NULL, NULL, 51) <> ARRAY[95206]::BIGINT[] THEN
    RAISE EXCEPTION 'FAIL: a request''s messages left its recipient''s page';
  END IF;

  -- The badge: e2's three, and not the request.
  v := unread_counts()->'dms';
  IF v <> jsonb_build_object(e2::TEXT, 3) THEN
    RAISE EXCEPTION 'FAIL: unread DMs came back as %', v;
  END IF;

  -- Marking read: to the newest from e2, and never backwards.
  IF mark_read('dm', e2, 0) <> 95205 OR mark_read('dm', e2, 95202) <> 95205 THEN
    RAISE EXCEPTION 'FAIL: mark_read moved a DM cursor wrongly';
  END IF;
  IF (SELECT r.last_read_id FROM read_state r
       WHERE r.user_id = e1 AND r.scope = 'dm' AND r.scope_id = e2) <> 95205 THEN
    RAISE EXCEPTION 'FAIL: the DM cursor went backwards';
  END IF;
  IF unread_counts()->'dms' <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a read conversation still has a badge';
  END IF;

  -- Accepted, the request counts; then marking all read clears it.
  PERFORM answer_dm_request(e5, true);
  IF unread_counts()->'dms' <> jsonb_build_object(e5::TEXT, 1) THEN
    RAISE EXCEPTION 'FAIL: an accepted request is not unread: %', unread_counts()->'dms';
  END IF;
  PERFORM mark_all_read();
  IF unread_counts()->'dms' <> '{}'::jsonb
     OR (SELECT r.last_read_id FROM read_state r
          WHERE r.user_id = e1 AND r.scope = 'dm' AND r.scope_id = e5) <> 95206 THEN
    RAISE EXCEPTION 'FAIL: mark_all_read left a conversation unread';
  END IF;
  RESET ROLE;

  -- A request still waiting is marked read by mark_all_read too, as before.
  UPDATE dm_links SET status = 'requested', answered_at = NULL
   WHERE user_low = LEAST(e1, e5) AND user_high = GREATEST(e1, e5);
  DELETE FROM read_state WHERE user_id = e1 AND scope = 'dm' AND scope_id = e5;
  DELETE FROM dm_conversation_heads WHERE user_id = e1 AND peer_id = e5;
  PERFORM pg_temp.as50(1);
  SET LOCAL ROLE authenticated;
  PERFORM mark_all_read();
  IF (SELECT r.last_read_id FROM read_state r
       WHERE r.user_id = e1 AND r.scope = 'dm' AND r.scope_id = e5) IS DISTINCT FROM 95206 THEN
    RAISE EXCEPTION 'FAIL: mark_all_read skipped a waiting request';
  END IF;
  RESET ROLE;

  -- Nobody else reads the conversation: not the bot, not a banned member,
  -- not somebody on another server. Each asks as though it were theirs.
  FOREACH i IN ARRAY ARRAY[3, 4] LOOP
    PERFORM pg_temp.as50(i);
    SET LOCAL ROLE authenticated;
    IF pg_temp.page51(1, NULL, NULL, 51) <> '{}'::BIGINT[]
       OR pg_temp.page51(2, NULL, NULL, 51) <> '{}'::BIGINT[]
       OR app.dm_newest_from(e2) IS NOT NULL
       OR app.dm_unread_from(e1, 0) <> 0 THEN
      RAISE EXCEPTION 'FAIL: e% read the conversation of e1 and e2', i;
    END IF;
    RESET ROLE;
  END LOOP;
  PERFORM set_config('request.jwt.claims',
    '{"sub":"11111111-aaaa-4aaa-8aaa-000000000001","role":"authenticated"}', true);
  SET LOCAL ROLE authenticated;
  IF pg_temp.page51(1, NULL, NULL, 51) <> '{}'::BIGINT[]
     OR pg_temp.page51(2, NULL, NULL, 51) <> '{}'::BIGINT[]
     OR app.dm_newest_from(e2) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: another server''s member read a conversation';
  END IF;
  RESET ROLE;
  PERFORM set_config('request.jwt.claims', '', true);

  IF has_function_privilege('anon', 'dm_messages_page(uuid, bigint, bigint, integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'app.dm_newest_from(uuid)', 'EXECUTE')
     OR has_function_privilege('anon', 'app.dm_unread_from(uuid, bigint)', 'EXECUTE')
     OR has_function_privilege('anon', 'app.dm_requests_to_me()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a DM read is open to anon';
  END IF;
  RAISE NOTICE 'ok  a conversation is read off its own index, by the two in it (051)';
END $$;

-- ============================================================
-- 37. The @ menu asks a private channel who is in it once (052)
-- ============================================================
-- Echo again. The private room had only e1; now e3 (banned) and e4 (the bot)
-- sit in it by name, and e5 by a role the room is open to. e2 is in neither.
-- The menu must offer exactly who it offered when it asked of each member.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"50505050-eeee-4eee-8eee-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO roles (id, server_id, name, position, permissions) VALUES
  ('ee502222-0000-4000-8000-000000000001', 'ee500000-0000-4000-8000-000000000001', 'Room-052', 10, 0);
INSERT INTO member_roles (user_id, role_id) VALUES
  ('50505050-eeee-4eee-8eee-000000000005', 'ee502222-0000-4000-8000-000000000001');
INSERT INTO channel_role_access (channel_id, role_id) VALUES
  ('ee501111-0000-4000-8000-000000000002', 'ee502222-0000-4000-8000-000000000001');
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('ee501111-0000-4000-8000-000000000002', '50505050-eeee-4eee-8eee-000000000003'),
  ('ee501111-0000-4000-8000-000000000002', '50505050-eeee-4eee-8eee-000000000004')
ON CONFLICT (channel_id, user_id) DO NOTHING;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;

CREATE FUNCTION pg_temp.sm52(p_q TEXT, p_channel UUID, p_bots BOOLEAN,
                             p_banned BOOLEAN) RETURNS TEXT[] LANGUAGE sql AS $$
  SELECT COALESCE(array_agg(s.username ORDER BY s.ordinality), '{}')
    FROM search_members(p_q, p_channel, p_bots, p_banned, 25) WITH ORDINALITY s
$$;
GRANT EXECUTE ON FUNCTION pg_temp.sm52(TEXT, UUID, BOOLEAN, BOOLEAN) TO authenticated;

DO $$
DECLARE
  room    CONSTANT UUID := 'ee501111-0000-4000-8000-000000000002';
  general CONSTANT UUID := 'ee501111-0000-4000-8000-000000000001';
BEGIN
  PERFORM pg_temp.as50(1);
  SET LOCAL ROLE authenticated;
  -- Nothing typed: the room's people in name order, by name or by role.
  IF pg_temp.sm52('', room, NULL, NULL) <> ARRAY['e1', 'e3', 'e4', 'e5']
     OR pg_temp.sm52('', room, NULL, false) <> ARRAY['e1', 'e4', 'e5']
     OR pg_temp.sm52('', room, false, false) <> ARRAY['e1', 'e5']
     OR pg_temp.sm52('', room, true, NULL) <> ARRAY['e4']
     OR pg_temp.sm52('', room, NULL, true) <> ARRAY['e3'] THEN
    RAISE EXCEPTION 'FAIL: the @ menu in a private room offered %',
      pg_temp.sm52('', room, NULL, NULL);
  END IF;
  -- Typed: a prefix. (A match only inside the name waits for a third
  -- letter since 075, and these names have two; the 075 test covers it.)
  IF pg_temp.sm52('e', room, NULL, false) <> ARRAY['e1', 'e4', 'e5']
     OR pg_temp.sm52('e5', room, NULL, false) <> ARRAY['e5']
     OR pg_temp.sm52('e2', room, NULL, false) <> '{}'::TEXT[] THEN
    RAISE EXCEPTION 'FAIL: a search in a private room offered %',
      pg_temp.sm52('e', room, NULL, false);
  END IF;
  -- A public channel and none are the whole server, as before.
  IF pg_temp.sm52('', general, NULL, false) <> ARRAY['e1', 'e2', 'e4', 'e5']
     OR pg_temp.sm52('e2', NULL, NULL, false) <> ARRAY['e2'] THEN
    RAISE EXCEPTION 'FAIL: the @ menu outside a private room offered %',
      pg_temp.sm52('', general, NULL, false);
  END IF;
  RESET ROLE;

  -- e2 cannot open the room, so its menu is empty, not the server.
  PERFORM pg_temp.as50(2);
  SET LOCAL ROLE authenticated;
  IF pg_temp.sm52('', room, NULL, NULL) <> '{}'::TEXT[]
     OR pg_temp.sm52('e', room, NULL, false) <> '{}'::TEXT[] THEN
    RAISE EXCEPTION 'FAIL: the @ menu showed a private room to somebody outside it';
  END IF;
  RESET ROLE;
  PERFORM set_config('request.jwt.claims', '', true);

  IF has_function_privilege('anon',
       'search_members(text, uuid, boolean, boolean, integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: search_members is open to anon';
  END IF;
  RAISE NOTICE 'ok  the @ menu asks a private channel who is in it once (052)';
END $$;

-- ============================================================
-- 38. Unread counts gather the visible channels once (053)
-- ============================================================
-- Echo again: general is public; the room has e1, e3 (banned), e4 (the bot)
-- and e5 (section 37). Rows the policy hides from some: an ephemeral reply
-- the bot sent e1, a message to the bot, and one in the room sealed under a
-- key version the bot was given. `unread_counts` now reads messages as the
-- server, so each caller's counts are checked against the same count made
-- through `messages_select`, as the caller, the way it used to be made.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;
INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature, key_version,
                      ephemeral_for, to_bot)
VALUES (95301, 'ee501111-0000-4000-8000-000000000001', '50505050-eeee-4eee-8eee-000000000004',
        'c', 'n', 's', 1, '50505050-eeee-4eee-8eee-000000000001', NULL),
       (95302, 'ee501111-0000-4000-8000-000000000001', '50505050-eeee-4eee-8eee-000000000001',
        'c', 'n', 's', 1, NULL, '50505050-eeee-4eee-8eee-000000000004'),
       (95303, 'ee501111-0000-4000-8000-000000000002', '50505050-eeee-4eee-8eee-000000000005',
        'c', 'n', 's', 2, NULL, NULL);
INSERT INTO bot_channel_keys (channel_id, bot_id, from_key_version) VALUES
  ('ee501111-0000-4000-8000-000000000002', '50505050-eeee-4eee-8eee-000000000004', 2);

-- The count as it was made: the channels `channels_select` shows, the rows
-- `messages_select` shows, past the caller's cursor, capped.
CREATE FUNCTION pg_temp.uc53() RETURNS JSONB LANGUAGE sql AS $$
  SELECT COALESCE(jsonb_object_agg(x.id, x.n), '{}') FROM (
    SELECT c.id, (SELECT count(*) FROM (
             SELECT 1 FROM messages m
              WHERE m.channel_id = c.id
                AND m.id > COALESCE((SELECT r.last_read_id FROM read_state r
                                      WHERE r.user_id = auth.uid() AND r.scope = 'channel'
                                        AND r.scope_id = c.id), 0)
                AND m.sender_id IS DISTINCT FROM auth.uid()
                AND NOT m.is_interaction
              LIMIT unread_cap()) q) AS n
      FROM channels c) x
   WHERE x.n > 0
$$;
GRANT EXECUTE ON FUNCTION pg_temp.uc53() TO authenticated;

DO $$
DECLARE
  general CONSTANT TEXT := 'ee501111-0000-4000-8000-000000000001';
  room    CONSTANT TEXT := 'ee501111-0000-4000-8000-000000000002';
  v_got   JSONB;
  v_want  JSONB;
  i       INTEGER;
BEGIN
  FOR i IN 1..5 LOOP
    PERFORM pg_temp.as50(i);
    SET LOCAL ROLE authenticated;
    v_got := unread_counts()->'channels';
    v_want := pg_temp.uc53();
    RESET ROLE;
    IF v_got IS DISTINCT FROM v_want THEN
      RAISE EXCEPTION 'FAIL: e%''s unread channels came back as %, not %', i, v_got, v_want;
    END IF;
    -- And the cases the rows above are for, spelled out.
    IF (i = 2 AND v_got->>general <> '4')               -- not e1's ephemeral reply
       OR (i = 2 AND v_got ? room)                      -- not a room e2 is outside
       OR (i = 3 AND v_got <> '{}')                     -- banned: nothing
       OR (i = 4 AND v_got <> jsonb_build_object(general, 1, room, 1)) THEN
      RAISE EXCEPTION 'FAIL: e%''s unread channels came back as %', i, v_got;
    END IF;
  END LOOP;
  PERFORM set_config('request.jwt.claims', '', true);
  RAISE NOTICE 'ok  unread counts gather the visible channels once (053)';
END $$;

-- ============================================================
-- 39. A ring reads only the cursors that are caught up (054)
-- ============================================================
-- Two new public channels in Echo, with e6 and e7 added as members. In
-- `one`, e1 wrote everything before e7's message, so nobody else has
-- written there and the sender's bound is 0. In `two`, e2 wrote and then
-- e1, so e1, the last sender, needs only to have read e2's message, and
-- everybody else e1's. The banned member and the bot are caught up in
-- both, and rung in neither.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;
INSERT INTO auth.users (id) VALUES
  ('50505050-eeee-4eee-8eee-000000000006'), ('50505050-eeee-4eee-8eee-000000000007');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key)
SELECT ('50505050-eeee-4eee-8eee-' || lpad(i::text, 12, '0'))::uuid,
       'ee500000-0000-4000-8000-000000000001', 'e' || i, 'E' || i, 'pk-e' || i,
       'sid-e' || i, 'chat-e' || i
  FROM generate_series(6, 7) i;
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('ee501111-0000-4000-8000-000000000003', 'ee500000-0000-4000-8000-000000000001', 'one', 'text', false),
  ('ee501111-0000-4000-8000-000000000004', 'ee500000-0000-4000-8000-000000000001', 'two', 'text', false);
INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature, key_version)
SELECT v.id, ('ee501111-0000-4000-8000-00000000000' || v.ch)::uuid,
       ('50505050-eeee-4eee-8eee-' || lpad(v.e::text, 12, '0'))::uuid, 'c', 'n', 's', 1
  FROM (VALUES (95401, 3, 1), (95402, 3, 1), (95403, 3, 7),
               (95411, 4, 2), (95412, 4, 1), (95413, 4, 7)) v(id, ch, e);
-- one: e2 read 95402, e5 only 95401, e6 nothing, e1 no cursor at all.
-- two: e1 read 95411 (not their own 95412), e2 read 95411, e5 read 95412.
INSERT INTO read_state (user_id, scope, scope_id, last_read_id)
SELECT ('50505050-eeee-4eee-8eee-' || lpad(v.e::text, 12, '0'))::uuid, 'channel',
       ('ee501111-0000-4000-8000-00000000000' || v.ch)::uuid, v.at
  FROM (VALUES (2, 3, 95402), (5, 3, 95401), (3, 3, 95402), (4, 3, 95402),
               (1, 4, 95411), (2, 4, 95411), (5, 4, 95412), (3, 4, 95412),
               (4, 4, 95412)) v(e, ch, at);

DO $$
DECLARE
  v_one UUID[];
  v_two UUID[];
BEGIN
  SELECT array_agg(x ORDER BY x) INTO v_one
    FROM messages m, unnest(app.channel_ring_targets(m)) x WHERE m.id = 95403;
  SELECT array_agg(x ORDER BY x) INTO v_two
    FROM messages m, unnest(app.channel_ring_targets(m)) x WHERE m.id = 95413;
  IF v_one IS DISTINCT FROM ARRAY['50505050-eeee-4eee-8eee-000000000001',
                                  '50505050-eeee-4eee-8eee-000000000002']::uuid[] THEN
    RAISE EXCEPTION 'FAIL: a message in a one-author channel rang %, not e1 and e2', v_one;
  END IF;
  IF v_two IS DISTINCT FROM ARRAY['50505050-eeee-4eee-8eee-000000000001',
                                  '50505050-eeee-4eee-8eee-000000000005']::uuid[] THEN
    RAISE EXCEPTION 'FAIL: a message after another''s rang %, not e1 and e5', v_two;
  END IF;
  -- The same author with a cursor of their own, behind their own message,
  -- is still caught up.
  INSERT INTO read_state (user_id, scope, scope_id, last_read_id) VALUES
    ('50505050-eeee-4eee-8eee-000000000001', 'channel', 'ee501111-0000-4000-8000-000000000003', 95401);
  SELECT array_agg(x ORDER BY x) INTO v_one
    FROM messages m, unnest(app.channel_ring_targets(m)) x WHERE m.id = 95403;
  IF NOT ('50505050-eeee-4eee-8eee-000000000001' = ANY (v_one))
     OR '50505050-eeee-4eee-8eee-000000000005' = ANY (v_one) THEN
    RAISE EXCEPTION 'FAIL: with the author''s cursor behind their own message, it rang %', v_one;
  END IF;
  RAISE NOTICE 'ok  a ring reads only the cursors that are caught up (054)';
END $$;

-- ============================================================
-- A `members` ring says who, and one call answers it (062)
-- ============================================================
-- Every app with the server on its list answers a `members` ring, so it now
-- names the members it is about, says nothing for a write no roster shows,
-- and `members_refresh` re-reads what it names in one request.
RESET ROLE;
-- Its own servers: Alpha is purged by the time the suite gets here (057).
INSERT INTO auth.users (id) VALUES
  ('62626262-0000-4000-8000-000000000001'),
  ('62626262-0000-4000-8000-000000000002'),
  ('62626262-0000-4000-8000-000000000003');
INSERT INTO servers (id, name, livekit_url) VALUES
  ('62620000-0000-4000-8000-000000000001', 'Rings', 'ws://lan.test:7880'),
  ('62620000-0000-4000-8000-000000000002', 'Elsewhere', 'ws://lan.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
VALUES
  ('62626262-0000-4000-8000-000000000001', '62620000-0000-4000-8000-000000000001',
   'rina', 'Rina', 'pk-rina', 'sid-rina', 'chat-rina'),
  ('62626262-0000-4000-8000-000000000002', '62620000-0000-4000-8000-000000000001',
   'rob', 'Rob', 'pk-rob', 'sid-rob', 'chat-rob'),
  ('62626262-0000-4000-8000-000000000003', '62620000-0000-4000-8000-000000000002',
   'otto', 'Otto', 'pk-otto', 'sid-otto', 'chat-otto');
DO $$
DECLARE
  v_rob  UUID := '62626262-0000-4000-8000-000000000002';
  v_role UUID;
  v_ring JSONB;
  v_told INTEGER;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';

  -- A rename names the member.
  UPDATE users SET display_name = 'Bob Rings' WHERE id = v_rob;
  SELECT payload INTO v_ring FROM pg_temp.said WHERE event = 'members';
  IF v_ring IS DISTINCT FROM jsonb_build_object('ids', jsonb_build_array(v_rob)) THEN
    RAISE EXCEPTION 'FAIL: a rename rang members with %, not rob''s id', v_ring;
  END IF;

  -- A write that moves nothing the roster shows rings nobody but the member.
  DELETE FROM pg_temp.said;
  UPDATE users SET display_name = 'Bob Rings' WHERE id = v_rob;
  UPDATE users SET public_key = public_key WHERE id = v_rob;
  IF EXISTS (SELECT 1 FROM pg_temp.said WHERE event = 'members') THEN
    RAISE EXCEPTION 'FAIL: a write the roster does not show rang the whole server';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_temp.said
                  WHERE event = 'me' AND topic = 'user:' || v_rob) THEN
    RAISE EXCEPTION 'FAIL: the member no longer hears about their own row';
  END IF;

  -- A role handed out names who got it (and, since 069, says it is about
  -- roles).
  DELETE FROM pg_temp.said;
  INSERT INTO roles (server_id, name, position, permissions)
  VALUES ('62620000-0000-4000-8000-000000000001', 'ring-test', 90, 0)
  RETURNING id INTO v_role;
  DELETE FROM pg_temp.said;
  INSERT INTO member_roles (user_id, role_id) VALUES (v_rob, v_role);
  SELECT count(*) INTO v_told FROM pg_temp.said
   WHERE event = 'members' AND payload - 'roles' = jsonb_build_object('ids', jsonb_build_array(v_rob));
  IF v_told <> 1 THEN
    RAISE EXCEPTION 'FAIL: a role given rang members % times naming rob, not once', v_told;
  END IF;

  -- More than one call resolves goes without names: "anything may have moved".
  IF app.members_ring(array_fill(v_rob, ARRAY[app.member_page_max() + 1])) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a ring named more members than one refresh resolves';
  END IF;

  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  a members ring names who moved, and only for what a roster shows (062)';
END $$;

-- The re-read is the caller's own: their server's members, and nobody else's.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"62626262-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_read JSONB := members_refresh(ARRAY['62626262-0000-4000-8000-000000000002'::UUID]);
BEGIN
  IF jsonb_array_length(v_read->'members') <> 1
     OR v_read->'members'->0->>'display_name' <> 'Bob Rings' THEN
    RAISE EXCEPTION 'FAIL: members_refresh did not answer with rob as he is now: %', v_read->'members';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(v_read->'assignments') a
                  WHERE a->>'user_id' = '62626262-0000-4000-8000-000000000002'
                    AND a->>'name' = 'ring-test') THEN
    RAISE EXCEPTION 'FAIL: members_refresh left out rob''s new role';
  END IF;
  IF v_read->'counts'->>'people' IS NULL OR jsonb_array_length(v_read->'roles') = 0 THEN
    RAISE EXCEPTION 'FAIL: members_refresh left out the counts or the roles';
  END IF;
  RAISE NOTICE 'ok  members_refresh answers a ring in one call (062)';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"62626262-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF jsonb_array_length(members_refresh(ARRAY['62626262-0000-4000-8000-000000000002'::UUID])->'members') <> 0 THEN
    RAISE EXCEPTION 'FAIL: members_refresh named a member of another server';
  END IF;
  RAISE NOTICE 'ok  and names nobody from another server (062)';
END $$;
RESET ROLE;

-- ── 063: a member's key reads are database calls ───────────
-- `my_channel_key` and `my_key_work` answer what `get_channel_key` and
-- `sweep_channel_keys` answer, about the caller only, and refuse whom they
-- refused.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('63636363-0000-4000-8000-000000000001'),
  ('63636363-0000-4000-8000-000000000002'),
  ('63636363-0000-4000-8000-000000000003'),
  ('63636363-0000-4000-8000-000000000004');
INSERT INTO servers (id, name, livekit_url) VALUES
  ('63630000-0000-4000-8000-000000000001', 'Keys', 'ws://lan.test:7880'),
  ('63630000-0000-4000-8000-000000000002', 'Away', 'ws://lan.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot, is_banned)
VALUES
  ('63636363-0000-4000-8000-000000000001', '63630000-0000-4000-8000-000000000001',
   'kara', 'Kara', 'pk-kara', 'sid-kara', 'chat-kara', false, false),
  ('63636363-0000-4000-8000-000000000002', '63630000-0000-4000-8000-000000000001',
   'kim', 'Kim', 'pk-kim', 'sid-kim', 'chat-kim', false, true),
  ('63636363-0000-4000-8000-000000000003', '63630000-0000-4000-8000-000000000001',
   'bolt', 'Bolt', 'pk-bolt', 'sid-bolt', 'chat-bolt', true, false),
  ('63636363-0000-4000-8000-000000000004', '63630000-0000-4000-8000-000000000002',
   'oz', 'Oz', 'pk-oz', 'sid-oz', 'chat-oz', false, false);
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('63630000-0000-4000-8000-0000000000c1', '63630000-0000-4000-8000-000000000001', 'k-text', 'text', false),
  ('63630000-0000-4000-8000-0000000000c2', '63630000-0000-4000-8000-000000000001', 'k-voice', 'voice', false),
  ('63630000-0000-4000-8000-0000000000c3', '63630000-0000-4000-8000-000000000001', 'k-hidden', 'voice', true),
  ('63630000-0000-4000-8000-0000000000c4', '63630000-0000-4000-8000-000000000002', 'away', 'text', false);
INSERT INTO channel_keyring (channel_id, key_version, user_id, wrapped_by,
                             ephemeral_public_key, ciphertext, nonce)
VALUES
  ('63630000-0000-4000-8000-0000000000c1', 1, '63636363-0000-4000-8000-000000000001',
   '63636363-0000-4000-8000-000000000001', 'epk', 'ct-text', 'n'),
  ('63630000-0000-4000-8000-0000000000c2', 1, '63636363-0000-4000-8000-000000000001',
   '63636363-0000-4000-8000-000000000001', 'epk', 'ct-voice', 'n');
INSERT INTO bot_voice_summons (channel_id, bot_id) VALUES
  ('63630000-0000-4000-8000-0000000000c2', '63636363-0000-4000-8000-000000000003'),
  ('63630000-0000-4000-8000-0000000000c3', '63636363-0000-4000-8000-000000000003');
INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, wrapped_by,
                            ephemeral_public_key, ciphertext, nonce)
VALUES ('63630000-0000-4000-8000-0000000000c3', '63636363-0000-4000-8000-000000000003',
        3, '63636363-0000-4000-8000-000000000001', 'epk', 'ct-bolt', 'n');

DO $$
BEGIN
  IF has_function_privilege('anon', 'public.my_key_work()', 'EXECUTE')
     OR has_function_privilege('anon', 'public.my_channel_key(uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: anon may call a key read';
  END IF;
  RAISE NOTICE 'ok  the key reads are for members only (063)';
END $$;

-- Kara, a member.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"63636363-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_read JSONB := my_channel_key('63630000-0000-4000-8000-0000000000c1');
  v_work JSONB := my_key_work();
BEGIN
  IF (v_read->>'current_version')::int <> 1
     OR jsonb_array_length(v_read->'my_keys') <> 1
     OR v_read->'my_keys'->0->>'ciphertext' <> 'ct-text'
     OR v_read->'links' IS NULL OR v_read->'members_missing' IS NULL
     OR v_read->'bots_missing' <> '[]'::jsonb
     OR v_read->'my_voice_key' <> 'null'::jsonb THEN
    RAISE EXCEPTION 'FAIL: my_channel_key answered a text channel as %', v_read;
  END IF;
  IF jsonb_typeof(v_work->'work') <> 'array' OR jsonb_typeof(v_work->'more') <> 'boolean' THEN
    RAISE EXCEPTION 'FAIL: my_key_work answered %', v_work;
  END IF;

  -- A voice channel: the summoned bot is owed a media key.
  v_read := my_channel_key('63630000-0000-4000-8000-0000000000c2');
  IF v_read->'bots_missing' <> jsonb_build_array(jsonb_build_object(
       'bot_id', '63636363-0000-4000-8000-000000000003',
       'chat_public_key', 'chat-bolt', 'may_listen', false)) THEN
    RAISE EXCEPTION 'FAIL: my_channel_key left out the bot owed a key: %', v_read->'bots_missing';
  END IF;
  RAISE NOTICE 'ok  my_channel_key answers a member as get_channel_key did (063)';
END $$;

DO $$
DECLARE
  v_channel UUID;
BEGIN
  FOREACH v_channel IN ARRAY ARRAY['63630000-0000-4000-8000-0000000000c3',
                                   '63630000-0000-4000-8000-0000000000c4']::UUID[] LOOP
    BEGIN
      PERFORM my_channel_key(v_channel);
      RAISE EXCEPTION 'FAIL: my_channel_key answered about %', v_channel;
    EXCEPTION WHEN raise_exception THEN
      IF SQLERRM <> 'channel_not_found' THEN RAISE; END IF;
    END;
  END LOOP;
  RAISE NOTICE 'ok  a private channel or another server''s is not found (063)';
END $$;

-- Bolt, summoned into a private call it cannot see: its own key, nothing else.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"63636363-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;
DO $$
DECLARE
  v_read JSONB := my_channel_key('63630000-0000-4000-8000-0000000000c3');
BEGIN
  IF (v_read->>'current_version')::int <> 0
     OR v_read->'my_keys' <> '[]'::jsonb
     OR v_read ? 'links'
     OR (v_read->'my_voice_key'->>'key_version')::int <> 3
     OR v_read->'my_voice_key'->>'ciphertext' <> 'ct-bolt' THEN
    RAISE EXCEPTION 'FAIL: a summoned bot read %', v_read;
  END IF;
  RAISE NOTICE 'ok  a summoned bot gets its own sealed key and nothing more (063)';
END $$;

-- Kim, banned, and Oz, on another server.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"63636363-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  BEGIN
    PERFORM my_key_work();
    RAISE EXCEPTION 'FAIL: a banned member was handed key work';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'user_banned' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM my_channel_key('63630000-0000-4000-8000-0000000000c1');
    RAISE EXCEPTION 'FAIL: a banned member read a channel''s keys';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'user_banned' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a banned member is refused as user_banned (063)';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"63636363-0000-4000-8000-000000000004","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  BEGIN
    PERFORM my_channel_key('63630000-0000-4000-8000-0000000000c1');
    RAISE EXCEPTION 'FAIL: a member of another server read a channel''s keys';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'channel_not_found' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  another server''s member is not found (063)';
END $$;
RESET ROLE;

-- ── 064: what an app loads first, in one call ──────────────
-- `server_start` and `dm_lists` answer what the calls they stand for answer,
-- as the caller: nothing of another server's, nothing the caller's own reads
-- would not show.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('64646464-0000-4000-8000-000000000001'),
  ('64646464-0000-4000-8000-000000000002'),
  ('64646464-0000-4000-8000-000000000003');
INSERT INTO servers (id, name, livekit_url) VALUES
  ('64640000-0000-4000-8000-000000000001', 'Start', 'ws://lan.test:7880'),
  ('64640000-0000-4000-8000-000000000002', 'Other', 'ws://lan.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES
  ('64646464-0000-4000-8000-000000000001', '64640000-0000-4000-8000-000000000001',
   'sam', 'Sam', 'pk-sam', 'sid-sam', 'chat-sam', false),
  ('64646464-0000-4000-8000-000000000002', '64640000-0000-4000-8000-000000000001',
   'beep', 'Beep', 'pk-beep', 'sid-beep', 'chat-beep', true),
  ('64646464-0000-4000-8000-000000000003', '64640000-0000-4000-8000-000000000002',
   'oli', 'Oli', 'pk-oli', 'sid-oli', 'chat-oli', false);
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('64640000-0000-4000-8000-0000000000c1', '64640000-0000-4000-8000-000000000001', 's-voice', 'voice', false);
-- A clip is stamped with its adder's server (`stamp_soundboard_sound`), so
-- each goes in as the member adding it.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"64646464-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO soundboard_sounds (name, object_path, duration_ms, bytes) VALUES
  ('boop', '64640000-0000-4000-8000-000000000001/boop.audio', 900, 100);
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"64646464-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;
INSERT INTO soundboard_sounds (name, object_path, duration_ms, bytes) VALUES
  ('honk', '64640000-0000-4000-8000-000000000002/honk.audio', 900, 100);
INSERT INTO bot_voice_grants (channel_id, bot_id) VALUES
  ('64640000-0000-4000-8000-0000000000c1', '64646464-0000-4000-8000-000000000002');
INSERT INTO bot_voice_summons (channel_id, bot_id) VALUES
  ('64640000-0000-4000-8000-0000000000c1', '64646464-0000-4000-8000-000000000002');
INSERT INTO member_blocks (blocker_id, blocked_id) VALUES
  ('64646464-0000-4000-8000-000000000001', '64646464-0000-4000-8000-000000000002');

DO $$
BEGIN
  IF has_function_privilege('anon', 'public.server_start(integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.dm_lists()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: anon may call a first load';
  END IF;
  RAISE NOTICE 'ok  the first loads are for members only (064)';
END $$;

-- Sam, a member of Start.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"64646464-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_start JSONB := server_start(51);
  v_dms   JSONB := dm_lists();
BEGIN
  IF v_start->'unread' <> unread_counts()
     OR v_start->'sidebar' <> member_sidebar(51) THEN
    RAISE EXCEPTION 'FAIL: server_start answered unread or the sidebar unlike their own calls';
  END IF;
  IF jsonb_array_length(v_start->'sounds') <> 1
     OR v_start->'sounds'->0->>'name' <> 'boop'
     OR v_start->'sounds'->0->>'object_path' IS NULL
     OR (v_start->'sounds'->0->>'duration_ms')::int <> 900 THEN
    RAISE EXCEPTION 'FAIL: server_start answered the soundboard as %', v_start->'sounds';
  END IF;
  IF v_start->'listeners' <> jsonb_build_array(jsonb_build_object(
       'channel_id', '64640000-0000-4000-8000-0000000000c1',
       'bot_id', '64646464-0000-4000-8000-000000000002', 'bot_name', 'Beep'))
     OR v_start->'summons' <> v_start->'listeners' THEN
    RAISE EXCEPTION 'FAIL: server_start answered the voice bots as % and %',
      v_start->'listeners', v_start->'summons';
  END IF;
  IF v_start->'sweeps_itself' <> 'true'::jsonb THEN
    RAISE EXCEPTION 'FAIL: server_start did not say the server sweeps itself';
  END IF;

  IF v_dms->'conversations' <> dm_conversations()
     OR v_dms->'requests' <> dm_requests()
     OR v_dms->'blocks' <> '["64646464-0000-4000-8000-000000000002"]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: dm_lists answered %', v_dms;
  END IF;
  RAISE NOTICE 'ok  server_start and dm_lists answer as the calls they stand for (064)';
END $$;

-- Oli, on another server: none of Start's.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"64646464-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;
DO $$
DECLARE
  v_start JSONB := server_start();
BEGIN
  IF jsonb_array_length(v_start->'sounds') <> 1
     OR v_start->'sounds'->0->>'name' <> 'honk'
     OR v_start->'listeners' <> '[]'::jsonb
     OR v_start->'summons' <> '[]'::jsonb
     OR dm_lists()->'blocks' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: another server''s member read %', v_start;
  END IF;
  RAISE NOTICE 'ok  server_start answers only about the caller''s own server (064)';
END $$;
RESET ROLE;


-- ── 065: a call's questions in one call each ───────────────
-- `voice_join_facts` and `call_rights_for` answer as the questions they stand
-- for (`channel_joinable_by`, `user_has_channel_permission`) and refuse in
-- `get_channel_token`'s order; `voice_roster_facts` names only the caller's
-- server; `call_panels` is the call's players and the live panels of the
-- text channels the caller reads, and nothing else.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('65656565-0000-4000-8000-000000000001'),  -- ann
  ('65656565-0000-4000-8000-000000000002'),  -- tik, a bot with no media key
  ('65656565-0000-4000-8000-000000000003'),  -- tok, a bot with one, and ears
  ('65656565-0000-4000-8000-000000000004'),  -- kim, on another server
  ('65656565-0000-4000-8000-000000000005');  -- bea, banned
INSERT INTO servers (id, name, livekit_url) VALUES
  ('65650000-0000-4000-8000-000000000001', 'Join', 'ws://join.test:7880'),
  ('65650000-0000-4000-8000-000000000002', 'Keyless', 'ws://keyless.test:7880');
INSERT INTO server_secrets VALUES
  ('65650000-0000-4000-8000-000000000001', 'key-join', 'secret-join');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot, is_banned, is_muted)
VALUES
  ('65656565-0000-4000-8000-000000000001', '65650000-0000-4000-8000-000000000001',
   'ann', 'Ann', 'pk-ann', 'sid-ann', 'chat-ann', false, false, true),
  ('65656565-0000-4000-8000-000000000002', '65650000-0000-4000-8000-000000000001',
   'tik', 'Tik', 'pk-tik', 'sid-tik', 'chat-tik', true, false, false),
  ('65656565-0000-4000-8000-000000000003', '65650000-0000-4000-8000-000000000001',
   'tok', 'Tok', 'pk-tok', 'sid-tok', 'chat-tok', true, false, false),
  ('65656565-0000-4000-8000-000000000004', '65650000-0000-4000-8000-000000000002',
   'kim', 'Kim', 'pk-kim', 'sid-kim', 'chat-kim', false, false, false),
  ('65656565-0000-4000-8000-000000000005', '65650000-0000-4000-8000-000000000001',
   'bea', 'Bea', 'pk-bea', 'sid-bea', 'chat-bea', false, true, false);
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('65650000-0000-4000-8000-0000000000c1', '65650000-0000-4000-8000-000000000001', 'j-voice', 'voice', false),
  ('65650000-0000-4000-8000-0000000000c2', '65650000-0000-4000-8000-000000000001', 'j-text', 'text', false),
  ('65650000-0000-4000-8000-0000000000c3', '65650000-0000-4000-8000-000000000001', 'j-hidden', 'voice', true),
  ('65650000-0000-4000-8000-0000000000c4', '65650000-0000-4000-8000-000000000001', 'j-secret', 'text', true),
  ('65650000-0000-4000-8000-0000000000c5', '65650000-0000-4000-8000-000000000001', 'j-far', 'voice', false),
  ('65650000-0000-4000-8000-0000000000c9', '65650000-0000-4000-8000-000000000002', 'k-voice', 'voice', false);
-- j-voice takes speaking and sharing from everybody.
INSERT INTO channel_overrides (channel_id, role_id, deny)
SELECT '65650000-0000-4000-8000-0000000000c1', id, app.perm('SPEAK') | app.perm('SCREEN_SHARE')
  FROM roles WHERE server_id = '65650000-0000-4000-8000-000000000001' AND is_everyone;
-- j-far is pinned to a region with a key of its own.
DO $$
DECLARE v_far UUID;
BEGIN
  INSERT INTO livekit_nodes (server_id, label, url)
  VALUES ('65650000-0000-4000-8000-000000000001', 'Far 065', 'ws://far065.test:7880')
  RETURNING id INTO v_far;
  INSERT INTO livekit_node_secrets (node_id, livekit_api_key, livekit_secret_key)
  VALUES (v_far, 'key-far', 'secret-far');
  UPDATE channels SET livekit_node_id = v_far WHERE id = '65650000-0000-4000-8000-0000000000c5';
END $$;
-- The grant first: a grant changing clears the bot's sealed keys.
INSERT INTO bot_voice_grants (channel_id, bot_id) VALUES
  ('65650000-0000-4000-8000-0000000000c1', '65656565-0000-4000-8000-000000000003');
INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key, ephemeral_public_key, ciphertext, nonce)
VALUES ('65650000-0000-4000-8000-0000000000c1', '65656565-0000-4000-8000-000000000003', 1, true, 'e', 'c', 'n');
-- tok's players: one to the call from the secret channel ann cannot read, one
-- to nothing in j-text, one that is over, and a poll that is not a player.
SELECT pg_temp.as_member('65656565-0000-4000-8000-000000000003');
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('65650000-0000-4000-8000-0000000000c4', '65656565-0000-4000-8000-000000000003');
INSERT INTO messages (id, channel_id, ciphertext, key_version, blocks) VALUES
  (96501, '65650000-0000-4000-8000-0000000000c4', '', 0,
   '{"v":1,"live":true,"call":"65650000-0000-4000-8000-0000000000c1","blocks":[]}'),
  (96502, '65650000-0000-4000-8000-0000000000c2', '', 0,
   '{"v":1,"live":true,"blocks":[]}'),
  (96503, '65650000-0000-4000-8000-0000000000c2', '', 0,
   '{"v":1,"blocks":[]}'),
  (96504, '65650000-0000-4000-8000-0000000000c4', '', 0,
   '{"v":1,"live":true,"blocks":[]}');
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = '65650000-0000-4000-8000-000000000001';

DO $$
BEGIN
  IF has_function_privilege('authenticated', 'public.voice_join_facts(uuid,uuid,text,uuid)', 'EXECUTE')
     OR has_function_privilege('authenticated', 'public.call_rights_for(uuid,uuid[])', 'EXECUTE')
     OR has_function_privilege('authenticated', 'public.voice_roster_facts(uuid)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.call_panels(uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a member may read LiveKit''s keys, or anon a call''s bar';
  END IF;
  RAISE NOTICE 'ok  the keys stay with the service role (065)';
END $$;

DO $$
DECLARE
  v_ann  UUID := '65656565-0000-4000-8000-000000000001';
  v_tik  UUID := '65656565-0000-4000-8000-000000000002';
  v_tok  UUID := '65656565-0000-4000-8000-000000000003';
  v_kim  UUID := '65656565-0000-4000-8000-000000000004';
  v_bea  UUID := '65656565-0000-4000-8000-000000000005';
  v_v    UUID := '65650000-0000-4000-8000-0000000000c1';
  v_far  UUID := '65650000-0000-4000-8000-0000000000c5';
  v_got  JSONB;
  v_row  RECORD;
  v_n    INTEGER := 0;
BEGIN
  -- The refusals, in order.
  IF voice_join_facts('65656565-0000-4000-8000-0000000000ff', v_v, 'voice')->>'reason' <> 'user_not_found'
     OR voice_join_facts(v_bea, v_v, 'voice')->>'reason' <> 'user_banned'
     OR voice_join_facts(v_kim, v_v, 'voice')->>'reason' <> 'channel_not_found'
     OR voice_join_facts(v_ann, '65650000-0000-4000-8000-0000000000c3', 'voice')->>'reason' <> 'channel_not_found'
     OR voice_join_facts(v_ann, v_v, 'share')->>'reason' <> 'no_share'
     OR voice_join_facts(v_tok, v_v, 'watch')->>'reason' <> 'bot_cannot_watch'
     OR voice_join_facts(v_tik, v_v, 'voice')->>'reason' <> 'key_not_ready'
     OR voice_join_facts(v_ann, '65650000-0000-4000-8000-0000000000c2', 'voice')->>'reason' <> 'not_voice'
     OR voice_join_facts(v_kim, '65650000-0000-4000-8000-0000000000c9', 'voice')->>'reason' <> 'credentials_missing' THEN
    RAISE EXCEPTION 'FAIL: voice_join_facts refused out of order';
  END IF;

  -- A watch with no call goes to the server's own LiveKit, and claims nothing.
  v_got := voice_join_facts(v_ann, v_v, 'watch');
  IF v_got->>'reason' <> 'ok'
     OR v_got->'watch' <> '{"url":"ws://join.test:7880","api_key":"key-join","api_secret":"secret-join"}'::jsonb
     OR EXISTS (SELECT 1 FROM voice_rooms WHERE channel_id = v_v) THEN
    RAISE EXCEPTION 'FAIL: a watch with no call answered %', v_got;
  END IF;

  -- A join: the caller's flags and bits as the old questions answer them, and
  -- the call claimed on the server's node with the server's pair.
  v_got := voice_join_facts(v_ann, v_v, 'voice');
  IF v_got->>'reason' <> 'ok'
     OR (v_got->>'is_muted')::boolean IS NOT TRUE
     OR (v_got->>'speak')::boolean <> user_has_channel_permission(v_ann, v_v, 'SPEAK')
     OR (v_got->>'speak')::boolean
     OR (v_got->>'soundboard')::boolean
     -- j-voice takes sharing too, and the voice connection's token asks (078).
     OR (v_got->>'screen_share')::boolean IS NOT FALSE
     OR v_got->>'display_name' <> 'Ann'
     OR v_got->'node'->>'api_key' <> 'key-join'
     OR (v_got->'node'->>'is_default')::boolean IS NOT TRUE
     OR NOT EXISTS (SELECT 1 FROM voice_rooms WHERE channel_id = v_v) THEN
    RAISE EXCEPTION 'FAIL: a join answered %', v_got - 'credentials';
  END IF;
  -- Now there is a call, a watch goes where it is.
  IF voice_join_facts(v_ann, v_v, 'watch')->'watch'->>'url' <> 'ws://join.test:7880' THEN
    RAISE EXCEPTION 'FAIL: a watch did not follow the call';
  END IF;
  -- A bot with a key and ears.
  v_got := voice_join_facts(v_tok, v_v, 'voice');
  IF v_got->>'reason' <> 'ok' OR (v_got->>'may_listen')::boolean IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: a bot with a key and a grant answered %', v_got - 'credentials';
  END IF;
  -- The pinned region signs with its own pair, and says it was the pin.
  v_got := voice_join_facts(v_ann, v_far, 'voice');
  IF v_got->'node'->>'api_key' <> 'key-far'
     OR v_got->'node'->>'url' <> 'ws://far065.test:7880'
     OR v_got->>'pinned_node_id' <> v_got->'node'->>'id'
     OR (v_got->>'speak')::boolean IS NOT TRUE
     OR (v_got->>'screen_share')::boolean IS NOT TRUE THEN
    RAISE EXCEPTION 'FAIL: a pinned join answered %', v_got - 'credentials';
  END IF;
  RAISE NOTICE 'ok  voice_join_facts answers a join as get_channel_token decided it (065)';

  -- call_rights_for: as the old questions, one row per member found.
  FOR v_row IN SELECT * FROM call_rights_for(v_v, ARRAY[v_ann, v_tok, v_kim, v_bea,
                         '65656565-0000-4000-8000-0000000000ff'::uuid]) LOOP
    v_n := v_n + 1;
    IF v_row.joinable <> channel_joinable_by(v_v, v_row.user_id)
       OR v_row.connect <> user_has_channel_permission(v_row.user_id, v_v, 'CONNECT')
       OR v_row.screen_share <> user_has_channel_permission(v_row.user_id, v_v, 'SCREEN_SHARE')
       OR v_row.speak <> user_has_channel_permission(v_row.user_id, v_v, 'SPEAK')
       OR v_row.soundboard <> (user_has_channel_permission(v_row.user_id, v_v, 'SPEAK')
                               AND user_has_channel_permission(v_row.user_id, v_v, 'USE_SOUNDBOARD'))
       OR v_row.bot_listens <> (v_row.user_id = v_tok)
       OR v_row.is_muted <> (v_row.user_id = v_ann) THEN
      RAISE EXCEPTION 'FAIL: call_rights_for answered % unlike its questions', v_row;
    END IF;
  END LOOP;
  IF v_n <> 4 THEN
    RAISE EXCEPTION 'FAIL: call_rights_for answered % rows, not one per member found', v_n;
  END IF;
  IF (SELECT joinable OR connect FROM call_rights_for(v_v, ARRAY[v_kim])) THEN
    RAISE EXCEPTION 'FAIL: another server''s member may be in the call';
  END IF;
  RAISE NOTICE 'ok  call_rights_for answers as the questions it stands for (065)';

  -- voice_roster_facts: the caller's server only, and the private call out of sight.
  v_got := voice_roster_facts(v_ann);
  IF v_got->>'reason' <> 'ok'
     OR v_got->'voice_channels' <> to_jsonb(ARRAY(SELECT id FROM channels
          WHERE server_id = '65650000-0000-4000-8000-000000000001' AND channel_type = 'voice' ORDER BY id))
     OR v_got->'visible' @> '["65650000-0000-4000-8000-0000000000c3"]'::jsonb
     OR NOT v_got->'visible' @> '["65650000-0000-4000-8000-0000000000c1"]'::jsonb
     OR jsonb_array_length(v_got->'nodes') <> 2
     OR (v_got->'nodes'->0->>'is_default')::boolean IS NOT TRUE
     OR v_got->'nodes'->0->>'api_key' <> 'key-join'
     OR v_got->'nodes'->1->>'api_key' <> 'key-far'
     OR jsonb_array_length(v_got->'claims') <> 2 THEN
    RAISE EXCEPTION 'FAIL: voice_roster_facts answered %', v_got - 'credentials' - 'nodes';
  END IF;
  IF voice_roster_facts(v_bea)->>'reason' <> 'user_banned'
     OR voice_roster_facts(v_kim)->>'reason' <> 'credentials_missing' THEN
    RAISE EXCEPTION 'FAIL: voice_roster_facts let in who voice_roster refused';
  END IF;
  RAISE NOTICE 'ok  voice_roster_facts names the caller''s server and what they see (065)';
END $$;

-- call_panels, as ann: the call's player from the channel she cannot read,
-- and j-text's live panel; not the one that is over, nor the secret
-- channel's own.
SELECT pg_temp.as_member('65656565-0000-4000-8000-000000000001');
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_ids BIGINT[];
BEGIN
  SELECT array_agg(id ORDER BY id DESC) INTO v_ids
    FROM call_panels('65650000-0000-4000-8000-0000000000c1');
  IF v_ids IS DISTINCT FROM ARRAY[96502, 96501]::BIGINT[] THEN
    RAISE EXCEPTION 'FAIL: the call''s bar read %', v_ids;
  END IF;
  IF EXISTS (SELECT 1 FROM call_panels('65650000-0000-4000-8000-0000000000c3')) THEN
    RAISE EXCEPTION 'FAIL: a call ann cannot see answered its bar';
  END IF;
  RAISE NOTICE 'ok  call_panels is the call''s players and the panels ann reads (065)';
END $$;
SELECT pg_temp.as_member('65656565-0000-4000-8000-000000000004');
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM call_panels('65650000-0000-4000-8000-0000000000c1')) THEN
    RAISE EXCEPTION 'FAIL: another server''s member read the call''s bar';
  END IF;
  RAISE NOTICE 'ok  call_panels answers nobody outside the server (065)';
END $$;
RESET ROLE;


-- ── 066: opening a channel in one call ──────────────────────
-- `channel_open` answers what the five reads it replaces answer, row for row
-- and under the same policies: the page and the bar as `channel_messages`
-- and `channel_live_messages` with their embeds, the listeners, the bots,
-- and the keys or the reason there are none.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('66666666-0000-4000-8000-000000000001'),  -- ada
  ('66666666-0000-4000-8000-000000000002'),  -- zed, a bot holding a key
  ('66666666-0000-4000-8000-000000000003');  -- kai, on another server
INSERT INTO servers (id, name, livekit_url) VALUES
  ('66660000-0000-4000-8000-000000000001', 'Open 066', 'ws://open066.test:7880'),
  ('66660000-0000-4000-8000-000000000002', 'Other 066', 'ws://other066.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES
  ('66666666-0000-4000-8000-000000000001', '66660000-0000-4000-8000-000000000001',
   'ada', 'Ada', 'pk-ada', 'sid-ada', 'chat-ada', false),
  ('66666666-0000-4000-8000-000000000002', '66660000-0000-4000-8000-000000000001',
   'zed', 'Zed', 'pk-zed', 'sid-zed', 'chat-zed', true),
  ('66666666-0000-4000-8000-000000000003', '66660000-0000-4000-8000-000000000002',
   'kai', 'Kai', 'pk-kai', 'sid-kai', 'chat-kai', false);
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('66660000-0000-4000-8000-0000000000c1', '66660000-0000-4000-8000-000000000001', 'o-text', 'text', false),
  ('66660000-0000-4000-8000-0000000000c2', '66660000-0000-4000-8000-000000000001', 'o-secret', 'text', true);
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version) VALUES
  ('66660000-0000-4000-8000-0000000000c1', '66666666-0000-4000-8000-000000000002',
   '66666666-0000-4000-8000-000000000001', 1);
-- In o-text: ada's message, pinned and reacted to; zed's live panel and open
-- poll, which the bar holds; and zed's reply shown only to zed, which ada's
-- page and bar must both leave out.
SELECT pg_temp.as_member('66666666-0000-4000-8000-000000000001');
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (96601, '66660000-0000-4000-8000-0000000000c1', 'sealed-ada', 'n', 's', 1);
INSERT INTO message_pins (message_id, channel_id, pinned_by) VALUES
  (96601, '66660000-0000-4000-8000-0000000000c1', '66666666-0000-4000-8000-000000000001');
INSERT INTO message_reactions (message_id, user_id, emoji) VALUES
  (96601, '66666666-0000-4000-8000-000000000001', '👍');
SELECT pg_temp.as_member('66666666-0000-4000-8000-000000000002');
INSERT INTO messages (id, channel_id, ciphertext, key_version, blocks) VALUES
  (96602, '66660000-0000-4000-8000-0000000000c1', '', 0, '{"v":1,"live":true,"blocks":[]}');
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version, poll) VALUES
  (96603, '66660000-0000-4000-8000-0000000000c1', 'zed-poll', 'n', 's', 1,
   jsonb_build_object('options', 2, 'multiple', false,
                      'closes_at', (now() + interval '1 day')::TEXT));
INSERT INTO messages (id, channel_id, ciphertext, key_version, blocks, ephemeral_for) VALUES
  (96604, '66660000-0000-4000-8000-0000000000c1', '', 0, '{"v":1,"live":true,"blocks":[]}',
   '66666666-0000-4000-8000-000000000002');
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = '66660000-0000-4000-8000-000000000001';

DO $$
BEGIN
  IF NOT has_function_privilege('authenticated', 'public.channel_open(uuid,integer,integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.channel_open(uuid,integer,integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: channel_open is not a member''s alone';
  END IF;
  RAISE NOTICE 'ok  channel_open is for members (066)';
END $$;

-- As ada: the same rows as the reads it replaces, in the same order.
SELECT pg_temp.as_member('66666666-0000-4000-8000-000000000001');
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_ch  UUID := '66660000-0000-4000-8000-0000000000c1';
  v_got JSONB := channel_open('66660000-0000-4000-8000-0000000000c1', 51, 51);
  v_row JSONB;
BEGIN
  IF ARRAY(SELECT (e->>'id')::BIGINT FROM jsonb_array_elements(v_got->'messages') e)
       IS DISTINCT FROM ARRAY(SELECT id FROM channel_messages(v_ch, NULL, NULL, 51))
     OR ARRAY(SELECT (e->>'id')::BIGINT FROM jsonb_array_elements(v_got->'messages') e)
       IS DISTINCT FROM ARRAY[96603, 96602, 96601]::BIGINT[] THEN
    RAISE EXCEPTION 'FAIL: channel_open''s page was %', v_got->'messages';
  END IF;
  IF ARRAY(SELECT (e->>'id')::BIGINT FROM jsonb_array_elements(v_got->'live') e)
       IS DISTINCT FROM ARRAY(SELECT id FROM channel_live_messages(v_ch))
     OR ARRAY(SELECT (e->>'id')::BIGINT FROM jsonb_array_elements(v_got->'live') e)
       IS DISTINCT FROM ARRAY[96603, 96602]::BIGINT[] THEN
    RAISE EXCEPTION 'FAIL: channel_open''s bar was %', v_got->'live';
  END IF;
  SELECT e INTO v_row FROM jsonb_array_elements(v_got->'messages') e WHERE e->>'id' = '96601';
  IF v_row->'sender'->>'display_name' IS DISTINCT FROM 'Ada'
     OR v_row->'sender'->>'public_key' IS DISTINCT FROM 'pk-ada'
     OR v_row->'reactions' IS DISTINCT FROM
        (SELECT reaction_counts(m) FROM messages m WHERE m.id = 96601)
     OR v_row->'message_pins'->>'pinned_at' IS NULL
     OR v_row->>'ciphertext' IS DISTINCT FROM 'sealed-ada'
     OR v_row->>'sender_id' IS DISTINCT FROM '66666666-0000-4000-8000-000000000001' THEN
    RAISE EXCEPTION 'FAIL: channel_open''s row read %', v_row;
  END IF;
  SELECT e INTO v_row FROM jsonb_array_elements(v_got->'messages') e WHERE e->>'id' = '96602';
  IF v_row->'message_pins' <> 'null'::jsonb OR v_row->'blocks'->>'live' <> 'true' THEN
    RAISE EXCEPTION 'FAIL: channel_open''s panel read %', v_row;
  END IF;
  IF v_got->'listeners' IS DISTINCT FROM (
       SELECT jsonb_agg(jsonb_build_object('bot_id', bot_id, 'username', username,
                'display_name', display_name, 'granted_by_name', granted_by_name,
                'granted_at', granted_at))
         FROM channel_bot_listeners WHERE channel_id = v_ch)
     OR v_got->'listeners'->0->>'granted_by_name' IS DISTINCT FROM 'Ada' THEN
    RAISE EXCEPTION 'FAIL: channel_open''s listeners were %', v_got->'listeners';
  END IF;
  IF ARRAY(SELECT e->>'id' FROM jsonb_array_elements(v_got->'bots') e)
       IS DISTINCT FROM ARRAY(SELECT id::TEXT FROM list_members(v_ch, TRUE, FALSE, NULL, NULL, 51))
     OR jsonb_array_length(v_got->'bots') <> 1 THEN
    RAISE EXCEPTION 'FAIL: channel_open''s bots were %', v_got->'bots';
  END IF;
  IF v_got->'key' IS DISTINCT FROM my_channel_key(v_ch) OR v_got->>'key_error' IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: channel_open''s keys were % / %', v_got->'key', v_got->>'key_error';
  END IF;
  RAISE NOTICE 'ok  channel_open answers as the five reads it replaces (066)';
END $$;

-- A channel ada cannot read, and the open server to kai: nothing but why.
DO $$
DECLARE v_got JSONB := channel_open('66660000-0000-4000-8000-0000000000c2', 51, 51);
BEGIN
  IF v_got->'messages' <> '[]' OR v_got->'live' <> '[]' OR v_got->'bots' <> '[]'
     OR v_got->'key' <> 'null'::jsonb OR v_got->>'key_error' IS DISTINCT FROM 'channel_not_found' THEN
    RAISE EXCEPTION 'FAIL: a channel ada cannot read opened as %', v_got;
  END IF;
  RAISE NOTICE 'ok  channel_open shows nothing of a channel the caller cannot read (066)';
END $$;
SELECT pg_temp.as_member('66666666-0000-4000-8000-000000000003');
DO $$
DECLARE v_got JSONB := channel_open('66660000-0000-4000-8000-0000000000c1', 51, 51);
BEGIN
  IF v_got->'messages' <> '[]' OR v_got->'live' <> '[]' OR v_got->'listeners' <> '[]'
     OR v_got->'bots' <> '[]' OR v_got->>'key_error' IS DISTINCT FROM 'channel_not_found' THEN
    RAISE EXCEPTION 'FAIL: another server''s member opened o-text as %', v_got;
  END IF;
  RAISE NOTICE 'ok  channel_open answers nobody outside the server (066)';
END $$;
RESET ROLE;

-- ── 067: a reaction in one call ─────────────────────────────
-- `toggle_reaction` takes the caller's own reaction off or puts it on, under
-- the same policies as the rows, and answers the counts. Taking one off works
-- for somebody the insert policy now refuses; a message holds at most twenty
-- different emoji; and the rings name who reacted.
INSERT INTO auth.users (id) VALUES
  ('67676767-0000-4000-8000-000000000001'),  -- ada
  ('67676767-0000-4000-8000-000000000002'),  -- bob
  ('67676767-0000-4000-8000-000000000003');  -- kai, on another server
INSERT INTO servers (id, name, livekit_url) VALUES
  ('67670000-0000-4000-8000-000000000001', 'Open 067', 'ws://open067.test:7880'),
  ('67670000-0000-4000-8000-000000000002', 'Other 067', 'ws://other067.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES
  ('67676767-0000-4000-8000-000000000001', '67670000-0000-4000-8000-000000000001',
   'ada', 'Ada', 'pk-ada', 'sid-ada-067', 'chat-ada', false),
  ('67676767-0000-4000-8000-000000000002', '67670000-0000-4000-8000-000000000001',
   'bob', 'Bob', 'pk-bob', 'sid-bob-067', 'chat-bob', false),
  ('67676767-0000-4000-8000-000000000003', '67670000-0000-4000-8000-000000000002',
   'kai', 'Kai', 'pk-kai', 'sid-kai-067', 'chat-kai', false);
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('67670000-0000-4000-8000-0000000000c1', '67670000-0000-4000-8000-000000000001', 'r-text', 'text', false);
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = '67670000-0000-4000-8000-000000000001';
SELECT pg_temp.as_member('67676767-0000-4000-8000-000000000002');
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (96701, '67670000-0000-4000-8000-0000000000c1', 'sealed-bob', 'n', 's', 1),
  (96702, '67670000-0000-4000-8000-0000000000c1', 'sealed-bob-2', 'n', 's', 1);
INSERT INTO dm_messages (id, recipient_id, ciphertext, nonce, signature, key_version) VALUES
  (96703, '67676767-0000-4000-8000-000000000001', 'dm-bob-to-ada', 'n', 's', 1);
RESET ROLE;

DO $$
BEGIN
  IF NOT has_function_privilege('authenticated', 'public.toggle_reaction(read_scope,bigint,text)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.toggle_reaction(read_scope,bigint,text)', 'EXECUTE')
     OR has_function_privilege('authenticated', 'app.cap_reaction_kinds()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: toggle_reaction is not a member''s alone';
  END IF;
  RAISE NOTICE 'ok  toggle_reaction is for members (067)';
END $$;

SELECT pg_temp.as_member('67676767-0000-4000-8000-000000000001');
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_got JSONB;
BEGIN
  v_got := toggle_reaction('channel', 96701, '👍');
  IF v_got IS DISTINCT FROM jsonb_build_object('reacted', true, 'counts',
       jsonb_build_array(jsonb_build_object('emoji', '👍', 'count', 1, 'mine', true)))
     OR v_got->'counts' IS DISTINCT FROM (SELECT reaction_counts(m) FROM messages m WHERE m.id = 96701) THEN
    RAISE EXCEPTION 'FAIL: putting a reaction on answered %', v_got;
  END IF;
  v_got := toggle_reaction('channel', 96701, '👍');
  IF v_got IS DISTINCT FROM '{"reacted": false, "counts": []}'::jsonb
     OR EXISTS (SELECT 1 FROM message_reactions WHERE message_id = 96701) THEN
    RAISE EXCEPTION 'FAIL: taking a reaction off answered %', v_got;
  END IF;
  v_got := toggle_reaction('dm', 96703, '🎉');
  IF v_got IS DISTINCT FROM jsonb_build_object('reacted', true, 'counts',
       jsonb_build_array(jsonb_build_object('emoji', '🎉', 'count', 1, 'mine', true))) THEN
    RAISE EXCEPTION 'FAIL: a DM reaction answered %', v_got;
  END IF;
  -- Left on, for the time-out below.
  PERFORM toggle_reaction('channel', 96701, '👀');
  RAISE NOTICE 'ok  toggle_reaction puts a reaction on and takes it off, and answers the counts (067)';
END $$;

-- Timed out, ada may add nothing but can still take hers off: the delete is
-- asked first, so it never meets the insert policy.
RESET ROLE;
UPDATE users SET timed_out_until = now() + interval '1 hour'
 WHERE id = '67676767-0000-4000-8000-000000000001';
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_got JSONB;
BEGIN
  v_got := toggle_reaction('channel', 96701, '👀');
  IF (v_got->>'reacted')::BOOLEAN OR v_got->'counts' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a timed-out member taking her reaction off got %', v_got;
  END IF;
  v_got := toggle_reaction('dm', 96703, '🎉');
  IF (v_got->>'reacted')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: a timed-out member taking a DM reaction off got %', v_got;
  END IF;
  BEGIN
    PERFORM toggle_reaction('channel', 96701, '🔥');
    RAISE EXCEPTION 'FAIL: a timed-out member put a reaction on';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a timed-out member can take a reaction off but not put one on (067)';
END $$;
RESET ROLE;
UPDATE users SET timed_out_until = NULL
 WHERE id = '67676767-0000-4000-8000-000000000001';

-- Another server's member reaches nothing.
SELECT pg_temp.as_member('67676767-0000-4000-8000-000000000003');
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM toggle_reaction('channel', 96701, '👍');
    RAISE EXCEPTION 'FAIL: another server''s member reacted in r-text';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM toggle_reaction('dm', 96703, '👍');
    RAISE EXCEPTION 'FAIL: an outsider reacted to a DM';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  toggle_reaction reaches only what the caller may react to (067)';
END $$;
RESET ROLE;

-- Twenty different emoji on 96702, then a twenty-first is refused, whoever
-- writes it and however; one already there may still be added to.
INSERT INTO message_reactions (message_id, user_id, emoji)
SELECT 96702, '67676767-0000-4000-8000-000000000002', 'e' || g FROM generate_series(1, 20) g;
SELECT pg_temp.as_member('67676767-0000-4000-8000-000000000001');
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_got JSONB;
BEGIN
  BEGIN
    PERFORM toggle_reaction('channel', 96702, 'e21');
    RAISE EXCEPTION 'FAIL: a twenty-first emoji went on';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'too_many_reactions' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO message_reactions (message_id, user_id, emoji)
    VALUES (96702, '67676767-0000-4000-8000-000000000001', 'e22');
    RAISE EXCEPTION 'FAIL: a twenty-first emoji went on as a row';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'too_many_reactions' THEN RAISE; END IF;
  END;
  v_got := toggle_reaction('channel', 96702, 'e7');
  IF NOT (v_got->>'reacted')::BOOLEAN OR jsonb_array_length(v_got->'counts') <> 20 THEN
    RAISE EXCEPTION 'FAIL: adding to an emoji already there answered %', v_got;
  END IF;
  RAISE NOTICE 'ok  a message holds at most twenty different emoji (067)';
END $$;
RESET ROLE;

-- The rings, read off a stand-in for `realtime.send`.
DO $$
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';
  PERFORM pg_temp.as_member('67676767-0000-4000-8000-000000000001');
  SET LOCAL ROLE authenticated;
  PERFORM toggle_reaction('channel', 96701, '🎯');
  PERFORM toggle_reaction('dm', 96703, '🎯');
  RESET ROLE;
  IF NOT EXISTS (SELECT 1 FROM pg_temp.said
                  WHERE topic = 'server:67670000-0000-4000-8000-000000000001'
                    AND event = 'reaction'
                    AND payload = jsonb_build_object('message_id', 96701,
                          'channel_id', '67670000-0000-4000-8000-0000000000c1',
                          'user_id', '67676767-0000-4000-8000-000000000001')) THEN
    RAISE EXCEPTION 'FAIL: a reaction''s ring did not say who reacted';
  END IF;
  IF (SELECT count(*) FROM pg_temp.said
       WHERE event = 'dm_reaction'
         AND topic IN ('user:67676767-0000-4000-8000-000000000001',
                       'user:67676767-0000-4000-8000-000000000002')
         AND payload = jsonb_build_object('message_id', 96703,
               'user_id', '67676767-0000-4000-8000-000000000001')) <> 2 THEN
    RAISE EXCEPTION 'FAIL: a DM reaction''s ring did not reach both, naming who';
  END IF;
  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  a reaction''s ring names who reacted (067)';
END $$;

-- ── 068: moving a role is one statement ─────────────────────
-- `swap_role_positions` swaps two roles or neither, under `roles_update`,
-- and the member list hears it once.
INSERT INTO auth.users (id) VALUES
  ('68686868-0000-4000-8000-000000000001'),  -- ada, an admin
  ('68686868-0000-4000-8000-000000000002');  -- bob, nobody
INSERT INTO servers (id, name, livekit_url) VALUES
  ('68680000-0000-4000-8000-000000000001', 'Ladder 068', 'ws://ladder068.test:7880'),
  ('68680000-0000-4000-8000-000000000002', 'Other 068', 'ws://other068.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, chat_public_key)
VALUES
  ('68686868-0000-4000-8000-000000000001', '68680000-0000-4000-8000-000000000001',
   'ada', 'Ada', 'pk-ada', 'sid-ada-068', 'chat-ada'),
  ('68686868-0000-4000-8000-000000000002', '68680000-0000-4000-8000-000000000001',
   'bob', 'Bob', 'pk-bob', 'sid-bob-068', 'chat-bob');
INSERT INTO member_roles (user_id, role_id)
SELECT '68686868-0000-4000-8000-000000000001', r.id FROM roles r
 WHERE r.server_id = '68680000-0000-4000-8000-000000000001' AND r.name = 'Admin';
INSERT INTO roles (id, server_id, name, position) VALUES
  ('68680000-0000-4000-8000-0000000000a1', '68680000-0000-4000-8000-000000000001', 'Low', 100),
  ('68680000-0000-4000-8000-0000000000a2', '68680000-0000-4000-8000-000000000001', 'High', 150),
  ('68680000-0000-4000-8000-0000000000b1', '68680000-0000-4000-8000-000000000002', 'Away', 120);
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = '68680000-0000-4000-8000-000000000001';

DO $$
BEGIN
  IF NOT has_function_privilege('authenticated', 'public.swap_role_positions(uuid,uuid)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.swap_role_positions(uuid,uuid)', 'EXECUTE')
     OR has_function_privilege('authenticated', 'app.ring_role_drawing()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: swap_role_positions is not a member''s alone';
  END IF;
  RAISE NOTICE 'ok  swap_role_positions is for members (068)';
END $$;

DO $$
DECLARE
  v_low  UUID := '68680000-0000-4000-8000-0000000000a1';
  v_high UUID := '68680000-0000-4000-8000-0000000000a2';
  v_srv  UUID := '68680000-0000-4000-8000-000000000001';
  v_mod  UUID;
  v_adm  UUID;
  v_ev   UUID;
  v_was  INTEGER[];
  v_n    INTEGER;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  SELECT id INTO v_mod FROM roles WHERE server_id = v_srv AND name = 'Moderator';
  SELECT id INTO v_adm FROM roles WHERE server_id = v_srv AND name = 'Admin';
  SELECT id INTO v_ev FROM roles WHERE server_id = v_srv AND is_everyone;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';

  -- Ada swaps two roles below her own: both move, and the list hears once.
  PERFORM pg_temp.as_member('68686868-0000-4000-8000-000000000001');
  SET LOCAL ROLE authenticated;
  PERFORM swap_role_positions(v_low, v_high);
  RESET ROLE;
  IF (SELECT "position" FROM roles WHERE id = v_low) <> 150
     OR (SELECT "position" FROM roles WHERE id = v_high) <> 100 THEN
    RAISE EXCEPTION 'FAIL: a swap left Low at % and High at %',
      (SELECT "position" FROM roles WHERE id = v_low),
      (SELECT "position" FROM roles WHERE id = v_high);
  END IF;
  SELECT count(*) INTO v_n FROM pg_temp.said
   WHERE event = 'members' AND topic = 'server:' || v_srv;
  IF v_n <> 1 OR EXISTS (SELECT 1 FROM pg_temp.said WHERE event <> 'members') THEN
    RAISE EXCEPTION 'FAIL: a swap rang members % times', v_n;
  END IF;

  -- Neither moves when one may not: her own rank, @everyone, another
  -- server's role, the same role twice, or somebody who manages none.
  SELECT array_agg("position" ORDER BY id) INTO v_was FROM roles
   WHERE server_id IN (v_srv, '68680000-0000-4000-8000-000000000002');
  SET LOCAL ROLE authenticated;
  BEGIN
    -- Moderator would land on her own rung, which `roles_update` refuses.
    PERFORM swap_role_positions(v_mod, v_adm);
    RAISE EXCEPTION 'FAIL: a role swapped with the admin''s own';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM swap_role_positions(v_low, v_ev);
    RAISE EXCEPTION 'FAIL: a role swapped with @everyone';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_swapped' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM swap_role_positions(v_low, '68680000-0000-4000-8000-0000000000b1');
    RAISE EXCEPTION 'FAIL: a role swapped with another server''s';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_swapped' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM swap_role_positions(v_low, v_low);
    RAISE EXCEPTION 'FAIL: a role swapped with itself';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_swapped' THEN RAISE; END IF;
  END;
  RESET ROLE;
  PERFORM pg_temp.as_member('68686868-0000-4000-8000-000000000002');
  SET LOCAL ROLE authenticated;
  BEGIN
    PERFORM swap_role_positions(v_low, v_high);
    RAISE EXCEPTION 'FAIL: a member with no roles swapped two';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_swapped' THEN RAISE; END IF;
  END;
  RESET ROLE;
  IF (SELECT array_agg("position" ORDER BY id) FROM roles
       WHERE server_id IN (v_srv, '68680000-0000-4000-8000-000000000002'))
     IS DISTINCT FROM v_was THEN
    RAISE EXCEPTION 'FAIL: a refused swap moved a role';
  END IF;

  -- Two renamed in one statement: the list hears once, as for one.
  DELETE FROM pg_temp.said;
  UPDATE roles SET name = name || '!' WHERE id IN (v_low, v_high);
  SELECT count(*) INTO v_n FROM pg_temp.said WHERE event = 'members';
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: two roles renamed in one statement rang members % times', v_n;
  END IF;
  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  swap_role_positions swaps two roles or neither, and rings once (068)';
END $$;

-- ── 069: a ring about roles says so ─────────────────────────
-- Every `members` ring a role makes carries `roles: true`, which the DM list
-- lets go; a member's own row rings without it.
DO $$
DECLARE
  v_srv  UUID := '68680000-0000-4000-8000-000000000001';
  v_ada  UUID := '68686868-0000-4000-8000-000000000001';
  v_bob  UUID := '68686868-0000-4000-8000-000000000002';
  v_low  UUID := '68680000-0000-4000-8000-0000000000a1';
  v_new  UUID;
  v_ring JSONB;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  IF has_function_privilege('authenticated', 'app.roles_ring(uuid[])', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: app.roles_ring is reachable';
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';

  -- Renamed: no one named, about roles.
  UPDATE roles SET name = 'Low 069' WHERE id = v_low;
  SELECT payload INTO v_ring FROM pg_temp.said WHERE event = 'members';
  IF v_ring IS DISTINCT FROM '{"roles": true}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a role renamed rang %', v_ring;
  END IF;

  -- Made: the same.
  DELETE FROM pg_temp.said;
  INSERT INTO roles (server_id, name, position) VALUES (v_srv, 'New 069', 60)
  RETURNING id INTO v_new;
  SELECT payload INTO v_ring FROM pg_temp.said WHERE event = 'members';
  IF v_ring IS DISTINCT FROM '{"roles": true}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a role made rang %', v_ring;
  END IF;

  -- Given to Bob: Bob named, about roles.
  DELETE FROM pg_temp.said;
  INSERT INTO member_roles (user_id, role_id) VALUES (v_bob, v_new);
  SELECT payload INTO v_ring FROM pg_temp.said WHERE event = 'members';
  IF v_ring IS DISTINCT FROM jsonb_build_object('ids', jsonb_build_array(v_bob), 'roles', true) THEN
    RAISE EXCEPTION 'FAIL: a role given rang %', v_ring;
  END IF;

  -- Its bits, held by Bob: the same.
  DELETE FROM pg_temp.said;
  UPDATE roles SET permissions = app.perm('CREATE_INVITE') WHERE id = v_new;
  SELECT payload INTO v_ring FROM pg_temp.said WHERE event = 'members';
  IF v_ring IS DISTINCT FROM jsonb_build_object('ids', jsonb_build_array(v_bob), 'roles', true) THEN
    RAISE EXCEPTION 'FAIL: a held role''s bits rang %', v_ring;
  END IF;

  -- Ada renamed herself: her row, not a role.
  DELETE FROM pg_temp.said;
  UPDATE users SET display_name = 'Ada 069' WHERE id = v_ada;
  SELECT payload INTO v_ring FROM pg_temp.said WHERE event = 'members';
  IF v_ring IS DISTINCT FROM jsonb_build_object('ids', jsonb_build_array(v_ada)) THEN
    RAISE EXCEPTION 'FAIL: a member renamed rang %', v_ring;
  END IF;
  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  a ring about roles says so, and a member''s own does not (069)';
END $$;

-- ── 070: what a ban or a stranger can still reach ───────────
-- A banned bot reads nothing and hears nothing; a banned member edits no DM;
-- the avatars bucket is its members'.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('70707070-0000-4000-8000-000000000001'),  -- ada
  ('70707070-0000-4000-8000-000000000002'),  -- bob
  ('70707070-0000-4000-8000-0000000000b0'),  -- a bot
  ('70707070-0000-4000-8000-000000000003'),  -- cy, on another server
  ('70707070-0000-4000-8000-0000000000ff');  -- a stranger, signed in, no member
INSERT INTO servers (id, name, livekit_url) VALUES
  ('70700000-0000-4000-8000-000000000001', 'Reach 070', 'ws://reach070.test:7880'),
  ('70700000-0000-4000-8000-000000000002', 'Other 070', 'ws://other070.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES
  ('70707070-0000-4000-8000-000000000001', '70700000-0000-4000-8000-000000000001',
   'ada', 'Ada', 'pk-ada', 'sid-ada-070', 'chat-ada', false),
  ('70707070-0000-4000-8000-000000000002', '70700000-0000-4000-8000-000000000001',
   'bob', 'Bob', 'pk-bob', 'sid-bob-070', 'chat-bob', false),
  ('70707070-0000-4000-8000-0000000000b0', '70700000-0000-4000-8000-000000000001',
   'bot', 'Bot', 'pk-bot', 'sid-bot-070', 'chat-bot', true),
  ('70707070-0000-4000-8000-000000000003', '70700000-0000-4000-8000-000000000002',
   'cy', 'Cy', 'pk-cy', 'sid-cy-070', 'chat-cy', false);
SELECT app.sync_permission_cache(id) FROM users
 WHERE id::text LIKE '70707070-%';
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('70701111-0000-4000-8000-000000000001', '70700000-0000-4000-8000-000000000001', 'general', 'text');
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
VALUES ('70701111-0000-4000-8000-000000000001',
        '70707070-0000-4000-8000-0000000000b0',
        '70707070-0000-4000-8000-000000000001', 1);
INSERT INTO channel_keyring
  (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
VALUES ('70701111-0000-4000-8000-000000000001', 1,
        '70707070-0000-4000-8000-0000000000b0',
        '70707070-0000-4000-8000-000000000001', 'eph', 'ct', 'n');
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"70707070-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
INSERT INTO messages (channel_id, ciphertext, nonce, signature, key_version)
VALUES ('70701111-0000-4000-8000-000000000001', 'said-070', 'n', 's', 1);
INSERT INTO dm_messages (id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES (70701, '70707070-0000-4000-8000-000000000002', 'dm-070', 'n', 's', 1);
INSERT INTO storage.objects (bucket_id, name, owner) VALUES
  ('avatars', '70707070-0000-4000-8000-000000000001/a.img', '70707070-0000-4000-8000-000000000001'),
  ('avatars', '70707070-0000-4000-8000-000000000003/c.img', '70707070-0000-4000-8000-000000000003');

-- The bot, in: reads the channel and its key.
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('70707070-0000-4000-8000-0000000000b0');
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'said-070')
     OR NOT EXISTS (SELECT 1 FROM channel_keyring
                     WHERE channel_id = '70701111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a granted bot cannot read its channel (070 setup)';
  END IF;
END $$;

-- Banned: nothing, and not told.
RESET ROLE;
UPDATE users SET is_banned = true WHERE id = '70707070-0000-4000-8000-0000000000b0';
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM messages WHERE ciphertext = 'said-070') THEN
    RAISE EXCEPTION 'FAIL: a banned bot reads its channel';
  END IF;
  IF EXISTS (SELECT 1 FROM channel_keyring
              WHERE channel_id = '70701111-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a banned bot reads its channel''s keys';
  END IF;
  RAISE NOTICE 'ok  a banned bot reads nothing (070)';
END $$;
RESET ROLE;
DO $$
DECLARE
  v_n INTEGER;
BEGIN
  IF app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';
  PERFORM app.announce_to_channel('70701111-0000-4000-8000-000000000001', 'message', '{}');
  SELECT count(*) INTO v_n FROM pg_temp.said
   WHERE topic = 'user:70707070-0000-4000-8000-0000000000b0';
  IF v_n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a banned bot is still told of its channel';
  END IF;
  UPDATE users SET is_banned = false WHERE id = '70707070-0000-4000-8000-0000000000b0';
  DELETE FROM pg_temp.said;
  PERFORM app.announce_to_channel('70701111-0000-4000-8000-000000000001', 'message', '{}');
  SELECT count(*) INTO v_n FROM pg_temp.said
   WHERE topic = 'user:70707070-0000-4000-8000-0000000000b0';
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: a bot let back in is told % times', v_n;
  END IF;
  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  a banned bot is not told, and is again once let back (070)';
END $$;

-- A banned member edits no DM they sent.
UPDATE users SET is_banned = true WHERE id = '70707070-0000-4000-8000-000000000001';
SET LOCAL ROLE authenticated;
SELECT pg_temp.as_member('70707070-0000-4000-8000-000000000001');
DO $$
DECLARE
  v_n INTEGER;
BEGIN
  UPDATE dm_messages SET ciphertext = 'rewritten' WHERE id = 70701;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 0 THEN
    RAISE EXCEPTION 'FAIL: a banned member rewrote a DM';
  END IF;
  RAISE NOTICE 'ok  a banned member edits no DM (070)';
END $$;
RESET ROLE;
UPDATE users SET is_banned = false WHERE id = '70707070-0000-4000-8000-000000000001';
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_n INTEGER;
BEGIN
  UPDATE dm_messages SET ciphertext = 'edited' WHERE id = 70701;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: a member cannot edit their own DM';
  END IF;
  RAISE NOTICE 'ok  a member still edits their own DM (070)';
END $$;

-- Avatars: a co-member's, not another server's, and nothing for a stranger.
SELECT pg_temp.as_member('70707070-0000-4000-8000-000000000002');
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM storage.objects
                  WHERE bucket_id = 'avatars' AND name LIKE '70707070-0000-4000-8000-000000000001/%') THEN
    RAISE EXCEPTION 'FAIL: a member cannot see a co-member''s avatar';
  END IF;
  IF EXISTS (SELECT 1 FROM storage.objects
              WHERE bucket_id = 'avatars' AND name LIKE '70707070-0000-4000-8000-000000000003/%') THEN
    RAISE EXCEPTION 'FAIL: a member sees another server''s avatar';
  END IF;
  RAISE NOTICE 'ok  avatars are read among members of one server (070)';
END $$;
SELECT pg_temp.as_member('70707070-0000-4000-8000-0000000000ff');
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM storage.objects WHERE bucket_id = 'avatars'
                AND name LIKE '70707070-%') THEN
    RAISE EXCEPTION 'FAIL: a stranger lists avatars';
  END IF;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('avatars', '70707070-0000-4000-8000-0000000000ff/x.img',
            '70707070-0000-4000-8000-0000000000ff');
    RAISE EXCEPTION 'FAIL: a stranger uploaded an avatar';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a stranger neither lists nor uploads avatars (070)';
END $$;
SELECT pg_temp.as_member('70707070-0000-4000-8000-000000000002');
DO $$
BEGIN
  INSERT INTO storage.objects (bucket_id, name, owner)
  VALUES ('avatars', '70707070-0000-4000-8000-000000000002/b.img',
          '70707070-0000-4000-8000-000000000002');
  RAISE NOTICE 'ok  a member still uploads their own avatar (070)';
END $$;
RESET ROLE;

-- ── 071: the policy helpers keep their plans ────────────────
-- A definer helper written in SQL is planned again in every statement that
-- asks it (Postgres 17); PL/pgSQL keeps the plan.
DO $$
DECLARE
  v_left TEXT;
BEGIN
  SELECT string_agg(p.proname, ', ') INTO v_left
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_language l ON l.oid = p.prolang
   WHERE n.nspname = 'app' AND l.lanname = 'sql' AND p.prosecdef
     AND p.provolatile = 's' AND NOT p.proretset;
  IF v_left IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: definer helpers still in SQL, planned every statement: %', v_left;
  END IF;
  RAISE NOTICE 'ok  no definer helper is planned again in every statement (071)';
END $$;

-- ── 072: a push ring starts from the phones ─────────────────
-- `app.channel_ring_tokens` must wake exactly the devices of the members
-- `app.channel_ring_targets` names, for every message here.
DO $$
DECLARE
  r     RECORD;
  v_n   INTEGER;
  v_bad INTEGER;
BEGIN
  IF has_function_privilege('authenticated', 'app.channel_ring_tokens(messages)', 'EXECUTE')
     OR has_function_privilege('authenticated', 'app.push_tokens(uuid,text[])', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: the push ring helpers are reachable';
  END IF;
  -- Most members hold one, some not; each put in under its owner
  -- (`device_tokens_stamp`).
  FOR r IN SELECT u.id FROM users u
            WHERE NOT EXISTS (SELECT 1 FROM device_tokens d WHERE d.user_id = u.id)
              AND hashtext(u.id::text) % 3 <> 0 LOOP
    PERFORM set_config('request.jwt.claims',
      json_build_object('sub', r.id, 'role', 'authenticated')::text, true);
    INSERT INTO device_tokens (token, user_id, platform)
    VALUES ('dt72-' || r.id, r.id, 'android');
  END LOOP;
  SELECT count(*), count(*) FILTER (WHERE
           COALESCE((SELECT array_agg(t ORDER BY t) FROM unnest(app.channel_ring_tokens(m)) t), '{}')
           IS DISTINCT FROM
           COALESCE((SELECT array_agg(d.token ORDER BY d.token) FROM device_tokens d
                      WHERE d.user_id = ANY (app.channel_ring_targets(m))), '{}'))
    INTO v_n, v_bad
    FROM messages m;
  IF v_n = 0 THEN
    RAISE EXCEPTION 'FAIL: the push comparison compared nothing';
  END IF;
  IF v_bad > 0 THEN
    RAISE EXCEPTION 'FAIL: % of % messages wake other devices than their targets hold', v_bad, v_n;
  END IF;
  DELETE FROM device_tokens WHERE token LIKE 'dt72-%';
  RAISE NOTICE 'ok  a push ring wakes the devices its targets hold, for all % messages (072)', v_n;
END $$;


-- ── 073: a sealed key costs one index, checked once ─────────
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                  WHERE conrelid = 'channel_keyring'::regclass AND contype = 'u'
                    AND pg_get_constraintdef(oid) = 'UNIQUE (channel_id, key_version, user_id)') THEN
    RAISE EXCEPTION 'FAIL: the keyring lost its key on channel, version and member';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_index i
               JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
              WHERE i.indrelid = 'channel_keyring'::regclass AND a.attname = 'id') THEN
    RAISE EXCEPTION 'FAIL: the keyring still keeps an index on id';
  END IF;
  RAISE NOTICE 'ok  the keyring is keyed by channel, version and member alone (073)';
END $$;

-- The check once a statement must refuse exactly what `app.channel_eligible`
-- and a bot's grant refuse, row by row: every channel here, against every
-- member of its server and one outsider, as the one sealed for and as the
-- sealer.
DO $$
DECLARE
  c       RECORD;
  u       RECORD;
  v_sealer UUID;
  v_got   TEXT;
  v_want  TEXT;
  v_n     INTEGER := 0;
  v_out   UUID;
BEGIN
  RESET ROLE;
  SELECT id INTO v_out FROM users ORDER BY id LIMIT 1;
  FOR c IN SELECT ch.id, ch.server_id FROM channels ch LOOP
    SELECT x.id INTO v_sealer FROM users x
     WHERE NOT x.is_bot AND app.channel_eligible(c.id, x.id)
     ORDER BY x.id LIMIT 1;
    CONTINUE WHEN v_sealer IS NULL;
    FOR u IN SELECT x.id, x.is_bot FROM users x
              WHERE x.server_id = c.server_id OR x.id = v_out LOOP
      -- Sealed for them.
      v_want := CASE
        WHEN u.is_bot AND NOT EXISTS (SELECT 1 FROM bot_channel_keys g
                                       WHERE g.channel_id = c.id AND g.bot_id = u.id)
          THEN 'bot_cannot_hold_channel_key'
        WHEN u.is_bot THEN 'written'
        WHEN app.channel_eligible(c.id, u.id) THEN 'written'
        ELSE 'not_a_channel_member' END;
      BEGIN
        INSERT INTO channel_keyring
          (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
        VALUES (c.id, 7073, u.id, v_sealer, 'eph', 'ct', 'n');
        RAISE EXCEPTION 'written';
      EXCEPTION WHEN raise_exception THEN v_got := SQLERRM;
      END;
      IF v_got IS DISTINCT FROM v_want THEN
        RAISE EXCEPTION 'FAIL: a key sealed for % in % was %, not %', u.id, c.id, v_got, v_want;
      END IF;
      -- Sealed by them.
      v_want := CASE WHEN app.channel_eligible(c.id, u.id) THEN 'written'
                     ELSE 'wrapper_not_a_channel_member' END;
      BEGIN
        INSERT INTO channel_keyring
          (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
        VALUES (c.id, 7073, v_sealer, u.id, 'eph', 'ct', 'n');
        RAISE EXCEPTION 'written';
      EXCEPTION WHEN raise_exception THEN v_got := SQLERRM;
      END;
      IF v_got IS DISTINCT FROM v_want THEN
        RAISE EXCEPTION 'FAIL: a key sealed by % in % was %, not %', u.id, c.id, v_got, v_want;
      END IF;
      v_n := v_n + 1;
    END LOOP;
  END LOOP;
  IF v_n < 50 THEN
    RAISE EXCEPTION 'FAIL: the keyring comparison compared only % pairs', v_n;
  END IF;
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  the keyring refuses what each row''s check refused, for % pairs (073)', v_n;
END $$;

-- One bad row refuses the batch; a grant counts from its version; a row an
-- upsert skips is not written, so not asked.
DO $$
DECLARE
  v_ch     UUID;
  v_sealer UUID;
  v_ok     UUID;
  v_bad    UUID;
  v_bot    UUID;
  v_from   INTEGER;
  v_got    TEXT;
BEGIN
  RESET ROLE;
  SELECT ch.id, s.id, m.id, o.id INTO v_ch, v_sealer, v_ok, v_bad
    FROM channels ch
    JOIN users s ON s.server_id = ch.server_id AND NOT s.is_bot
                AND app.channel_eligible(ch.id, s.id)
    JOIN users m ON m.server_id = ch.server_id AND NOT m.is_bot AND m.id <> s.id
                AND app.channel_eligible(ch.id, m.id)
    JOIN users o ON NOT o.is_bot AND NOT app.channel_eligible(ch.id, o.id)
   LIMIT 1;
  IF v_bad IS NULL THEN
    RAISE EXCEPTION 'FAIL: no channel here to try a mixed batch in';
  END IF;
  BEGIN
    INSERT INTO channel_keyring
      (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES (v_ch, 7074, v_sealer, v_sealer, 'e', 'c', 'n'),
           (v_ch, 7074, v_ok,     v_sealer, 'e', 'c', 'n'),
           (v_ch, 7074, v_bad,    v_sealer, 'e', 'c', 'n');
    RAISE EXCEPTION 'FAIL: a batch with an outsider in it was written';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_channel_member' THEN RAISE; END IF;
  END;
  IF EXISTS (SELECT 1 FROM channel_keyring WHERE channel_id = v_ch AND key_version = 7074) THEN
    RAISE EXCEPTION 'FAIL: part of a refused batch stayed';
  END IF;

  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES (v_ch, 7074, v_ok, v_sealer, 'e', 'c', 'n');
  -- The same row again, skipped, beside a new one: written, the duplicate kept.
  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES (v_ch, 7074, v_ok, v_sealer, 'e2', 'c2', 'n2'),
         (v_ch, 7074, v_sealer, v_sealer, 'e', 'c', 'n')
  ON CONFLICT (channel_id, key_version, user_id) DO NOTHING;
  IF (SELECT count(*) FROM channel_keyring WHERE channel_id = v_ch AND key_version = 7074) <> 2
     OR (SELECT ciphertext FROM channel_keyring
          WHERE channel_id = v_ch AND key_version = 7074 AND user_id = v_ok) <> 'c' THEN
    RAISE EXCEPTION 'FAIL: an upsert beside an existing row did not keep it and add the new';
  END IF;

  -- A bot with a grant: from its version on, not before.
  SELECT g.bot_id, g.from_key_version, g.channel_id INTO v_bot, v_from, v_ch
    FROM bot_channel_keys g JOIN users b ON b.id = g.bot_id
   WHERE g.from_key_version > 1 LIMIT 1;
  IF v_bot IS NULL THEN
    SELECT g.bot_id, g.channel_id INTO v_bot, v_ch FROM bot_channel_keys g LIMIT 1;
    IF v_bot IS NULL THEN
      RAISE EXCEPTION 'FAIL: no bot grant here to try';
    END IF;
    UPDATE bot_channel_keys SET from_key_version = 7080
     WHERE bot_id = v_bot AND channel_id = v_ch;
    v_from := 7080;
  END IF;
  SELECT x.id INTO v_sealer FROM users x
   WHERE NOT x.is_bot AND app.channel_eligible(v_ch, x.id) ORDER BY x.id LIMIT 1;
  BEGIN
    INSERT INTO channel_keyring
      (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
    VALUES (v_ch, v_from - 1, v_bot, v_sealer, 'e', 'c', 'n');
    RAISE EXCEPTION 'FAIL: a bot was sealed a version from before its grant';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'bot_key_version_before_grant' THEN RAISE; END IF;
  END;
  INSERT INTO channel_keyring
    (channel_id, key_version, user_id, wrapped_by, ephemeral_public_key, ciphertext, nonce)
  VALUES (v_ch, v_from + 7000, v_bot, v_sealer, 'e', 'c', 'n');
  DELETE FROM channel_keyring WHERE key_version IN (7074, v_from + 7000);
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  one bad row refuses its batch; a bot''s grant counts from its version (073)';
END $$;


-- ── 074: a read that moves nothing writes nothing ───────────
-- A lock is a write too: `ON CONFLICT DO UPDATE` locks the row it meets even
-- when its guard updates nothing, and a locked row carries the locker in xmax.
DO $$
DECLARE
  v_me   UUID;
  v_chan UUID;
  v_cur  BIGINT;
  v_n    INTEGER;
  v_rows TID[];
BEGIN
  RESET ROLE;
  SELECT u.id, m.channel_id INTO v_me, v_chan
    FROM messages m
    JOIN users u ON NOT u.is_bot AND u.id <> m.sender_id
                AND app.channel_eligible(m.channel_id, u.id)
   ORDER BY m.id DESC LIMIT 1;
  IF v_chan IS NULL THEN
    RAISE EXCEPTION 'FAIL: no member here with a channel to read';
  END IF;
  DELETE FROM read_state WHERE user_id = v_me;
  EXECUTE 'SET LOCAL ROLE authenticated';
  PERFORM pg_temp.as_member(v_me::TEXT);

  v_cur := mark_read('channel', v_chan);
  IF v_cur IS NULL OR v_cur <= 0 THEN
    RAISE EXCEPTION 'FAIL: mark_read did not move a new cursor (%)', v_cur;
  END IF;
  IF mark_read('channel', v_chan) <> v_cur OR mark_read('channel', v_chan, 1) <> v_cur THEN
    RAISE EXCEPTION 'FAIL: mark_read with nowhere to go answered another cursor';
  END IF;
  PERFORM mark_all_read();
  RESET ROLE;
  SELECT array_agg(ctid ORDER BY ctid) INTO v_rows FROM read_state WHERE user_id = v_me;
  EXECUTE 'SET LOCAL ROLE authenticated';
  PERFORM mark_all_read();

  RESET ROLE;
  IF v_rows IS DISTINCT FROM
     (SELECT array_agg(ctid ORDER BY ctid) FROM read_state WHERE user_id = v_me) THEN
    RAISE EXCEPTION 'FAIL: mark all as read rewrote cursors already in place';
  END IF;
  SELECT count(*) INTO v_n FROM read_state WHERE user_id = v_me AND xmax <> '0';
  IF v_n > 0 THEN
    RAISE EXCEPTION 'FAIL: % cursors already in place were locked by a read', v_n;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM read_state WHERE user_id = v_me AND scope = 'channel'
                    AND scope_id = v_chan AND last_read_id = v_cur) THEN
    RAISE EXCEPTION 'FAIL: the cursor moved';
  END IF;
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  a read with nowhere to move locks nothing (074)';
END $$;

-- Where the caller sees nothing of a channel, its newest is not looked for:
-- under their row security that search read the whole table to find nothing.
DO $$
DECLARE
  v_me   UUID;
  v_chan UUID;
  v_bot  UUID;
  v_n    INTEGER;
BEGIN
  RESET ROLE;
  SELECT u.id, c.id INTO v_me, v_chan
    FROM channels c
    JOIN users u ON u.server_id = c.server_id AND NOT u.is_bot AND NOT u.is_banned
   WHERE c.is_private AND NOT app.channel_eligible(c.id, u.id)
     AND EXISTS (SELECT 1 FROM messages m WHERE m.channel_id = c.id)
   LIMIT 1;
  SELECT u.id INTO v_bot FROM users u WHERE u.is_bot AND NOT u.is_banned LIMIT 1;
  IF v_chan IS NULL OR v_bot IS NULL THEN
    RAISE EXCEPTION 'FAIL: no private channel with an outsider, or no bot, to try';
  END IF;
  DELETE FROM read_state WHERE user_id IN (v_me, v_bot);
  EXECUTE 'SET LOCAL ROLE authenticated';

  PERFORM pg_temp.as_member(v_me::TEXT);
  IF mark_read('channel', v_chan) <> 0 THEN
    RAISE EXCEPTION 'FAIL: an outsider''s cursor in a private channel was put past 0';
  END IF;

  PERFORM pg_temp.as_member(v_bot::TEXT);
  PERFORM mark_all_read();
  RESET ROLE;
  SELECT count(*) INTO v_n FROM read_state WHERE user_id = v_bot AND scope = 'channel';
  IF v_n > 0 THEN
    RAISE EXCEPTION 'FAIL: mark all as read kept % channel cursors for a bot', v_n;
  END IF;
  EXECUTE 'SET LOCAL ROLE authenticated';
  RAISE NOTICE 'ok  no newest is looked for where the caller sees none (074)';
END $$;

-- ============================================================
-- 075. The @ menu gathers its matches before sorting them
-- ============================================================
-- Echo again (sections 36 and 37). e5 becomes "Abrams", e2 "Gabriel" and the
-- bot e4 "Cabral": "abr" starts one name and sits inside the other two. A
-- prefix match comes first and only once; what a name merely contains is
-- offered from the third letter, in the room only to those in it.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;
UPDATE users SET display_name = 'Abrams'  WHERE id = '50505050-eeee-4eee-8eee-000000000005';
UPDATE users SET display_name = 'Gabriel' WHERE id = '50505050-eeee-4eee-8eee-000000000002';
UPDATE users SET display_name = 'Cabral'  WHERE id = '50505050-eeee-4eee-8eee-000000000004';

DO $$
DECLARE
  room    CONSTANT UUID := 'ee501111-0000-4000-8000-000000000002';
  general CONSTANT UUID := 'ee501111-0000-4000-8000-000000000001';
BEGIN
  PERFORM pg_temp.as50(1);
  EXECUTE 'SET LOCAL ROLE authenticated';
  IF pg_temp.sm52('abr', general, NULL, false) <> ARRAY['e5', 'e4', 'e2']
     OR pg_temp.sm52('abr', NULL, false, false) <> ARRAY['e5', 'e2'] THEN
    RAISE EXCEPTION 'FAIL: "abr" offered %, not the prefix then the rest',
      pg_temp.sm52('abr', general, NULL, false);
  END IF;
  -- Two letters: prefixes only.
  IF pg_temp.sm52('ab', general, NULL, false) <> ARRAY['e5']
     OR pg_temp.sm52('ga', general, NULL, false) <> ARRAY['e2']
     OR pg_temp.sm52('br', general, NULL, false) <> '{}'::TEXT[] THEN
    RAISE EXCEPTION 'FAIL: two letters looked inside names: %',
      pg_temp.sm52('ab', general, NULL, false);
  END IF;
  -- In the room, e2 is not offered either way.
  IF pg_temp.sm52('abr', room, NULL, false) <> ARRAY['e5', 'e4']
     OR pg_temp.sm52('gab', room, NULL, false) <> '{}'::TEXT[] THEN
    RAISE EXCEPTION 'FAIL: "abr" in the room offered %',
      pg_temp.sm52('abr', room, NULL, false);
  END IF;
  -- A page the prefixes fill stops there.
  IF (SELECT array_agg(s.username ORDER BY s.ordinality)
        FROM search_members('abr', general, NULL, false, 1) WITH ORDINALITY s)
     <> ARRAY['e5'] THEN
    RAISE EXCEPTION 'FAIL: a page of one was not the prefix match';
  END IF;
  EXECUTE 'RESET ROLE';
  PERFORM set_config('request.jwt.claims', '', true);
  IF has_function_privilege('anon',
       'search_members(text, uuid, boolean, boolean, integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: search_members is open to anon';
  END IF;
  RAISE NOTICE 'ok  the @ menu gathers its matches first; inside names from three letters (075)';
END $$;

-- ============================================================
-- 076. A server's member count is kept, not counted
-- ============================================================
-- By now the suite has joined, banned, let back, kicked, left and deleted
-- members on several servers. The kept counts must be what counting gives,
-- before and after another round of each, and `member_counts` must read
-- them for the whole server and still count a private channel.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;
CREATE FUNCTION pg_temp.tally_off() RETURNS BIGINT LANGUAGE sql AS $$
  SELECT count(*) FROM (
    SELECT u.server_id,
           count(*) FILTER (WHERE NOT u.is_bot) AS people,
           count(*) FILTER (WHERE u.is_bot)     AS bots
      FROM users u WHERE NOT u.is_banned GROUP BY u.server_id) n
  FULL JOIN server_member_counts k USING (server_id)
 WHERE COALESCE(n.people, 0) <> COALESCE(k.people, 0)
    OR COALESCE(n.bots, 0)   <> COALESCE(k.bots, 0)
$$;

DO $$
DECLARE
  s   CONSTANT UUID := 'cccc0000-0000-4000-8000-000000007601';
  a   CONSTANT UUID := '76767676-0000-4000-8000-000000000001';
  b   CONSTANT UUID := '76767676-0000-4000-8000-000000000002';
  bot CONSTANT UUID := '76767676-0000-4000-8000-000000000003';
  v   JSONB;
BEGIN
  IF pg_temp.tally_off() <> 0 THEN
    RAISE EXCEPTION 'FAIL: % servers'' kept counts differ from a count', pg_temp.tally_off();
  END IF;

  INSERT INTO servers (id, name, livekit_url) VALUES (s, 'Tally', 'ws://lan.test:7880');
  INSERT INTO auth.users (id) VALUES (a), (b), (bot);
  INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, is_bot)
  VALUES (a,   s, 't76a', 'A', 'pk-76a', 'sid-76a', false),
         (b,   s, 't76b', 'B', 'pk-76b', 'sid-76b', false),
         (bot, s, 't76bot', 'Bot', 'pk-76bot', 'sid-76bot', true);
  IF (SELECT people || '/' || bots FROM server_member_counts WHERE server_id = s) <> '2/1' THEN
    RAISE EXCEPTION 'FAIL: three arrivals kept as %',
      (SELECT people || '/' || bots FROM server_member_counts WHERE server_id = s);
  END IF;
  UPDATE users SET is_banned = true WHERE id = b;
  UPDATE users SET is_banned = true WHERE id = b;        -- again: no move
  UPDATE users SET display_name = 'Bee' WHERE id = b;   -- not counted
  IF (SELECT people FROM server_member_counts WHERE server_id = s) <> 1 THEN
    RAISE EXCEPTION 'FAIL: a ban was not taken off the count';
  END IF;
  UPDATE users SET is_banned = false WHERE id = b;
  DELETE FROM users WHERE id = bot;
  IF (SELECT people || '/' || bots FROM server_member_counts WHERE server_id = s) <> '2/0' THEN
    RAISE EXCEPTION 'FAIL: a return and a bot removed kept as %',
      (SELECT people || '/' || bots FROM server_member_counts WHERE server_id = s);
  END IF;
  IF pg_temp.tally_off() <> 0 THEN
    RAISE EXCEPTION 'FAIL: the kept counts drifted';
  END IF;

  -- `member_counts` reads the kept number for the whole server and a public
  -- channel, and counts a private one. Skewed here to tell the two apart.
  UPDATE server_member_counts SET people = people + 1000
   WHERE server_id = 'ee500000-0000-4000-8000-000000000001';
  PERFORM pg_temp.as50(1);
  EXECUTE 'SET LOCAL ROLE authenticated';
  v := member_counts();
  IF (v ->> 'people')::int < 1000
     OR (member_counts('ee501111-0000-4000-8000-000000000001') ->> 'people')::int < 1000
     OR (member_counts('ee501111-0000-4000-8000-000000000002') ->> 'people')::int >= 1000 THEN
    RAISE EXCEPTION 'FAIL: member_counts did not read the kept count: % / %', v,
      member_counts('ee501111-0000-4000-8000-000000000002');
  END IF;
  BEGIN
    PERFORM 1 FROM server_member_counts;
    RAISE EXCEPTION 'FAIL: a member can read server_member_counts';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  EXECUTE 'RESET ROLE';
  PERFORM set_config('request.jwt.claims', '', true);
  UPDATE server_member_counts SET people = people - 1000
   WHERE server_id = 'ee500000-0000-4000-8000-000000000001';

  -- A server deleted takes its count with it.
  DELETE FROM servers WHERE id = s;
  IF EXISTS (SELECT 1 FROM server_member_counts WHERE server_id = s)
     OR pg_temp.tally_off() <> 0 THEN
    RAISE EXCEPTION 'FAIL: a deleted server left its count behind';
  END IF;
  RAISE NOTICE 'ok  a server''s member count is kept by its members'' changes (076)';
END $$;

-- ── 077: sealed keys are stored by a database call ─────────
-- `store_channel_keys` keeps `post_channel_keys`' rules and refusals, and
-- `store_key_work` stores a pass with one answer a job.
RESET ROLE;
DO $$
DECLARE
  s  UUID := '77770000-0000-4000-8000-000000000001';
  s2 UUID := '77770000-0000-4000-8000-000000000002';
BEGIN
  INSERT INTO servers (id, name, livekit_url) VALUES
    (s, 'Keyed', 'ws://lan.test:7880'), (s2, 'Other', 'ws://lan.test:7880');
  INSERT INTO auth.users (id) VALUES
    ('77777777-0000-4000-8000-000000000001'), ('77777777-0000-4000-8000-000000000002'),
    ('77777777-0000-4000-8000-000000000003'), ('77777777-0000-4000-8000-000000000004'),
    ('77777777-0000-4000-8000-000000000005'), ('77777777-0000-4000-8000-000000000006'),
    ('77777777-0000-4000-8000-0000000000b1'), ('77777777-0000-4000-8000-0000000000b2'),
    ('77777777-0000-4000-8000-000000000009');
  INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                     chat_public_key, is_bot, is_banned)
  VALUES
    ('77777777-0000-4000-8000-000000000001', s, 'k77ann', 'Ann', 'pk-a', 'sid-77a', 'c-a', false, false),
    ('77777777-0000-4000-8000-000000000002', s, 'k77ben', 'Ben', 'pk-b', 'sid-77b', 'c-b', false, false),
    ('77777777-0000-4000-8000-000000000003', s, 'k77cy',  'Cy',  'pk-c', 'sid-77c', 'c-c', false, false),
    ('77777777-0000-4000-8000-000000000004', s, 'k77dee', 'Dee', 'pk-d', 'sid-77d', 'c-d', false, true),
    ('77777777-0000-4000-8000-000000000005', s, 'k77eve', 'Eve', 'pk-e', 'sid-77e', 'c-e', false, false),
    ('77777777-0000-4000-8000-000000000006', s, 'k77fay', 'Fay', 'pk-f', 'sid-77f', 'c-f', false, false),
    ('77777777-0000-4000-8000-0000000000b1', s, 'k77bot', 'Bot', 'pk-x', 'sid-77x', 'c-x', true, false),
    ('77777777-0000-4000-8000-0000000000b2', s, 'k77bit', 'Bit', 'pk-y', 'sid-77y', 'c-y', true, false),
    ('77777777-0000-4000-8000-000000000009', s2, 'k77oz', 'Oz', 'pk-o', 'sid-77o', 'c-o', false, false);
  INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
    ('77770000-0000-4000-8000-0000000000c1', s,  'k77-text', 'text', false),
    ('77770000-0000-4000-8000-0000000000c2', s,  'k77-room', 'text', true),
    ('77770000-0000-4000-8000-0000000000c3', s2, 'k77-away', 'text', false);
  INSERT INTO channel_members (channel_id, user_id) VALUES
    ('77770000-0000-4000-8000-0000000000c2', '77777777-0000-4000-8000-000000000001'),
    ('77770000-0000-4000-8000-0000000000c2', '77777777-0000-4000-8000-000000000002');
  INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version)
  VALUES ('77770000-0000-4000-8000-0000000000c1', '77777777-0000-4000-8000-0000000000b1',
          '77777777-0000-4000-8000-000000000001', 2);
END $$;

-- An entry sealed for [p_user], with [p_ct] as its ciphertext.
CREATE FUNCTION pg_temp.e77(p_user TEXT, p_ct TEXT DEFAULT 'ct') RETURNS JSONB
  LANGUAGE sql AS $$
  SELECT jsonb_build_object('user_id', '77777777-0000-4000-8000-' || p_user,
                            'ephemeral_public_key', 'epk', 'ciphertext', p_ct, 'nonce', 'n')
$$;

-- `store_channel_keys` as [p_as]: its answer, or the code it refused with.
CREATE FUNCTION pg_temp.sk77(p_as TEXT, p_channel TEXT, p_version INTEGER,
                             p_entries JSONB, p_mint BOOLEAN, p_link JSONB DEFAULT NULL)
  RETURNS JSONB LANGUAGE plpgsql AS $$
DECLARE v JSONB;
BEGIN
  PERFORM set_config('request.jwt.claims', json_build_object(
    'sub', '77777777-0000-4000-8000-' || p_as, 'role', 'authenticated')::TEXT, true);
  EXECUTE 'SET LOCAL ROLE authenticated';
  BEGIN
    v := store_channel_keys(('77770000-0000-4000-8000-0000000000' || p_channel)::uuid,
                            p_version, p_entries, p_mint, p_link);
  EXCEPTION WHEN OTHERS THEN
    v := to_jsonb(CASE WHEN SQLSTATE = 'P0001' THEN SQLERRM ELSE SQLSTATE END);
  END;
  EXECUTE 'RESET ROLE';
  PERFORM set_config('request.jwt.claims', '', true);
  RETURN v;
END $$;

-- The same for `store_key_work`.
CREATE FUNCTION pg_temp.kw77(p_as TEXT, p_jobs JSONB) RETURNS JSONB
  LANGUAGE plpgsql AS $$
DECLARE v JSONB;
BEGIN
  PERFORM set_config('request.jwt.claims', json_build_object(
    'sub', '77777777-0000-4000-8000-' || p_as, 'role', 'authenticated')::TEXT, true);
  EXECUTE 'SET LOCAL ROLE authenticated';
  BEGIN
    v := store_key_work(p_jobs);
  EXCEPTION WHEN OTHERS THEN
    v := to_jsonb(CASE WHEN SQLSTATE = 'P0001' THEN SQLERRM ELSE SQLSTATE END);
  END;
  EXECUTE 'RESET ROLE';
  PERFORM set_config('request.jwt.claims', '', true);
  RETURN v;
END $$;

DO $$
DECLARE
  v JSONB;
  c1 UUID := '77770000-0000-4000-8000-0000000000c1';
  c2 UUID := '77770000-0000-4000-8000-0000000000c2';
  ann UUID := '77777777-0000-4000-8000-000000000001';
  big JSONB;
BEGIN
  IF has_function_privilege('anon',
       'public.store_channel_keys(uuid, integer, jsonb, boolean, jsonb)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.store_key_work(jsonb)', 'EXECUTE')
     OR NOT has_function_privilege('authenticated', 'public.store_key_work(jsonb)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: the key writes are not members-only';
  END IF;

  -- A first version, sealed by Ann to three. What an entry says of its sealer
  -- is not read: the row says the caller.
  v := pg_temp.sk77('000000000001', 'c1', 1, jsonb_build_array(
         pg_temp.e77('000000000001', 'ct-ann') || '{"wrapped_by":"77777777-0000-4000-8000-000000000003"}',
         pg_temp.e77('000000000002', 'ct-ann'), pg_temp.e77('000000000003', 'ct-ann')), true);
  IF v <> jsonb_build_object('channel_id', c1, 'key_version', 1,
                             'entries_stored', 3, 'link_stored', false)
     OR (SELECT count(*) FROM channel_keyring
          WHERE channel_id = c1 AND key_version = 1 AND wrapped_by = ann) <> 3 THEN
    RAISE EXCEPTION 'FAIL: a first version was stored as %', v;
  END IF;

  -- Minting it again, or skipping one, is the race lost.
  IF pg_temp.sk77('000000000002', 'c1', 1, jsonb_build_array(pg_temp.e77('000000000005')), true)
       <> '"keyring_conflict"'
     OR pg_temp.sk77('000000000001', 'c1', 3, jsonb_build_array(pg_temp.e77('000000000005')), true)
       <> '"keyring_conflict"'
     OR pg_temp.sk77('000000000001', 'c1', 2, jsonb_build_array(pg_temp.e77('000000000005')), false)
       <> '"keyring_conflict"' THEN
    RAISE EXCEPTION 'FAIL: a version minted twice, skipped, or healed before it exists was taken';
  END IF;

  -- Cy heals Eve, and Ben, whom Ann sealed already: Ben's row stays Ann's.
  v := pg_temp.sk77('000000000003', 'c1', 1, jsonb_build_array(
         pg_temp.e77('000000000005', 'ct-cy'), pg_temp.e77('000000000002', 'ct-cy')), false);
  IF v ->> 'entries_stored' <> '2'
     OR (SELECT ciphertext FROM channel_keyring WHERE channel_id = c1 AND key_version = 1
            AND user_id = '77777777-0000-4000-8000-000000000002') <> 'ct-ann'
     OR (SELECT ciphertext FROM channel_keyring WHERE channel_id = c1 AND key_version = 1
            AND user_id = '77777777-0000-4000-8000-000000000005') <> 'ct-cy' THEN
    RAISE EXCEPTION 'FAIL: a heal did not fill only the gap: %', v;
  END IF;

  -- Fay holds nothing, so seals nothing; Dee is banned; Oz is not here.
  IF pg_temp.sk77('000000000006', 'c1', 1, jsonb_build_array(pg_temp.e77('000000000006')), false)
       <> '"permission_denied"'
     OR pg_temp.sk77('000000000004', 'c1', 1, jsonb_build_array(pg_temp.e77('000000000006')), false)
       <> '"user_banned"'
     OR pg_temp.sk77('000000000009', 'c1', 1, jsonb_build_array(pg_temp.e77('000000000006')), false)
       <> '"channel_not_found"' THEN
    RAISE EXCEPTION 'FAIL: a heal from somebody without the key, banned, or elsewhere was taken';
  END IF;

  -- Sealed for: somebody on another server, a banned member, a bot with no
  -- grant, a granted bot before its version.
  IF pg_temp.sk77('000000000001', 'c1', 1, jsonb_build_array(pg_temp.e77('000000000009')), false)
       <> '"user_not_found"'
     OR pg_temp.sk77('000000000001', 'c1', 1, jsonb_build_array(pg_temp.e77('000000000004')), false)
       <> '"not_a_channel_member"'
     OR pg_temp.sk77('000000000001', 'c1', 1, jsonb_build_array(pg_temp.e77('0000000000b2')), false)
       <> '"permission_denied"'
     OR pg_temp.sk77('000000000001', 'c1', 1, jsonb_build_array(pg_temp.e77('0000000000b1')), false)
       <> '"permission_denied"' THEN
    RAISE EXCEPTION 'FAIL: a key was sealed for somebody who may not hold it';
  END IF;

  -- Malformed batches.
  big := (SELECT jsonb_agg(pg_temp.e77('000000000002')) FROM generate_series(1, 501));
  IF pg_temp.sk77('000000000001', 'c1', 0, jsonb_build_array(pg_temp.e77('000000000002')), false)
       <> '"envelope_invalid"'
     OR pg_temp.sk77('000000000001', 'c1', 1, '[]', false) <> '"missing_fields"'
     OR pg_temp.sk77('000000000001', 'c1', 1, big, false) <> '"missing_fields"'
     OR pg_temp.sk77('000000000001', 'c1', 1, '[{"user_id":"nope","ciphertext":"c","nonce":"n","ephemeral_public_key":"e"}]', false)
       <> '"envelope_invalid"'
     OR pg_temp.sk77('000000000001', 'c1', 1,
          jsonb_build_array(pg_temp.e77('000000000002', repeat('x', 16385))), false)
       <> '"envelope_invalid"'
     OR pg_temp.sk77('000000000001', 'c1', 1,
          jsonb_build_array(pg_temp.e77('000000000002') - 'nonce'), false)
       <> '"envelope_invalid"' THEN
    RAISE EXCEPTION 'FAIL: a malformed batch was taken';
  END IF;

  -- A private room: Cy, outside it, is told it is not there, before anything
  -- about its versions.
  IF pg_temp.sk77('000000000001', 'c2', 1, jsonb_build_array(
         pg_temp.e77('000000000001'), pg_temp.e77('000000000002')), true) ->> 'entries_stored' <> '2'
     OR pg_temp.sk77('000000000003', 'c2', 9, jsonb_build_array(pg_temp.e77('000000000003')), true)
       <> '"channel_not_found"'
     OR pg_temp.sk77('000000000001', 'c2', 1, jsonb_build_array(pg_temp.e77('000000000003')), false)
       <> '"not_a_channel_member"'
     OR pg_temp.sk77('000000000001', 'c3', 1, jsonb_build_array(pg_temp.e77('000000000009')), true)
       <> '"channel_not_found"' THEN
    RAISE EXCEPTION 'FAIL: a private room or another server''s channel was written to';
  END IF;

  -- A rotation to the granted bot's version: no link across its grant. The
  -- next one links.
  v := pg_temp.sk77('000000000001', 'c1', 2, jsonb_build_array(
         pg_temp.e77('000000000001'), pg_temp.e77('0000000000b1')), true,
         '{"ciphertext":"lnk","nonce":"n"}');
  IF v ->> 'entries_stored' <> '2' OR (v ->> 'link_stored')::boolean THEN
    RAISE EXCEPTION 'FAIL: a rotation at a bot''s grant was answered %', v;
  END IF;
  v := pg_temp.sk77('000000000001', 'c1', 3, jsonb_build_array(pg_temp.e77('000000000001')), true,
         '{"ciphertext":"lnk","nonce":"n"}');
  IF NOT (v ->> 'link_stored')::boolean
     OR NOT EXISTS (SELECT 1 FROM app.channel_key_links
                     WHERE channel_id = c1 AND key_version = 3 AND sealed_by = ann) THEN
    RAISE EXCEPTION 'FAIL: a rotation''s link was not stored: %', v;
  END IF;
  -- Ben held version 1, not 2: he cannot mint 3's successor.
  IF pg_temp.sk77('000000000002', 'c1', 4, jsonb_build_array(pg_temp.e77('000000000002')), true)
       <> '"permission_denied"' THEN
    RAISE EXCEPTION 'FAIL: a rotation from somebody without the version before was taken';
  END IF;
  -- An app older than 012 says neither: one past is a mint.
  IF pg_temp.sk77('000000000001', 'c1', 4, jsonb_build_array(pg_temp.e77('000000000001')), NULL)
       ->> 'key_version' <> '4' THEN
    RAISE EXCEPTION 'FAIL: a batch that does not say what it is was refused';
  END IF;
  RAISE NOTICE 'ok  store_channel_keys keeps post_channel_keys'' rules (077)';

  -- A pass: each job on its own, answered in the order sent.
  v := pg_temp.kw77('000000000001', jsonb_build_array(
    jsonb_build_object('channel_id', c2, 'key_version', 2, 'mint', true,
                       'entries', jsonb_build_array(pg_temp.e77('000000000001'))),
    jsonb_build_object('channel_id', c1, 'key_version', 4, 'mint', true,
                       'entries', jsonb_build_array(pg_temp.e77('000000000002'))),
    jsonb_build_object('channel_id', '77770000-0000-4000-8000-0000000000c3',
                       'key_version', 1, 'mint', true,
                       'entries', jsonb_build_array(pg_temp.e77('000000000009'))),
    jsonb_build_object('key_version', 1, 'mint', false, 'entries', '[]'::jsonb),
    jsonb_build_object('channel_id', c1, 'key_version', 4, 'mint', false,
                       'entries', jsonb_build_array(pg_temp.e77('000000000002')))));
  IF jsonb_array_length(v -> 'results') <> 5
     OR v #>> '{results,0,success}' <> 'true' OR v #>> '{results,0,channel_id}' <> c2::text
     OR v #>> '{results,1,code}' <> 'keyring_conflict'
     OR v #>> '{results,2,code}' <> 'channel_not_found'
     OR v #>> '{results,3,code}' <> 'missing_fields'
     OR v #>> '{results,4,success}' <> 'true'
     OR NOT EXISTS (SELECT 1 FROM channel_keyring WHERE channel_id = c2 AND key_version = 2)
     OR NOT EXISTS (SELECT 1 FROM channel_keyring WHERE channel_id = c1 AND key_version = 4
                       AND user_id = '77777777-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: a pass was answered %', v;
  END IF;

  -- Refused whole: a banned caller, nothing to do, more than a pass holds.
  IF pg_temp.kw77('000000000004', jsonb_build_array(jsonb_build_object('channel_id', c1)))
       <> '"user_banned"'
     OR pg_temp.kw77('000000000001', '[]') <> '"missing_fields"'
     OR pg_temp.kw77('000000000001', jsonb_build_array(
          jsonb_build_object('channel_id', c1, 'key_version', 4, 'mint', false, 'entries', big)))
       <> '"missing_fields"' THEN
    RAISE EXCEPTION 'FAIL: a pass that should have been refused whole was not';
  END IF;
  RAISE NOTICE 'ok  store_key_work stores a pass, one answer a job (077)';
END $$;

-- ── 080: four small calls answer for themselves ─────────────
-- A summon says whether it is new and whether the bot is owed a key;
-- `my_channel_key` names who hears a voice channel; push and the listing
-- token are admin calls.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('80808080-0000-4000-8000-000000000001'),
  ('80808080-0000-4000-8000-000000000002'),
  ('80808080-0000-4000-8000-000000000003'),
  ('80808080-0000-4000-8000-000000000004');
INSERT INTO servers (id, name, livekit_url) VALUES
  ('80800000-0000-4000-8000-000000000001', 'Small', 'ws://lan.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot, is_banned, is_server_admin)
VALUES
  ('80808080-0000-4000-8000-000000000001', '80800000-0000-4000-8000-000000000001',
   'ada80', 'Ada', 'pk-ada80', 'sid-ada80', 'chat-ada80', false, false, true),
  ('80808080-0000-4000-8000-000000000002', '80800000-0000-4000-8000-000000000001',
   'ben80', 'Ben', 'pk-ben80', 'sid-ben80', 'chat-ben80', false, false, false),
  ('80808080-0000-4000-8000-000000000003', '80800000-0000-4000-8000-000000000001',
   'tune80', 'Tune', 'pk-tune80', 'sid-tune80', 'chat-tune80', true, false, false),
  ('80808080-0000-4000-8000-000000000004', '80800000-0000-4000-8000-000000000001',
   'ear80', 'Ear', 'pk-ear80', 'sid-ear80', 'chat-ear80', true, false, false);
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('80800000-0000-4000-8000-0000000000c1', '80800000-0000-4000-8000-000000000001', 's-voice', 'voice', false),
  ('80800000-0000-4000-8000-0000000000c2', '80800000-0000-4000-8000-000000000001', 's-text', 'text', false);
INSERT INTO channel_keyring (channel_id, key_version, user_id, wrapped_by,
                             ephemeral_public_key, ciphertext, nonce)
VALUES
  ('80800000-0000-4000-8000-0000000000c1', 2, '80808080-0000-4000-8000-000000000001',
   '80808080-0000-4000-8000-000000000001', 'epk', 'ct', 'n'),
  ('80800000-0000-4000-8000-0000000000c2', 1, '80808080-0000-4000-8000-000000000001',
   '80808080-0000-4000-8000-000000000001', 'epk', 'ct', 'n');
INSERT INTO bot_voice_grants (channel_id, bot_id) VALUES
  ('80800000-0000-4000-8000-0000000000c1', '80808080-0000-4000-8000-000000000004');

DO $$
BEGIN
  IF has_function_privilege('anon', 'public.push_status()', 'EXECUTE')
     OR has_function_privilege('anon', 'public.set_push_config(text,uuid,text)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.clear_push_config()', 'EXECUTE')
     OR has_function_privilege('anon', 'public.my_listing_token()', 'EXECUTE')
     OR has_function_privilege('authenticated', 'app.admin_caller_server()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: an admin call is reachable by someone it was not granted to';
  END IF;
  RAISE NOTICE 'ok  the admin calls are granted to members only (080)';
END $$;

-- Ada, an admin.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"80808080-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  c1 CONSTANT UUID := '80800000-0000-4000-8000-0000000000c1';
  tune CONSTANT UUID := '80808080-0000-4000-8000-000000000003';
  v JSONB;
BEGIN
  v := summon_bot_to_voice(tune, c1);
  IF v->>'reason' <> 'ok' OR v->>'new' <> 'true' OR v->>'needs_key' <> 'true' THEN
    RAISE EXCEPTION 'FAIL: a first summon answered %', v;
  END IF;
  v := summon_bot_to_voice(tune, c1);
  IF v->>'new' <> 'false' OR v->>'needs_key' <> 'true' THEN
    RAISE EXCEPTION 'FAIL: a repeat summon of an unkeyed bot answered %', v;
  END IF;
  RAISE NOTICE 'ok  a summon says it is new, and that the bot is owed a key (080)';
END $$;

RESET ROLE;
INSERT INTO bot_voice_keys (channel_id, bot_id, key_version, is_channel_key, wrapped_by,
                            ephemeral_public_key, ciphertext, nonce)
VALUES ('80800000-0000-4000-8000-0000000000c1', '80808080-0000-4000-8000-000000000003',
        2, false, '80808080-0000-4000-8000-000000000001', 'epk', 'ct-tune', 'n');
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v JSONB := summon_bot_to_voice('80808080-0000-4000-8000-000000000003',
                                 '80800000-0000-4000-8000-0000000000c1');
BEGIN
  IF v->>'new' <> 'false' OR v->>'needs_key' <> 'false' THEN
    RAISE EXCEPTION 'FAIL: a repeat summon of a keyed bot answered %', v;
  END IF;
  RAISE NOTICE 'ok  a repeat summon of a keyed bot asks nobody to seal (080)';
END $$;

DO $$
DECLARE
  v JSONB := my_channel_key('80800000-0000-4000-8000-0000000000c1');
BEGIN
  IF v->'listening_bots' <> jsonb_build_array('80808080-0000-4000-8000-000000000004') THEN
    RAISE EXCEPTION 'FAIL: my_channel_key named the listeners as %', v->'listening_bots';
  END IF;
  IF my_channel_key('80800000-0000-4000-8000-0000000000c2') ? 'listening_bots' THEN
    RAISE EXCEPTION 'FAIL: a text channel answered listeners';
  END IF;
  RAISE NOTICE 'ok  my_channel_key names who hears a voice channel (080)';
END $$;

-- Push and the listing token, as the admin.
DO $$
DECLARE
  v JSONB;
BEGIN
  v := push_status();
  IF v->>'enabled' <> 'false' OR v->'relay_id' <> 'null'::jsonb THEN
    RAISE EXCEPTION 'FAIL: push_status with nothing set answered %', v;
  END IF;
  BEGIN
    PERFORM set_push_config('http://relay.test/forward',
                            '80800000-0000-4000-8000-0000000000aa', 'secret-secret-secret');
    RAISE EXCEPTION 'FAIL: push was pointed at a plain http relay';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'missing_fields' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM set_push_config('https://relay.test/forward',
                            '80800000-0000-4000-8000-0000000000aa', 'short');
    RAISE EXCEPTION 'FAIL: push took a short secret';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'missing_fields' THEN RAISE; END IF;
  END;
  v := set_push_config('https://relay.test/forward',
                       '80800000-0000-4000-8000-0000000000aa', 'secret-secret-secret');
  v := set_push_config('https://relay.test/forward',
                       '80800000-0000-4000-8000-0000000000ab', 'secret-secret-again');
  v := push_status();
  IF v->>'enabled' <> 'true' OR v->>'relay_id' <> '80800000-0000-4000-8000-0000000000ab'
     OR v ? 'secret' THEN
    RAISE EXCEPTION 'FAIL: push_status after a set answered %', v;
  END IF;
  v := clear_push_config();
  IF v->>'enabled' <> 'false' OR v->>'relay_id' <> '80800000-0000-4000-8000-0000000000ab'
     OR (push_status()->>'enabled')::boolean THEN
    RAISE EXCEPTION 'FAIL: clear_push_config answered %', v;
  END IF;

  v := my_listing_token();
  IF length(v->>'token') <> 64 OR v->>'server_id' <> '80800000-0000-4000-8000-000000000001'
     OR (v->>'expires_at')::timestamptz <= now() THEN
    RAISE EXCEPTION 'FAIL: my_listing_token answered %', v - 'token';
  END IF;
  PERFORM set_config('test.token80', v->>'token', true);
  RAISE NOTICE 'ok  an admin reads, sets and clears push, and takes a listing token (080)';
END $$;

RESET ROLE;
DO $$
DECLARE
  v_token TEXT := current_setting('test.token80');
BEGIN
  -- pgcrypto is in `extensions` on a stack and in `public` here.
  PERFORM set_config('search_path', 'public, extensions', true);
  IF NOT EXISTS (SELECT 1 FROM listing_tokens
                  WHERE token_hash = encode(digest(v_token, 'sha256'), 'hex')
                    AND server_id = '80800000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: the listing token''s digest was not stored';
  END IF;
  IF EXISTS (SELECT 1 FROM listing_tokens WHERE token_hash = v_token) THEN
    RAISE EXCEPTION 'FAIL: the listing token was stored as it is';
  END IF;
  RAISE NOTICE 'ok  only the listing token''s digest is kept (080)';
END $$;

-- Ben, a member: refused every admin call.
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"80808080-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$
DECLARE
  v_call TEXT;
BEGIN
  FOREACH v_call IN ARRAY ARRAY[
    'SELECT push_status()',
    'SELECT set_push_config(''https://relay.test/x'', ''80800000-0000-4000-8000-0000000000ac'', ''secret-secret-secret'')',
    'SELECT clear_push_config()',
    'SELECT my_listing_token()'] LOOP
    BEGIN
      EXECUTE v_call;
      RAISE EXCEPTION 'FAIL: a member ran %', v_call;
    EXCEPTION WHEN raise_exception THEN
      IF SQLERRM <> 'permission_denied' THEN RAISE; END IF;
    END;
  END LOOP;
  RAISE NOTICE 'ok  a member is refused push and the listing token (080)';
END $$;
RESET ROLE;

-- ── 081: the last per-row policies ask once ─────────────────
-- Each policy is written as an InitPlan or a set test, and who sees what is
-- unchanged: a private channel's rows are seen by its members only.
RESET ROLE;
DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN SELECT tablename, policyname, qual FROM pg_policies
            WHERE schemaname = 'public'
              AND policyname IN ('soundboard_select', 'livekit_nodes_read',
                                 'invites_select_admin', 'invites_select_own',
                                 'webhooks_select', 'voice_rooms_read',
                                 'bot_voice_grants_select', 'bot_voice_summons_select',
                                 'bot_channel_keys_select', 'channel_overrides_select') LOOP
    IF r.qual LIKE '%can_see_channel%'
       OR replace(r.qual, 'SELECT app.server_id()', '') LIKE '%app.server_id()%'
       OR replace(r.qual, 'SELECT auth.uid()', '') LIKE '%auth.uid()%' THEN
      RAISE EXCEPTION 'FAIL: % still asks per row: %', r.policyname, r.qual;
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'idx_users_server') THEN
    RAISE EXCEPTION 'FAIL: idx_users_server is still there';
  END IF;
  RAISE NOTICE 'ok  the per-row policies ask once, and idx_users_server is gone (081)';
END $$;

INSERT INTO auth.users (id) VALUES
  ('81818181-0000-4000-8000-000000000001'),
  ('81818181-0000-4000-8000-000000000002'),
  ('81818181-0000-4000-8000-000000000003');
INSERT INTO servers (id, name, livekit_url) VALUES
  ('81810000-0000-4000-8000-000000000001', 'Once', 'ws://lan.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES
  ('81818181-0000-4000-8000-000000000001', '81810000-0000-4000-8000-000000000001',
   'ada81', 'Ada', 'pk-ada81', 'sid-ada81', 'chat-ada81', false),
  ('81818181-0000-4000-8000-000000000002', '81810000-0000-4000-8000-000000000001',
   'ben81', 'Ben', 'pk-ben81', 'sid-ben81', 'chat-ben81', false),
  ('81818181-0000-4000-8000-000000000003', '81810000-0000-4000-8000-000000000001',
   'ear81', 'Ear', 'pk-ear81', 'sid-ear81', 'chat-ear81', true);
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('81810000-0000-4000-8000-0000000000c1', '81810000-0000-4000-8000-000000000001', 'open', 'voice', false),
  ('81810000-0000-4000-8000-0000000000c2', '81810000-0000-4000-8000-000000000001', 'shut', 'voice', true);
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('81810000-0000-4000-8000-0000000000c2', '81818181-0000-4000-8000-000000000001');
INSERT INTO bot_voice_grants (channel_id, bot_id) VALUES
  ('81810000-0000-4000-8000-0000000000c1', '81818181-0000-4000-8000-000000000003'),
  ('81810000-0000-4000-8000-0000000000c2', '81818181-0000-4000-8000-000000000003');

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"81818181-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
DO $$ BEGIN
  IF (SELECT count(*) FROM bot_voice_grants
       WHERE bot_id = '81818181-0000-4000-8000-000000000003') <> 2 THEN
    RAISE EXCEPTION 'FAIL: a private channel''s member lost sight of its grant';
  END IF;
END $$;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"81818181-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$ BEGIN
  IF (SELECT array_agg(channel_id) FROM bot_voice_grants
       WHERE bot_id = '81818181-0000-4000-8000-000000000003')
     IS DISTINCT FROM ARRAY['81810000-0000-4000-8000-0000000000c1']::uuid[] THEN
    RAISE EXCEPTION 'FAIL: someone outside a private channel sees its grant';
  END IF;
  RAISE NOTICE 'ok  a private channel''s rows are still its members'' alone (081)';
END $$;
RESET ROLE;

-- ── 082: a DM call's questions in one call ──────────────────
-- `dm_call_join_facts` refuses in `get_dm_call_token`'s order, claims the
-- region the caller measured, names its key, writes the claim only when it
-- moves, and a watch claims nothing.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('82828282-0000-4000-8000-000000000001'),  -- ann, calling
  ('82828282-0000-4000-8000-000000000002'),  -- cal, called
  ('82828282-0000-4000-8000-000000000003'),  -- kim, on neither end
  ('82828282-0000-4000-8000-000000000004');  -- bea, banned
INSERT INTO servers (id, name, livekit_url) VALUES
  ('82820000-0000-4000-8000-000000000001', 'Ring', 'ws://ring.test:7880');
INSERT INTO server_secrets VALUES
  ('82820000-0000-4000-8000-000000000001', 'key-ring', 'secret-ring');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_banned)
VALUES
  ('82828282-0000-4000-8000-000000000001', '82820000-0000-4000-8000-000000000001',
   'ann82', 'Ann', 'pk-ann82', 'sid-ann82', 'chat-ann82', false),
  ('82828282-0000-4000-8000-000000000002', '82820000-0000-4000-8000-000000000001',
   'cal82', 'Cal', 'pk-cal82', 'sid-cal82', 'chat-cal82', false),
  ('82828282-0000-4000-8000-000000000003', '82820000-0000-4000-8000-000000000001',
   'kim82', 'Kim', 'pk-kim82', 'sid-kim82', 'chat-kim82', false),
  ('82828282-0000-4000-8000-000000000004', '82820000-0000-4000-8000-000000000001',
   'bea82', 'Bea', 'pk-bea82', 'sid-bea82', 'chat-bea82', true);
INSERT INTO dm_calls (id, caller_id, callee_id) VALUES
  ('82820000-0000-4000-8000-0000000000d1', '82828282-0000-4000-8000-000000000001',
   '82828282-0000-4000-8000-000000000002');
INSERT INTO dm_calls (id, caller_id, callee_id, answered_at, ended_at, outcome) VALUES
  ('82820000-0000-4000-8000-0000000000d2', '82828282-0000-4000-8000-000000000003',
   '82828282-0000-4000-8000-000000000001', now(), now(), 'completed');
INSERT INTO livekit_nodes (id, server_id, label, url) VALUES
  ('82820000-0000-4000-8000-0000000000f1', '82820000-0000-4000-8000-000000000001',
   'Far 082', 'ws://far082.test:7880');
INSERT INTO livekit_node_secrets (node_id, livekit_api_key, livekit_secret_key)
VALUES ('82820000-0000-4000-8000-0000000000f1', 'key-far82', 'secret-far82');

DO $$
DECLARE
  v_ann  UUID := '82828282-0000-4000-8000-000000000001';
  v_cal  UUID := '82828282-0000-4000-8000-000000000002';
  v_kim  UUID := '82828282-0000-4000-8000-000000000003';
  v_bea  UUID := '82828282-0000-4000-8000-000000000004';
  v_call UUID := '82820000-0000-4000-8000-0000000000d1';
  v_far  UUID := '82820000-0000-4000-8000-0000000000f1';
  v_got  JSONB;
  v_at   TID;
BEGIN
  IF has_function_privilege('authenticated', 'public.dm_call_join_facts(uuid,uuid,text,uuid)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.dm_call_join_facts(uuid,uuid,text,uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a member may read a DM call''s LiveKit keys';
  END IF;

  IF dm_call_join_facts(v_call, '82828282-0000-4000-8000-0000000000ff', 'voice')->>'reason' <> 'user_not_found'
     OR dm_call_join_facts(v_call, v_bea, 'voice')->>'reason' <> 'user_banned'
     OR dm_call_join_facts(v_call, v_kim, 'voice')->>'reason' <> 'call_not_found'
     OR dm_call_join_facts(v_call, v_cal, 'voice')->>'reason' <> 'call_not_found'
     OR dm_call_join_facts('82820000-0000-4000-8000-0000000000d2', v_ann, 'voice')->>'reason' <> 'call_not_found'
     OR dm_call_join_facts('82820000-0000-4000-8000-0000000000dd', v_ann, 'voice')->>'reason' <> 'call_not_found' THEN
    RAISE EXCEPTION 'FAIL: a DM call''s refusals are out of order';
  END IF;

  -- A watch before anybody is in claims nothing.
  v_got := dm_call_join_facts(v_call, v_ann, 'watch', v_far);
  IF v_got->>'reason' <> 'ok' OR (v_got->'node'->>'is_default')::boolean IS NOT TRUE
     OR (SELECT node_id FROM dm_calls WHERE id = v_call) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a watch claimed a DM call''s region: %', v_got - 'credentials';
  END IF;

  v_got := dm_call_join_facts(v_call, v_ann, 'voice', v_far);
  IF v_got->>'reason' <> 'ok' OR v_got->>'display_name' <> 'Ann'
     OR v_got->'node'->>'id' <> v_far::text OR v_got->'node'->>'api_key' <> 'key-far82'
     OR v_got->'credentials'->>'api_key' <> 'key-ring'
     OR (v_got->>'screen_share')::boolean IS NOT TRUE
     OR (SELECT node_id FROM dm_calls WHERE id = v_call) IS DISTINCT FROM v_far THEN
    RAISE EXCEPTION 'FAIL: the caller''s join is wrong: %', v_got - 'credentials';
  END IF;

  -- Answered: the callee goes where the call is, whatever they measured, and
  -- the row is not written again.
  UPDATE dm_calls SET answered_at = now() WHERE id = v_call;
  SELECT ctid INTO v_at FROM dm_calls WHERE id = v_call;
  v_got := dm_call_join_facts(v_call, v_cal, 'voice', NULL);
  IF v_got->>'reason' <> 'ok' OR v_got->'node'->>'id' <> v_far::text
     OR (SELECT ctid FROM dm_calls WHERE id = v_call) <> v_at THEN
    RAISE EXCEPTION 'FAIL: the callee''s join moved or rewrote the call: %', v_got - 'credentials';
  END IF;
  IF claim_dm_call_room(v_call, v_cal)->>'allowed' <> 'true'
     OR (SELECT ctid FROM dm_calls WHERE id = v_call) <> v_at THEN
    RAISE EXCEPTION 'FAIL: claim_dm_call_room rewrote a claim that did not move';
  END IF;

  -- Sharing takes SCREEN_SHARE, from the server's roles.
  UPDATE roles SET permissions = permissions & ~app.perm('SCREEN_SHARE')
   WHERE server_id = '82820000-0000-4000-8000-000000000001';
  IF dm_call_join_facts(v_call, v_cal, 'share')->>'reason' <> 'no_share'
     OR (dm_call_join_facts(v_call, v_cal, 'voice')->>'screen_share')::boolean THEN
    RAISE EXCEPTION 'FAIL: a member without SCREEN_SHARE may share in a DM call';
  END IF;
  UPDATE roles SET permissions = permissions & ~app.perm('CONNECT')
   WHERE server_id = '82820000-0000-4000-8000-000000000001';
  IF dm_call_join_facts(v_call, v_cal, 'voice')->>'reason' <> 'no_connect' THEN
    RAISE EXCEPTION 'FAIL: a member without CONNECT may join a DM call';
  END IF;
  RAISE NOTICE 'ok  a DM call''s join is one call, in the function''s order (082)';
END $$;

-- ── 083: a channel's poll counts come with it ───────────────
-- 066's o-text, as ada: her vote shows in the tallies `channel_open`
-- answers, which hold the poll and nothing else.
SELECT pg_temp.as_member('66666666-0000-4000-8000-000000000001');
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_got JSONB;
BEGIN
  PERFORM vote_poll(96603, ARRAY[1]::SMALLINT[]);
  v_got := channel_open('66660000-0000-4000-8000-0000000000c1', 51, 51) -> 'tallies';
  IF v_got IS DISTINCT FROM poll_tallies(ARRAY[96603::BIGINT])
     OR v_got -> '96603' -> 'mine' <> '[1]'::jsonb
     OR (SELECT count(*) FROM jsonb_object_keys(v_got)) <> 1 THEN
    RAISE EXCEPTION 'FAIL: channel_open''s tallies are %', v_got;
  END IF;
  IF channel_open('66660000-0000-4000-8000-0000000000c2', 51, 51) -> 'tallies' <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a channel with no polls answered tallies';
  END IF;
  RAISE NOTICE 'ok  channel_open answers its polls'' tallies (083)';
END $$;
RESET ROLE;

-- ── 084: a voice_bots ring is one read ──────────────────────
-- `voice_bots()` answers what the two views answer, under the same policies:
-- 081's open and shut channels, with Ear granted in both, a summon in the
-- shut one, and Ben outside it.
RESET ROLE;
INSERT INTO bot_voice_summons (channel_id, bot_id, summoned_by) VALUES
  ('81810000-0000-4000-8000-0000000000c2', '81818181-0000-4000-8000-000000000003',
   '81818181-0000-4000-8000-000000000001');
DO $$
BEGIN
  IF has_function_privilege('anon', 'public.voice_bots()', 'EXECUTE')
     OR NOT has_function_privilege('authenticated', 'public.voice_bots()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: voice_bots is not a member''s alone';
  END IF;
END $$;
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"81818181-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
DO $$
DECLARE
  v JSONB := voice_bots();
BEGIN
  IF jsonb_array_length(v->'listeners') <> 2 OR jsonb_array_length(v->'summons') <> 1
     OR v->'summons'->0->>'bot_name' <> 'Ear'
     OR v->'listeners' <> (SELECT jsonb_agg(jsonb_build_object('channel_id', channel_id,
                                   'bot_id', bot_id, 'bot_name', bot_name) ORDER BY bot_name)
                             FROM voice_listeners) THEN
    RAISE EXCEPTION 'FAIL: voice_bots answered a member %', v;
  END IF;
END $$;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"81818181-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$
DECLARE
  v JSONB := voice_bots();
BEGIN
  IF jsonb_array_length(v->'listeners') <> 1 OR v->'summons' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: voice_bots showed a private channel''s bots to an outsider: %', v;
  END IF;
  RAISE NOTICE 'ok  voice_bots answers both views, under their policies (084)';
END $$;
RESET ROLE;

-- ── 085: a kick's or a move's questions in one call ──────────
-- `voice_moderation_facts` refuses in `kick_user`'s and `move_user`'s order,
-- answers the regions with their keys (a region with none left out), and the
-- rooms the caller manages, a private one only to its own managers.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('85858585-0000-4000-8000-000000000001'),  -- ada, admin
  ('85858585-0000-4000-8000-000000000002'),  -- mo, moderator
  ('85858585-0000-4000-8000-000000000003'),  -- mel, member
  ('85858585-0000-4000-8000-000000000004'),  -- bea, banned
  ('85858585-0000-4000-8000-000000000005');  -- abe, another admin
INSERT INTO servers (id, name, livekit_url) VALUES
  ('85850000-0000-4000-8000-000000000001', 'Order', 'ws://order.test:7880');
INSERT INTO server_secrets VALUES
  ('85850000-0000-4000-8000-000000000001', 'key-order', 'secret-order');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_banned)
VALUES
  ('85858585-0000-4000-8000-000000000001', '85850000-0000-4000-8000-000000000001',
   'ada85', 'Ada', 'pk-ada85', 'sid-ada85', 'chat-ada85', false),
  ('85858585-0000-4000-8000-000000000002', '85850000-0000-4000-8000-000000000001',
   'mo85', 'Mo', 'pk-mo85', 'sid-mo85', 'chat-mo85', false),
  ('85858585-0000-4000-8000-000000000003', '85850000-0000-4000-8000-000000000001',
   'mel85', 'Mel', 'pk-mel85', 'sid-mel85', 'chat-mel85', false),
  ('85858585-0000-4000-8000-000000000004', '85850000-0000-4000-8000-000000000001',
   'bea85', 'Bea', 'pk-bea85', 'sid-bea85', 'chat-bea85', true),
  ('85858585-0000-4000-8000-000000000005', '85850000-0000-4000-8000-000000000001',
   'abe85', 'Abe', 'pk-abe85', 'sid-abe85', 'chat-abe85', false);
INSERT INTO member_roles (user_id, role_id)
SELECT u.id, r.id FROM users u JOIN roles r ON r.server_id = u.server_id
 WHERE u.server_id = '85850000-0000-4000-8000-000000000001'
   AND ((r.name = 'Admin' AND u.username IN ('ada85', 'abe85'))
     OR (r.name = 'Moderator' AND u.username = 'mo85'));
INSERT INTO channels (id, server_id, name, channel_type, is_private) VALUES
  ('85850000-0000-4000-8000-0000000000c1', '85850000-0000-4000-8000-000000000001',
   'open', 'voice', false),
  ('85850000-0000-4000-8000-0000000000c2', '85850000-0000-4000-8000-000000000001',
   'shut', 'voice', true),
  ('85850000-0000-4000-8000-0000000000c3', '85850000-0000-4000-8000-000000000001',
   'talk', 'text', false);
INSERT INTO livekit_nodes (id, server_id, label, url) VALUES
  ('85850000-0000-4000-8000-0000000000f1', '85850000-0000-4000-8000-000000000001',
   'Far 085', 'ws://far085.test:7880'),
  ('85850000-0000-4000-8000-0000000000f2', '85850000-0000-4000-8000-000000000001',
   'Bare 085', 'ws://bare085.test:7880');
INSERT INTO livekit_node_secrets (node_id, livekit_api_key, livekit_secret_key)
VALUES ('85850000-0000-4000-8000-0000000000f1', 'key-far85', 'secret-far85');

DO $$
DECLARE
  v_ada  UUID := '85858585-0000-4000-8000-000000000001';
  v_mo   UUID := '85858585-0000-4000-8000-000000000002';
  v_mel  UUID := '85858585-0000-4000-8000-000000000003';
  v_bea  UUID := '85858585-0000-4000-8000-000000000004';
  v_abe  UUID := '85858585-0000-4000-8000-000000000005';
  v_open UUID := '85850000-0000-4000-8000-0000000000c1';
  v_shut UUID := '85850000-0000-4000-8000-0000000000c2';
  v_talk UUID := '85850000-0000-4000-8000-0000000000c3';
  v_got  JSONB;
BEGIN
  IF has_function_privilege('authenticated', 'public.voice_moderation_facts(uuid,uuid,uuid)', 'EXECUTE')
     OR has_function_privilege('anon', 'public.voice_moderation_facts(uuid,uuid,uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a member may read a server''s LiveKit keys';
  END IF;

  IF voice_moderation_facts('85858585-0000-4000-8000-0000000000ff', v_mel)->>'reason' <> 'user_not_found'
     OR voice_moderation_facts(v_bea, v_mel)->>'reason' <> 'user_banned'
     OR voice_moderation_facts(v_mel, v_mo)->>'reason' <> 'not_allowed'
     OR voice_moderation_facts(v_mel, v_mo, v_open)->>'reason' <> 'not_allowed'
     OR voice_moderation_facts(v_ada, v_ada)->>'reason' <> 'self'
     OR voice_moderation_facts(v_ada, '85858585-0000-4000-8000-0000000000ff')->>'reason' <> 'target_not_found'
     OR voice_moderation_facts(v_ada, '11111111-aaaa-4aaa-8aaa-000000000002')->>'reason' <> 'target_not_found'
     OR voice_moderation_facts(v_mo, v_abe)->>'reason' <> 'target_admin'
     OR voice_moderation_facts(v_mo, v_abe, v_open)->>'reason' <> 'target_admin'
     OR voice_moderation_facts(v_ada, v_mel, '85850000-0000-4000-8000-0000000000cc')->>'reason' <> 'channel_not_found'
     OR voice_moderation_facts(v_ada, v_mel, 'aaaa1111-0000-4000-8000-000000000001')->>'reason' <> 'channel_not_found'
     OR voice_moderation_facts(v_ada, v_mel, v_talk)->>'reason' <> 'not_voice'
     OR voice_moderation_facts(v_mo, v_mel, v_shut)->>'reason' <> 'channel_not_found' THEN
    RAISE EXCEPTION 'FAIL: a kick''s or a move''s refusals are out of order';
  END IF;

  -- An admin may move themselves.
  IF voice_moderation_facts(v_ada, v_ada, v_open)->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: an admin may not move themselves';
  END IF;

  v_got := voice_moderation_facts(v_mo, v_mel);
  IF v_got->>'reason' <> 'ok'
     OR jsonb_array_length(v_got->'nodes') <> 2
     OR (v_got->'nodes'->0->>'is_default')::boolean IS NOT TRUE
     OR v_got->'nodes'->0->>'api_key' <> 'key-order'
     OR v_got->'nodes'->1->>'label' <> 'Far 085'
     OR v_got->'nodes'->1->>'api_key' <> 'key-far85'
     OR NOT v_got->'rooms' @> jsonb_build_array(v_open, v_talk)
     OR v_got->'rooms' @> jsonb_build_array(v_shut) THEN
    RAISE EXCEPTION 'FAIL: a kick''s regions or rooms are wrong: %', v_got->'rooms';
  END IF;

  -- A private channel answers to its own managers, an admin included.
  IF voice_moderation_facts(v_ada, v_mel)->'rooms' @> jsonb_build_array(v_shut) THEN
    RAISE EXCEPTION 'FAIL: a private channel answers to a server-wide permission';
  END IF;
  INSERT INTO channel_members (channel_id, user_id, can_manage) VALUES (v_shut, v_mo, true);
  IF NOT voice_moderation_facts(v_mo, v_mel)->'rooms' @> jsonb_build_array(v_shut)
     OR voice_moderation_facts(v_mo, v_mel, v_shut)->>'reason' <> 'ok' THEN
    RAISE EXCEPTION 'FAIL: a private channel''s manager cannot reach its call';
  END IF;

  -- The same rooms `channel_manageable_by` gives.
  IF (SELECT count(*) FROM channels c
       WHERE c.server_id = '85850000-0000-4000-8000-000000000001'
         AND channel_manageable_by(c.id, v_mo)
             <> (voice_moderation_facts(v_mo, v_mel)->'rooms' @> to_jsonb(c.id))) > 0 THEN
    RAISE EXCEPTION 'FAIL: voice_moderation_facts disagrees with channel_manageable_by';
  END IF;

  DELETE FROM server_secrets WHERE server_id = '85850000-0000-4000-8000-000000000001';
  IF voice_moderation_facts(v_mo, v_mel)->>'reason' <> 'credentials_missing' THEN
    RAISE EXCEPTION 'FAIL: a server with no LiveKit key was answered';
  END IF;
  UPDATE servers SET deleting_since = now() WHERE id = '85850000-0000-4000-8000-000000000001';
  IF voice_moderation_facts(v_mo, v_mel)->>'reason' <> 'user_not_found' THEN
    RAISE EXCEPTION 'FAIL: a server being deleted still has staff';
  END IF;
  RAISE NOTICE 'ok  a kick''s or a move''s checks are one call, in the functions'' order (085)';
END $$;

-- ── 086: opening a DM conversation in one request ────────────
-- `dm_open` answers what `dm_link_state`, `dm_messages_page` and
-- `dm_call_log` answer, read as the caller, with the calls from the oldest
-- row shown when there is more above it. On 082's Ann and Cal.
RESET ROLE;
-- Each under its sender's claims: `attest_dm_messages` stamps the sender.
DO $$
DECLARE
  v_ann TEXT := '82828282-0000-4000-8000-000000000001';
  v_cal TEXT := '82828282-0000-4000-8000-000000000002';
  v_row RECORD;
BEGIN
  FOR v_row IN SELECT * FROM (VALUES
      (868601, v_ann, v_cal, 'c1', interval '60 minutes'),
      (868602, v_cal, v_ann, 'c2', interval '30 minutes'),
      (868603, v_ann, v_cal, 'c3', interval '10 minutes')) AS t(id, sender, recipient, body, ago)
  LOOP
    PERFORM set_config('request.jwt.claims',
      jsonb_build_object('sub', v_row.sender, 'role', 'authenticated')::text, true);
    INSERT INTO dm_messages (id, recipient_id, ciphertext, nonce, signature, key_version, created_at)
    VALUES (v_row.id, v_row.recipient::uuid, v_row.body, 'n', 's', 1, now() - v_row.ago);
  END LOOP;
END $$;
INSERT INTO dm_calls (id, caller_id, callee_id, started_at, answered_at, ended_at, outcome) VALUES
  ('86860000-0000-4000-8000-0000000000d1', '82828282-0000-4000-8000-000000000002',
   '82828282-0000-4000-8000-000000000001', now() - interval '2 hours',
   now() - interval '2 hours', now() - interval '110 minutes', 'completed');

DO $$
DECLARE
  v_cal  UUID := '82828282-0000-4000-8000-000000000002';
  v_got  JSONB;
BEGIN
  IF has_function_privilege('anon', 'public.dm_open(uuid,integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: anon may open a DM conversation';
  END IF;
  PERFORM set_config('request.jwt.claims',
    '{"sub":"82828282-0000-4000-8000-000000000001","role":"authenticated"}', true);
  SET LOCAL ROLE authenticated;

  -- The whole conversation: every call beside it, no edge.
  v_got := dm_open(v_cal);
  IF v_got->>'link_state' IS DISTINCT FROM dm_link_state(v_cal)
     OR jsonb_array_length(v_got->'messages') <> 3
     OR (SELECT array_agg((e->>'id')::bigint) FROM jsonb_array_elements(v_got->'messages') e)
        IS DISTINCT FROM (SELECT array_agg(d.id) FROM dm_messages_page(v_cal) d)
     OR v_got->'messages'->0->>'ciphertext' IS DISTINCT FROM 'c3'
     OR v_got->'messages'->0->'sender'->>'display_name' IS DISTINCT FROM 'Ann'
     OR v_got->'calls' <> dm_call_log(v_cal, NULL)
     OR jsonb_array_length(v_got->'calls') < 2
     OR v_got->'calls_since_id' <> 'null'::jsonb THEN
    RAISE EXCEPTION 'FAIL: dm_open disagrees with the reads it stands for: %', v_got - 'messages';
  END IF;

  -- More above a page of two (asked as three): the calls start at the oldest
  -- row shown, and the call before it is left out.
  v_got := dm_open(v_cal, 3);
  IF jsonb_array_length(v_got->'messages') <> 3
     OR (v_got->>'calls_since_id')::bigint IS DISTINCT FROM 868602
     OR v_got->'calls' <> dm_call_log(v_cal, now() - interval '30 minutes')
     OR v_got->'calls' @> jsonb_build_array(jsonb_build_object('id', '86860000-0000-4000-8000-0000000000d1')) THEN
    RAISE EXCEPTION 'FAIL: dm_open''s calls are not from the oldest row shown: %', v_got - 'messages';
  END IF;

  -- Somebody on neither end reads nothing of it.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"82828282-0000-4000-8000-000000000003","role":"authenticated"}', true);
  v_got := dm_open(v_cal);
  IF jsonb_array_length(v_got->'messages') <> 0 OR jsonb_array_length(v_got->'calls') <> 0 THEN
    RAISE EXCEPTION 'FAIL: dm_open showed another pair''s conversation';
  END IF;
  RAISE NOTICE 'ok  a DM conversation opens in one request (086)';
END $$;
RESET ROLE;

-- ── 087: a channel's page counts only rows its reader sees ───
-- `app.channel_page_ids` used to spend a page on rows `messages_select`
-- then dropped, so a page came back short and the app, reading "no extra
-- row" as "nothing older", stopped there. Each caller's page must be the
-- first rows of what the policy shows them, before, after and from the top.
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('87878787-0000-4000-8000-000000000001'),  -- ida, reads
  ('87878787-0000-4000-8000-000000000002'),  -- joe, presses and is answered
  ('87878787-0000-4000-8000-0000000000b0');  -- kit, a bot granted from version 2
INSERT INTO servers (id, name, livekit_url) VALUES
  ('87870000-0000-4000-8000-000000000001', 'Pages', 'ws://pages.test:7880');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id,
                   chat_public_key, is_bot)
VALUES
  ('87878787-0000-4000-8000-000000000001', '87870000-0000-4000-8000-000000000001',
   'ida87', 'Ida', 'pk-ida87', 'sid-ida87', 'chat-ida87', false),
  ('87878787-0000-4000-8000-000000000002', '87870000-0000-4000-8000-000000000001',
   'joe87', 'Joe', 'pk-joe87', 'sid-joe87', 'chat-joe87', false),
  ('87878787-0000-4000-8000-0000000000b0', '87870000-0000-4000-8000-000000000001',
   'kit87', 'Kit', 'pk-kit87', 'sid-kit87', 'chat-kit87', true);
INSERT INTO channels (id, server_id, name, channel_type) VALUES
  ('87870000-0000-4000-8000-0000000000c1', '87870000-0000-4000-8000-000000000001',
   'pages', 'text');
INSERT INTO bot_channel_keys (channel_id, bot_id, granted_by, from_key_version) VALUES
  ('87870000-0000-4000-8000-0000000000c1', '87878787-0000-4000-8000-0000000000b0',
   '87878787-0000-4000-8000-000000000002', 2);

-- Each under its sender's claims: `attest_message` stamps the sender.
DO $$
DECLARE
  v_joe TEXT := '87878787-0000-4000-8000-000000000002';
  v_kit TEXT := '87878787-0000-4000-8000-0000000000b0';
  v_row RECORD;
BEGIN
  FOR v_row IN SELECT * FROM (VALUES
      (878701, v_joe, 1, NULL, NULL, false),  -- p1
      (878702, v_joe, 1, NULL, NULL, false),  -- p2
      (878703, v_joe, 1, NULL, NULL, false),  -- p3
      (878704, v_kit, 2, v_joe, NULL, false), -- Kit's reply only Joe was shown
      (878705, v_joe, 0, NULL, v_kit, true),  -- Joe's press, between him and Kit
      (878706, v_joe, 1, NULL, NULL, false),  -- p4
      (878707, v_joe, 1, NULL, NULL, false)) AS t(id, sender, version, eph, bot, press)
  LOOP
    PERFORM set_config('request.jwt.claims',
      jsonb_build_object('sub', v_row.sender, 'role', 'authenticated')::text, true);
    INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version,
                          ephemeral_for, to_bot, is_interaction, action_id)
    VALUES (v_row.id, '87870000-0000-4000-8000-0000000000c1', 'b' || v_row.id, 'n', 's',
            v_row.version, v_row.eph::uuid, v_row.bot::uuid, v_row.press,
            CASE WHEN v_row.press THEN 'go' END);
  END LOOP;
END $$;

DO $$
DECLARE
  v_ch   UUID := '87870000-0000-4000-8000-0000000000c1';
  v_who  TEXT;
  v_n    INTEGER;
  v_mid  BIGINT;
BEGIN
  FOREACH v_who IN ARRAY ARRAY['87878787-0000-4000-8000-000000000001',
                               '87878787-0000-4000-8000-000000000002',
                               '87878787-0000-4000-8000-0000000000b0'] LOOP
    PERFORM set_config('request.jwt.claims',
      jsonb_build_object('sub', v_who, 'role', 'authenticated')::text, true);
    SET LOCAL ROLE authenticated;
    FOR v_n IN 1..4 LOOP
      IF (SELECT array_agg(id) FROM channel_messages(v_ch, NULL, NULL, v_n))
         IS DISTINCT FROM
         (SELECT array_agg(id) FROM (SELECT id FROM messages WHERE channel_id = v_ch
                                      ORDER BY id DESC LIMIT v_n) t) THEN
        RAISE EXCEPTION 'FAIL: % got a short or wrong top page of %', v_who, v_n;
      END IF;
      IF (SELECT array_agg(id) FROM channel_messages(v_ch, 878707, NULL, v_n))
         IS DISTINCT FROM
         (SELECT array_agg(id) FROM (SELECT id FROM messages WHERE channel_id = v_ch
                                       AND id < 878707 ORDER BY id DESC LIMIT v_n) t) THEN
        RAISE EXCEPTION 'FAIL: % got a short or wrong older page of %', v_who, v_n;
      END IF;
      IF (SELECT array_agg(id) FROM channel_messages(v_ch, NULL, 878701, v_n))
         IS DISTINCT FROM
         (SELECT array_agg(id) FROM (SELECT id FROM messages WHERE channel_id = v_ch
                                       AND id > 878701 ORDER BY id LIMIT v_n) t) THEN
        RAISE EXCEPTION 'FAIL: % got a short or wrong newer page of %', v_who, v_n;
      END IF;
    END LOOP;
    RESET ROLE;
  END LOOP;

  -- The case that was found: Ida's page of three past the press and the
  -- reply Joe alone was shown is three rows, not one.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"87878787-0000-4000-8000-000000000001","role":"authenticated"}', true);
  SET LOCAL ROLE authenticated;
  IF (SELECT array_agg(id) FROM channel_messages(v_ch, 878707, NULL, 3))
     IS DISTINCT FROM ARRAY[878706, 878703, 878702]::bigint[] THEN
    RAISE EXCEPTION 'FAIL: a page stopped at rows its reader cannot see';
  END IF;
  RESET ROLE;
  -- And Kit, granted from version 2, reads only its own and what was for it.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"87878787-0000-4000-8000-0000000000b0","role":"authenticated"}', true);
  SET LOCAL ROLE authenticated;
  IF (SELECT array_agg(id) FROM channel_messages(v_ch, NULL, NULL, 2))
     IS DISTINCT FROM ARRAY[878705, 878704]::bigint[] THEN
    RAISE EXCEPTION 'FAIL: a bot''s page counted rows from before its grant';
  END IF;
  RESET ROLE;
  RAISE NOTICE 'ok  a channel''s page counts only the rows its reader sees (087)';
END $$;
RESET ROLE;



-- ============================================================
-- A bot hears that its media key was sealed (088)
-- ============================================================
-- The booth's row for bot b0 (section 17) rang the bot on its own topic,
-- with the channel and the version and nothing of the key, so a bot already
-- in the call takes the version a rotation moved the room to.
DO $$
DECLARE
  v_ring JSONB;
BEGIN
  IF NOT app.realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime has never run here — nothing to deliver from';
    RETURN;
  END IF;
  SELECT payload INTO v_ring FROM realtime.messages
   WHERE topic = 'user:11111111-aaaa-4aaa-8aaa-0000000000b0'
     AND event = 'voice_key' AND private
     AND payload->>'channel_id' = 'aaaa1111-0000-4000-8000-0000000000e1'
   LIMIT 1;
  IF v_ring IS NULL THEN
    RAISE EXCEPTION 'FAIL: a bot was not told its media key was sealed';
  END IF;
  -- `id` is Realtime's own, added to every message it stores.
  IF (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(v_ring - 'id') k)
     IS DISTINCT FROM ARRAY['channel_id', 'key_version'] THEN
    RAISE EXCEPTION 'FAIL: a bot''s key ring carried more than where to look: %',
      (SELECT array_agg(k) FROM jsonb_object_keys(v_ring) k);
  END IF;
  IF (v_ring->>'key_version')::int <> 1 THEN
    RAISE EXCEPTION 'FAIL: a bot''s key ring named the wrong version';
  END IF;
  IF EXISTS (SELECT 1 FROM realtime.messages
              WHERE event = 'voice_key' AND topic NOT LIKE 'user:%') THEN
    RAISE EXCEPTION 'FAIL: a bot''s key ring went somewhere other than the bot';
  END IF;
  RAISE NOTICE 'ok  a bot is rung on its own topic when its media key is sealed (088)';
END $$;
RESET ROLE;


-- ============================================================
-- Deleted messages are logged for devices to follow (089)
-- ============================================================
-- A device keeps a searchable copy of what it has read, and has to drop a
-- message its sender or a moderator deleted, however long it was away. The
-- log says which; retention, a channel going and an account going do not
-- write to it. A server of its own, since Alpha is gone by now: gil is its
-- Admin, dan, eve and fay plain members, hal banned, and bot89 a bot; only
-- dan sits in #secret89. #capped89 keeps one message.
RESET ROLE;
INSERT INTO servers (id, name, livekit_url)
VALUES ('a0890000-0000-4000-8000-000000000001', 'Mu', 'ws://lan.test:7880');
INSERT INTO auth.users (id) VALUES
  ('89898989-0000-4000-8000-00000000000a'),
  ('89898989-0000-4000-8000-00000000000b'),
  ('89898989-0000-4000-8000-00000000000d'),
  ('89898989-0000-4000-8000-00000000000e'),
  ('89898989-0000-4000-8000-00000000000f'),
  ('89898989-0000-4000-8000-000000000011');
INSERT INTO users (id, server_id, username, display_name, public_key, stable_id, is_bot, is_banned)
VALUES
  ('89898989-0000-4000-8000-00000000000a', 'a0890000-0000-4000-8000-000000000001', 'gil89', 'Gil', 'pk-gil89', 'sid-gil89', false, false),
  ('89898989-0000-4000-8000-00000000000b', 'a0890000-0000-4000-8000-000000000001', 'bot89', 'Bot', 'pk-bot89', 'sid-bot89', true,  false),
  ('89898989-0000-4000-8000-00000000000d', 'a0890000-0000-4000-8000-000000000001', 'dan89', 'Dan', 'pk-dan89', 'sid-dan89', false, false),
  ('89898989-0000-4000-8000-00000000000e', 'a0890000-0000-4000-8000-000000000001', 'eve89', 'Eve', 'pk-eve89', 'sid-eve89', false, false),
  ('89898989-0000-4000-8000-00000000000f', 'a0890000-0000-4000-8000-000000000001', 'fay89', 'Fay', 'pk-fay89', 'sid-fay89', false, false),
  ('89898989-0000-4000-8000-000000000011', 'a0890000-0000-4000-8000-000000000001', 'hal89', 'Hal', 'pk-hal89', 'sid-hal89', false, true);
INSERT INTO member_roles (user_id, role_id)
SELECT '89898989-0000-4000-8000-00000000000a', id FROM roles
 WHERE server_id = 'a0890000-0000-4000-8000-000000000001' AND name = 'Admin';
SELECT app.sync_permission_cache(id) FROM users
 WHERE server_id = 'a0890000-0000-4000-8000-000000000001';
INSERT INTO channels (id, server_id, name, channel_type, is_private, history_cap) VALUES
  ('89890000-0000-4000-8000-0000000000c1', 'a0890000-0000-4000-8000-000000000001', 'open89',   'text', false, NULL),
  ('89890000-0000-4000-8000-0000000000c2', 'a0890000-0000-4000-8000-000000000001', 'secret89', 'text', true,  NULL),
  ('89890000-0000-4000-8000-0000000000c3', 'a0890000-0000-4000-8000-000000000001', 'gone89',   'text', false, NULL),
  ('89890000-0000-4000-8000-0000000000c4', 'a0890000-0000-4000-8000-000000000001', 'capped89', 'text', false, 1);
INSERT INTO channel_members (channel_id, user_id) VALUES
  ('89890000-0000-4000-8000-0000000000c2', '89898989-0000-4000-8000-00000000000d');

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"89898989-0000-4000-8000-00000000000d","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (898901, '89890000-0000-4000-8000-0000000000c1', 'x', 'n', 's', 1),
  (898904, '89890000-0000-4000-8000-0000000000c2', 'x', 'n', 's', 1),
  (898905, '89890000-0000-4000-8000-0000000000c2', 'x', 'n', 's', 1),
  (898906, '89890000-0000-4000-8000-0000000000c3', 'x', 'n', 's', 1),
  (898920, '89890000-0000-4000-8000-0000000000c4', 'x', 'n', 's', 1),
  (898921, '89890000-0000-4000-8000-0000000000c4', 'x', 'n', 's', 1);
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version) VALUES
  (898911, '89898989-0000-4000-8000-00000000000d', '89898989-0000-4000-8000-00000000000e', 'x', 'n', 's', 1),
  (898912, '89898989-0000-4000-8000-00000000000d', '89898989-0000-4000-8000-00000000000e', 'x', 'n', 's', 1),
  (898914, '89898989-0000-4000-8000-00000000000d', '89898989-0000-4000-8000-00000000000e', 'x', 'n', 's', 1);
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"89898989-0000-4000-8000-00000000000e","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (898902, '89890000-0000-4000-8000-0000000000c1', 'x', 'n', 's', 1),
  (898903, '89890000-0000-4000-8000-0000000000c1', 'x', 'n', 's', 1),
  (898909, '89890000-0000-4000-8000-0000000000c1', 'x', 'n', 's', 1);
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"89898989-0000-4000-8000-00000000000f","role":"authenticated"}', true); END $$;
INSERT INTO messages (id, channel_id, ciphertext, nonce, signature, key_version) VALUES
  (898907, '89890000-0000-4000-8000-0000000000c1', 'x', 'n', 's', 1);
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version) VALUES
  (898913, '89898989-0000-4000-8000-00000000000f', '89898989-0000-4000-8000-00000000000e', 'x', 'n', 's', 1);
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '', true); END $$;
-- A server notice, which no member sent; and, older than everything a
-- member sees in #open89, a button press and a reply only dan may see.
INSERT INTO messages (id, channel_id, sender_id, origin_name, ciphertext, key_version, is_system) VALUES
  (898908, '89890000-0000-4000-8000-0000000000c1', NULL, 'Rift', 'x', 0, true);
INSERT INTO messages (id, channel_id, sender_id, ciphertext, key_version, is_interaction, action_id) VALUES
  (898890, '89890000-0000-4000-8000-0000000000c1', '89898989-0000-4000-8000-00000000000e', '', 0, true, 'press');
INSERT INTO messages (id, channel_id, sender_id, ciphertext, nonce, signature, key_version, ephemeral_for) VALUES
  (898891, '89890000-0000-4000-8000-0000000000c1', '89898989-0000-4000-8000-00000000000e', 'x', 'n', 's', 1,
   '89898989-0000-4000-8000-00000000000d'),
  (898892, '89890000-0000-4000-8000-0000000000c1', '89898989-0000-4000-8000-00000000000e', 'x', 'n', 's', 1,
   '89898989-0000-4000-8000-00000000000d');

DO $$
DECLARE
  v_dan    CONSTANT TEXT := '{"sub":"89898989-0000-4000-8000-00000000000d","role":"authenticated"}';
  v_eve    CONSTANT TEXT := '{"sub":"89898989-0000-4000-8000-00000000000e","role":"authenticated"}';
  v_gil    CONSTANT TEXT := '{"sub":"89898989-0000-4000-8000-00000000000a","role":"authenticated"}';
  v_bot    CONSTANT TEXT := '{"sub":"89898989-0000-4000-8000-00000000000b","role":"authenticated"}';
  v_hal    CONSTANT TEXT := '{"sub":"89898989-0000-4000-8000-000000000011","role":"authenticated"}';
  v_open   CONSTANT TEXT := '89890000-0000-4000-8000-0000000000c1';
  v_secret CONSTANT UUID := '89890000-0000-4000-8000-0000000000c2';
  v_ch     JSONB;
  v_ids    BIGINT[];
  v_first  JSONB;
BEGIN
  -- A sender takes their own message back.
  PERFORM set_config('request.jwt.claims', v_dan, true);
  SET LOCAL ROLE authenticated;
  DELETE FROM messages WHERE id = 898901;
  DELETE FROM messages WHERE id = 898904;
  DELETE FROM dm_messages WHERE id = 898911;
  RESET ROLE;
  -- An Admin removes someone else's, a server notice, and the ephemeral reply.
  PERFORM set_config('request.jwt.claims', v_gil, true);
  SET LOCAL ROLE authenticated;
  DELETE FROM messages WHERE id IN (898902, 898908);
  RESET ROLE;
  DELETE FROM messages WHERE id = 898891;
  IF (SELECT count(*) FROM message_tombstones
       WHERE message_id IN (898901, 898902, 898904, 898908, 898911)) <> 5 THEN
    RAISE EXCEPTION 'FAIL: not every delete was logged';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM message_tombstones WHERE message_id = 898911
                  AND channel_id IS NULL
                  AND dm_low = '89898989-0000-4000-8000-00000000000d'
                  AND dm_high = '89898989-0000-4000-8000-00000000000e') THEN
    RAISE EXCEPTION 'FAIL: a deleted DM was not logged under its pair';
  END IF;
  IF EXISTS (SELECT 1 FROM message_tombstones WHERE message_id = 898891) THEN
    RAISE EXCEPTION 'FAIL: one person''s ephemeral reply was logged for the channel';
  END IF;

  -- The retention pass itself (here #capped89's cap of one), a channel
  -- going and an account going log nothing.
  PERFORM app.enforce_retention();
  IF EXISTS (SELECT 1 FROM messages WHERE id = 898920) THEN
    RAISE EXCEPTION 'FAIL: the fixture''s history cap did not run';
  END IF;
  PERFORM set_config('rift.retention', 'on', true);
  DELETE FROM messages WHERE id = 898903;
  DELETE FROM dm_messages WHERE id = 898912;
  PERFORM set_config('rift.retention', '', true);
  DELETE FROM channels WHERE id = '89890000-0000-4000-8000-0000000000c3';
  DELETE FROM users WHERE id = '89898989-0000-4000-8000-00000000000f';
  IF EXISTS (SELECT 1 FROM message_tombstones
              WHERE message_id IN (898903, 898906, 898907, 898912, 898913, 898920)) THEN
    RAISE EXCEPTION 'FAIL: retention, a channel or an account going was logged as a delete';
  END IF;

  -- Eve cannot read #secret89, and learns nothing of it.
  UPDATE messages SET ciphertext = 'y' WHERE id = 898905;
  PERFORM set_config('request.jwt.claims', v_eve, true);
  SET LOCAL ROLE authenticated;
  v_ch := message_changes_since(now() - interval '1 hour');
  IF (v_ch->>'stale')::boolean OR (v_ch->>'more')::boolean THEN
    RAISE EXCEPTION 'FAIL: a recent catch-up was called stale or partial';
  END IF;
  IF v_ch::text LIKE '%' || v_secret::text || '%' THEN
    RAISE EXCEPTION 'FAIL: a member learned of a channel they cannot read';
  END IF;
  IF NOT (v_ch->'deleted') @> jsonb_build_array(jsonb_build_object('channel_id', v_open, 'id', 898902))
     OR NOT (v_ch->'deleted') @> '[{"peer_id":"89898989-0000-4000-8000-00000000000d","id":898911}]' THEN
    RAISE EXCEPTION 'FAIL: a member was not told of deletes they could see: %', v_ch->'deleted';
  END IF;
  -- The oldest a member sees: past the press and the ephemeral reply.
  IF NOT (v_ch->'oldest') @> jsonb_build_array(jsonb_build_object('channel_id', v_open, 'id', 898909))
     OR NOT (v_ch->'oldest') @> '[{"channel_id":"89890000-0000-4000-8000-0000000000c4","id":898921}]' THEN
    RAISE EXCEPTION 'FAIL: the oldest surviving message was wrong: %', v_ch->'oldest';
  END IF;
  -- No DM retention here, so no DM's oldest is worked out.
  IF (v_ch->'oldest')::text LIKE '%peer_id%' THEN
    RAISE EXCEPTION 'FAIL: DM oldest given on a server that keeps DMs forever';
  END IF;
  IF (v_ch->>'dms_listed') IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'FAIL: DMs said to be listed on a server that keeps them forever: %', v_ch->'dms_listed';
  END IF;
  IF EXISTS (SELECT 1 FROM edited_messages_since(now() - interval '1 hour') WHERE id = 898905) THEN
    RAISE EXCEPTION 'FAIL: a member was given an edit in a channel they cannot read';
  END IF;
  IF cardinality(message_ids_present(v_secret, NULL, ARRAY[898904, 898905]::bigint[])) <> 0 THEN
    RAISE EXCEPTION 'FAIL: a member learned which messages exist in a channel they cannot read';
  END IF;
  IF message_ids_present(v_open::uuid, NULL, ARRAY[898890, 898892, 898909]::bigint[])
     IS DISTINCT FROM ARRAY[898909]::bigint[] THEN
    RAISE EXCEPTION 'FAIL: a press or someone else''s ephemeral reply was said to exist';
  END IF;
  -- Fresh, or longer away than the log is kept: told to recheck instead.
  v_ch := message_changes_since(NULL);
  IF NOT (v_ch->>'stale')::boolean OR jsonb_array_length(v_ch->'deleted') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a first catch-up was not stale';
  END IF;
  IF NOT (message_changes_since(now() - interval '91 days')->>'stale')::boolean THEN
    RAISE EXCEPTION 'FAIL: a catch-up older than the log was not stale';
  END IF;
  -- A page at a time.
  v_first := message_changes_since(now() - interval '1 hour', 0, 1);
  IF jsonb_array_length(v_first->'deleted') <> 1 OR NOT (v_first->>'more')::boolean THEN
    RAISE EXCEPTION 'FAIL: a one-delete page was not one delete with more to come';
  END IF;
  v_ch := message_changes_since(now() - interval '1 hour', (v_first->>'last')::bigint, 1);
  IF (v_ch->'deleted') = (v_first->'deleted') OR jsonb_array_length(v_ch->'deleted') <> 1 THEN
    RAISE EXCEPTION 'FAIL: the next page repeated the first';
  END IF;
  -- A tombstone from before the asked time is not given.
  IF jsonb_array_length(message_changes_since(now() + interval '1 minute')->'deleted') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a delete from before p_since was given';
  END IF;
  RESET ROLE;

  -- With DM retention set, each conversation's oldest is given too.
  UPDATE servers SET message_retention_days = 365
   WHERE id = 'a0890000-0000-4000-8000-000000000001';
  -- Dan sits in #secret89 and hears all of it.
  PERFORM set_config('request.jwt.claims', v_dan, true);
  SET LOCAL ROLE authenticated;
  v_ch := message_changes_since(now() - interval '1 hour');
  IF NOT (v_ch->'deleted') @> '[{"channel_id":"89890000-0000-4000-8000-0000000000c2","id":898904}]' THEN
    RAISE EXCEPTION 'FAIL: a member was not told of a delete in their private channel';
  END IF;
  IF NOT (v_ch->'oldest') @> '[{"channel_id":"89890000-0000-4000-8000-0000000000c2","id":898905}]'
     OR NOT (v_ch->'oldest') @> '[{"peer_id":"89898989-0000-4000-8000-00000000000e","id":898914}]' THEN
    RAISE EXCEPTION 'FAIL: a private channel''s or a DM''s oldest was not given: %', v_ch->'oldest';
  END IF;
  -- So a conversation retention emptied, missing from that list, can be told
  -- apart from one that is not listed at all.
  IF (v_ch->>'dms_listed') IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'FAIL: DMs listed but not said to be: %', v_ch->'dms_listed';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM edited_messages_since(now() - interval '1 hour') WHERE id = 898905) THEN
    RAISE EXCEPTION 'FAIL: a member was not given an edit they can read';
  END IF;
  IF message_ids_present(v_secret, NULL, ARRAY[898904, 898905]::bigint[]) IS DISTINCT FROM ARRAY[898905]::bigint[]
     OR message_ids_present(NULL, '89898989-0000-4000-8000-00000000000e', ARRAY[898911, 898914]::bigint[])
        IS DISTINCT FROM ARRAY[898914]::bigint[] THEN
    RAISE EXCEPTION 'FAIL: message_ids_present did not answer what still exists';
  END IF;
  BEGIN
    PERFORM message_ids_present(v_secret, NULL, (SELECT array_agg(g)::bigint[] FROM generate_series(1, 5001) g));
    RAISE EXCEPTION 'FAIL: more than 5000 ids were answered';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  -- The owner's setting reaches every member with the details.
  IF (get_server_details()->>'devices_follow_retention') IS DISTINCT FROM 'false'
     OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements(get_server_details()->'channels') c
                     WHERE c->>'id' = v_secret::text AND c ? 'devices_follow_retention') THEN
    RAISE EXCEPTION 'FAIL: the details did not carry devices_follow_retention';
  END IF;
  RESET ROLE;

  -- Gil (an Admin) is in neither DM, and hears nothing of them.
  PERFORM set_config('request.jwt.claims', v_gil, true);
  SET LOCAL ROLE authenticated;
  v_ch := message_changes_since(now() - interval '1 hour');
  IF (v_ch->'deleted')::text LIKE '%898911%' OR (v_ch->'oldest')::text LIKE '%898914%' THEN
    RAISE EXCEPTION 'FAIL: a third person, an Admin even, was told of a DM';
  END IF;
  IF cardinality(message_ids_present(NULL, '89898989-0000-4000-8000-00000000000d', ARRAY[898914]::bigint[])) <> 0 THEN
    RAISE EXCEPTION 'FAIL: a third person learned which DMs exist';
  END IF;
  RESET ROLE;

  -- A bot keeps no index, and a banned member is no member: both refused.
  PERFORM set_config('request.jwt.claims', v_bot, true);
  SET LOCAL ROLE authenticated;
  BEGIN
    PERFORM message_changes_since(now() - interval '1 hour');
    RAISE EXCEPTION 'FAIL: a bot was answered';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM message_ids_present(v_open::uuid, NULL, ARRAY[898909]::bigint[]);
    RAISE EXCEPTION 'FAIL: a bot was told which ids exist';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;
  PERFORM set_config('request.jwt.claims', v_hal, true);
  SET LOCAL ROLE authenticated;
  BEGIN
    PERFORM message_changes_since(now() - interval '1 hour');
    RAISE EXCEPTION 'FAIL: a banned member was answered';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- None of it is anyone's without a login, and the log itself is nobody's.
  IF has_function_privilege('anon', 'message_changes_since(timestamptz, bigint, integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'edited_messages_since(timestamptz, bigint, integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'edited_dm_messages_since(timestamptz, bigint, integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'message_ids_present(uuid, uuid, bigint[])', 'EXECUTE')
     OR has_function_privilege('authenticated', 'app.refuse_non_member()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: what changed can be asked by someone it is not for';
  END IF;
  IF has_table_privilege('authenticated', 'message_tombstones', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: a member can read the deletes log directly';
  END IF;
  -- The sweep keeps 90 days.
  UPDATE message_tombstones SET deleted_at = now() - interval '91 days' WHERE message_id = 898901;
  PERFORM app.sweep_message_tombstones();
  IF EXISTS (SELECT 1 FROM message_tombstones WHERE message_id = 898901)
     OR NOT EXISTS (SELECT 1 FROM message_tombstones WHERE message_id = 898902) THEN
    RAISE EXCEPTION 'FAIL: the sweep did not keep exactly 90 days';
  END IF;
  RAISE NOTICE 'ok  deletes are logged for the people who could read them (089)';
END $$;
RESET ROLE;

ROLLBACK;
