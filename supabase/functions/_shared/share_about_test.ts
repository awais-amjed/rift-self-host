// Run: deno test --no-lock --allow-env=BUF_BIGINT_DISABLE --config supabase/functions/moderate_user/deno.json supabase/functions/_shared/
import { assertEquals } from "jsr:@std/assert@1";
import { TrackSource } from "livekit-server-sdk";
import { aboutOf, ABOUT_MAX_LENGTH } from "./share_about.ts";

const sealed = "a1.3.aXY.Y3Q";

Deno.test("desktop share's about is returned under its owner", () => {
  assertEquals(
    aboutOf({ identity: "user-1~dev1_screenshare", attributes: { about: sealed } }),
    { owner: "user-1", sealed },
  );
});

Deno.test("a phone's share on its voice connection is returned under its owner", () => {
  assertEquals(
    aboutOf({
      identity: "user-2~phone",
      attributes: { about: sealed },
      tracks: [{ source: TrackSource.MICROPHONE }, { source: TrackSource.SCREEN_SHARE }],
    }),
    { owner: "user-2", sealed },
  );
});

Deno.test("a voice connection without a screen track returns null", () => {
  assertEquals(
    aboutOf({
      identity: "user-2~phone",
      attributes: { about: sealed },
      tracks: [{ source: TrackSource.MICROPHONE }],
    }),
    null,
  );
  assertEquals(aboutOf({ identity: "user-2~phone", attributes: { about: sealed } }), null);
});

Deno.test("a watch or sound share connection returns null", () => {
  for (const identity of ["user-1~dev1_watch", "user-1~dev1_soundshare"]) {
    assertEquals(aboutOf({ identity, attributes: { about: sealed } }), null);
  }
});

Deno.test("an over-long or wrong-prefix value returns null", () => {
  const share = (about: string) =>
    aboutOf({ identity: "user-1~dev1_screenshare", attributes: { about } });
  assertEquals(share("a1." + "x".repeat(ABOUT_MAX_LENGTH)), null);
  assertEquals(share("a1." + "x".repeat(ABOUT_MAX_LENGTH - 3))?.owner, "user-1");
  assertEquals(share("b1.3.aXY.Y3Q"), null);
  assertEquals(share(""), null);
  assertEquals(aboutOf({ identity: "user-1~dev1_screenshare" }), null);
});

Deno.test("an identity with no owner returns null", () => {
  assertEquals(aboutOf({ identity: "~dev1_screenshare", attributes: { about: sealed } }), null);
});
