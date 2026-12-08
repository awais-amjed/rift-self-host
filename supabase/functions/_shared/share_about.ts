import { TrackSource } from "livekit-server-sdk";
import { connectionKind } from "./livekit.ts";

/**
 * A sharer's sealed description of what their share shows — the app or game
 * and whether it has sound (rift-app's `ShareAbout`, #24). The client sets it
 * as the share connection's `about` attribute, sealed under the channel's key:
 * `a1.<keyVersion>.<iv>.<ciphertext>`. This server cannot open it and does not
 * try; it only hands it on, so a member who opens the server mid-share sees
 * the label without waiting for the sharer's next broadcast.
 */

/** The client's own cap (`ShareAboutSeal.maxLength`); anything longer is not one of ours. */
export const ABOUT_MAX_LENGTH = 12000;
const ABOUT_PREFIX = "a1.";

/**
 * The sealed description [participant] carries for its owner's screen share,
 * or null when it carries none.
 *
 * A desktop's share is a connection of its own (`_screenshare`); a phone's or
 * a browser's rides the connection its owner talks on, and counts only while
 * that connection has a screen up. A sound share has nothing to describe, and
 * a watch connection never shares.
 */
export function aboutOf(participant: {
  identity: string;
  attributes?: Record<string, string>;
  tracks?: { source?: TrackSource }[];
}): { owner: string; sealed: string } | null {
  const identity = participant.identity;
  const kind = connectionKind(identity);
  const shares = kind === "share"
    ? identity.endsWith("_screenshare")
    : kind === "voice" &&
      (participant.tracks ?? []).some((t) => t.source === TrackSource.SCREEN_SHARE);
  if (!shares) return null;
  const sealed = participant.attributes?.about;
  if (
    typeof sealed !== "string" ||
    !sealed.startsWith(ABOUT_PREFIX) ||
    sealed.length > ABOUT_MAX_LENGTH
  ) {
    return null;
  }
  const owner = identity.split("~")[0];
  return owner.length > 0 ? { owner, sealed } : null;
}
