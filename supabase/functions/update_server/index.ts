import "@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "@supabase/supabase-js";
import DBSchema from "../_shared/schema.ts";
import { corsHeaders } from "../_shared/cors.ts";
import { CustomResponse } from "../_shared/response.ts";
import * as EC from "../_shared/error_codes.ts";
import { authenticateToken, extractBearerToken, isAuthError } from "../_shared/auth.ts";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

// Nothing here touches storage. Each server owns a `chat-<serverId>` bucket and
// a trigger on `servers` moves that bucket's file_size_limit whenever the
// column changes — in the same statement, so it cannot be
// skipped or raced. This endpoint only has to write the row.

/**
 * The operator limits on `servers`, as (request field → column)
 * pairs.
 *
 * They are validated together rather than one `if` each because they share one
 * rule: an integer, never negative, and 0 means "no limit". Only the size cap
 * has an upper bound, because only it has to be a size Storage will accept:
 * the machine's ceiling, which the console sets and `max_file_bytes` reads.
 *
 * `nullable` marks the two DM overrides, where null is a real value meaning
 * "inherit the server-wide number" — distinct from 0, which means DMs are
 * explicitly exempt from a sweep. Everything else must be a number.
 */
const LIMIT_FIELDS = [
  { key: "max_attachment_bytes", column: DBSchema.servers.maxAttachmentBytes, min: 1, ceiling: true },
  { key: "message_retention_days", column: DBSchema.servers.messageRetentionDays, min: 0 },
  { key: "message_history_cap", column: DBSchema.servers.messageHistoryCap, min: 0 },
  { key: "dm_retention_days", column: DBSchema.servers.dmRetentionDays, min: 0, nullable: true },
  { key: "dm_history_cap", column: DBSchema.servers.dmHistoryCap, min: 0, nullable: true },
  { key: "max_voice_participants", column: DBSchema.servers.maxVoiceParticipants, min: 0 },
  { key: "max_share_mbps", column: DBSchema.servers.maxShareMbps, min: 0 },
  { key: "max_members", column: DBSchema.servers.maxMembers, min: 0 },
  { key: "max_storage_bytes", column: DBSchema.servers.maxStorageBytes, min: 0 },
  { key: "dm_openings_per_hour", column: DBSchema.servers.dmOpeningsPerHour, min: 0 },
] as const;

/**
 * Whether members' devices drop what retention removed instead of keeping it
 * as only on that device (089). A switch, so it is not one of the limits.
 */
const FOLLOW_FIELD = "devices_follow_retention";

/** Every column this endpoint reads back, so the client's copy stays whole. */
const SERVER_SELECT = [
  DBSchema.servers.name,
  DBSchema.servers.iconUrl,
  DBSchema.servers.livekitUrl,
  ...LIMIT_FIELDS.map((f) => f.column),
  DBSchema.servers.devicesFollowRetention,
].join(", ");

/**
 * An icon is an object in this server's own folder of the `servers` bucket,
 * named the way the app names every upload: random hex, then `.img`.
 *
 * Never an address. Every member's app fetches whatever this column names, so
 * a URL here would let an admin point every member at a host that logs who
 * opened the app and when. A path can only be read from this server's own
 * Storage, and only an admin of it can write there (021).
 */
function isIconPath(serverId: string, value: string): boolean {
  const prefix = `${serverId}/`;
  return value.startsWith(prefix) && /^[0-9a-f]{8,64}\.img$/.test(value.slice(prefix.length));
}

/** A LiveKit address as `livekit_nodes.url` takes one: ws or wss, a host, and no credentials in it. */
function isLiveKitUrl(value: unknown): boolean {
  if (typeof value !== "string" || value.length > 2048) return false;
  try {
    const url = new URL(value);
    return ["ws:", "wss:"].includes(url.protocol) &&
      url.hostname !== "" && url.username === "" && url.password === "";
  } catch {
    return false;
  }
}

/**
 * Whether a LiveKit address points inside the server, where the functions
 * would send RoomService requests signed with its key: loopback, link-local
 * (a cloud's metadata), a name with no dot (a Docker service), or an IPv6
 * loopback, unspecified or mapped address. A LAN address is fine; a local
 * install runs on one. The database refuses the same
 * (`app.livekit_url_refused`); this is the refusal in words.
 */
function pointsInside(value: string): boolean {
  // The parsed host: `0x7f.1` and `2130706433` come out as 127.0.0.1.
  const host = new URL(value).hostname.toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[")) return /^\[(::|0|fe[89ab][0-9a-f]*:)/.test(host);
  return !host.includes(".") || host === "localhost" || host.endsWith(".localhost") ||
    /^(127|0)\./.test(host) || host.startsWith("169.254.");
}

/** A `servers` row as the client reads it — snake_case, limits included. */
function toServerResponse(row: Record<string, any> | null) {
  if (!row) return row;
  const out: Record<string, unknown> = {
    name: row[DBSchema.servers.name],
    icon_url: row[DBSchema.servers.iconUrl],
    livekit_url: row[DBSchema.servers.livekitUrl],
  };
  for (const field of LIMIT_FIELDS) out[field.key] = row[field.column];
  out[FOLLOW_FIELD] = row[DBSchema.servers.devicesFollowRetention];
  return out;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const body = await req.json();
    const { name, icon_url, livekit_url, livekit_api_key, livekit_secret_key } = body;
    const token = extractBearerToken(req);

    // Authenticate
    const auth = await authenticateToken(supabase, token);
    if (isAuthError(auth)) return auth;

    // First, so a member learns nothing about the limits' rules or the
    // file ceiling from a refusal.
    if (!auth.isServerAdmin) {
      return CustomResponse.error("Unauthorized: Only server admins can update server details", EC.PERMISSION_DENIED);
    }

    const limitsGiven = LIMIT_FIELDS.filter((f) => body[f.key] !== undefined);
    const followGiven = body[FOLLOW_FIELD] !== undefined;

    // Check if at least one field to update is provided
    if (
      !name && icon_url === undefined && !livekit_url && !livekit_api_key &&
      !livekit_secret_key && limitsGiven.length === 0 && !followGiven
    ) {
      return CustomResponse.error(
        "At least one field to update must be provided: name, icon_url, livekit_url, " +
          "livekit_api_key, livekit_secret_key, devices_follow_retention, or one of the server limits",
        EC.MISSING_FIELDS,
      );
    }

    // Asked only when the size cap is being set. The trigger behind it
    // refuses the same thing; this is for the sentence.
    let ceiling: number | null = null;
    if (limitsGiven.some((f) => "ceiling" in f)) {
      const { data, error } = await supabase.rpc("max_file_bytes");
      if (error) return CustomResponse.error("Error reading the file ceiling", EC.DB_ERROR, error);
      ceiling = Number(data);
    }

    // Validated here as well as by the CHECK constraint, so an admin gets a
    // sentence instead of a Postgres constraint name.
    for (const field of limitsGiven) {
      const value = body[field.key];
      if (value === null && "nullable" in field) continue;
      const max = "ceiling" in field ? ceiling : null;
      if (!Number.isInteger(value) || value < field.min || (max !== null && value > max)) {
        return CustomResponse.error(
          `${field.key} must be a whole number of at least ${field.min}` +
            (max !== null ? ` and at most ${max}` : " (0 means no limit)") +
            ("nullable" in field ? ", or null to inherit the server setting" : ""),
          EC.LIMIT_INVALID,
        );
      }
    }

    if (followGiven && typeof body[FOLLOW_FIELD] !== "boolean") {
      return CustomResponse.error(`${FOLLOW_FIELD} must be true or false`, EC.LIMIT_INVALID);
    }

    // Null or empty clears the icon.
    if (icon_url !== undefined && icon_url !== null && icon_url !== "") {
      if (typeof icon_url !== "string" || !isIconPath(auth.serverId, icon_url)) {
        return CustomResponse.error(
          "icon_url must be the path of an icon uploaded to this server's folder of the servers bucket",
          EC.ICON_INVALID,
        );
      }
    }

    // A new LiveKit address comes with its own key pair, or not at all. The
    // functions sign admin tokens for whatever this column names with the
    // pair in `server_secrets`, and on a stack with several servers that pair
    // is the bundled LiveKit's, shared by all of them: an address alone sent
    // every other server's room keys to a host the admin chose.
    if (livekit_url) {
      if (!isLiveKitUrl(livekit_url)) {
        return CustomResponse.error(
          "livekit_url must be a ws:// or wss:// address",
          EC.LIVEKIT_URL_INVALID,
        );
      }
      if (pointsInside(livekit_url)) {
        return CustomResponse.error(
          "livekit_url has to be an address people's apps can reach: not localhost, " +
            "a link-local address or a bare container name",
          EC.LIVEKIT_URL_INVALID,
        );
      }
      const { data: current, error: currentError } = await supabase
        .from(DBSchema.servers.tableName)
        .select(DBSchema.servers.livekitUrl)
        .eq(DBSchema.servers.id, auth.serverId)
        .single();
      if (currentError) {
        return CustomResponse.error("Error reading server", EC.DB_ERROR, currentError);
      }
      const moved = (current as Record<string, any>)?.[DBSchema.servers.livekitUrl] !== livekit_url;
      if (moved && !(livekit_api_key && livekit_secret_key)) {
        return CustomResponse.error(
          "A new livekit_url needs its own livekit_api_key and livekit_secret_key",
          EC.LIVEKIT_URL_INVALID,
        );
      }
    }

    // Build update object dynamically
    const updateData: Record<string, unknown> = {};
    if (name) {
      updateData[DBSchema.servers.name] = name;
    }
    if (icon_url !== undefined) {
      updateData[DBSchema.servers.iconUrl] = icon_url || null;
    }
    if (livekit_url) {
      updateData[DBSchema.servers.livekitUrl] = livekit_url;
    }
    for (const field of limitsGiven) {
      updateData[field.column] = body[field.key];
    }
    if (followGiven) {
      updateData[DBSchema.servers.devicesFollowRetention] = body[FOLLOW_FIELD];
    }
    // Credentials live in server_secrets, so they are a separate write. This
    // endpoint exists for them: name and icon ride along rather than splitting
    // one settings dialog across two transports.
    //
    // Keys before the address, on purpose. If the second write fails, the old
    // address with the new keys is a call that does not open; the new address
    // with the old keys would be the old keys sent to the new host.
    const secretData: Record<string, unknown> = {};
    if (livekit_api_key) {
      secretData[DBSchema.serverSecrets.livekitApiKey] = livekit_api_key;
    }
    if (livekit_secret_key) {
      secretData[DBSchema.serverSecrets.livekitSecretKey] = livekit_secret_key;
    }
    if (Object.keys(secretData).length > 0) {
      const { error: secretsError } = await supabase
        .from(DBSchema.serverSecrets.tableName)
        .update(secretData)
        .eq(DBSchema.serverSecrets.serverId, auth.serverId);
      if (secretsError) {
        return CustomResponse.error("Error updating server credentials", EC.DB_ERROR, secretsError);
      }
    }

    if (Object.keys(updateData).length === 0) {
      const { data: current } = await supabase
        .from(DBSchema.servers.tableName)
        .select(SERVER_SELECT)
        .eq(DBSchema.servers.id, auth.serverId)
        .single();
      return CustomResponse.success(toServerResponse(current as Record<string, any> | null));
    }

    // Update server details
    const { data, error } = await supabase
      .from(DBSchema.servers.tableName)
      .update(updateData)
      .eq(DBSchema.servers.id, auth.serverId)
      .select(SERVER_SELECT)
      .single();

    if (error) {
      return CustomResponse.error("Error updating server", EC.DB_ERROR, error);
    }
    if (!data) {
      return CustomResponse.error("Server not found", EC.SERVER_NOT_FOUND);
    }

    return CustomResponse.success(toServerResponse(data as Record<string, any>));
  } catch (error) {
    return CustomResponse.error("Unexpected error", EC.UNEXPECTED_ERROR, error);
  }
});
