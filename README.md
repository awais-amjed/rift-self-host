# rift-self-host

Run your own [Rift](https://joinrift.app) server: chat, voice, video and screen
sharing for your community, on a machine you control. Messages and calls are
end-to-end encrypted, so the server stores ciphertext it cannot read.

A server is a standard [Supabase](https://supabase.com) stack plus
[LiveKit](https://livekit.io) for calls, set up and kept healthy by one small
console. You never edit a `.env` by hand.

## Quick start

You need Docker with Compose, a domain pointing at the machine, and ports 80,
443, UDP 7882 and TCP 7881 open. A machine runs one Rift stack, and that stack
can host several Rift servers: the console's Servers tab creates more.

```bash
mkdir rift && cd rift
curl -fsSL https://joinrift.app/self-host/docker-compose.yml -o docker-compose.yml
docker compose up -d
```

Keep that folder: it holds the server's settings and keys, and updates and
backups run from inside it. Then open `http://localhost:8080` (over an SSH
tunnel if the machine is remote). The setup page asks for your domain,
generates every secret, starts the rest of the stack, and gives you an invite
link to paste into the Rift app.

The full walkthrough, including running behind your own reverse proxy, is the
[installation guide](https://docs.joinrift.app/install/).

## Requirements

- Docker with the Compose plugin
- A domain name, and HTTPS — phones refuse plain `http://`
- Ports 80 and 443 (unless you bring your own proxy), plus UDP 7882 and TCP 7881
  for voice
- About 4 GB of RAM and 2 CPUs — see [sizing](https://docs.joinrift.app/sizing/)

**Choose the domain carefully: a server's address is permanent.** Every
member's identity is derived from it, so moving to a new address makes everyone
a stranger. Move the machine, never the name.

## Updating

The console checks for a newer release every six hours and the server's admins
see it in the app, under the server's name, with the notes and the command
below (from the release after 1.6.0; nothing updates until you do).

Press **Update** on the console's Overview tab, or from a terminal in that
folder:

```bash
docker compose exec console update
```

It shows the new release's notes, replaces `docker-compose.yml` with the
release's own (unless you have edited yours — then it shows what differs and
changes nothing), moves every service onto it, and restarts the console, which
applies the new migrations and endpoints by itself. See
[updating](https://docs.joinrift.app/updating/).

`volumes/livekit/livekit.yaml` is yours to edit, and an update adds to it only
what is missing, leaving the rest as it is. The first update after Nov 2 2026
adds LiveKit's `webhook:` block and restarts LiveKit, so calls drop for a
moment and reconnect; if the restart could not happen then, the next update
does it. A file that no longer lists the key in `.env` is left
alone; add the block from `console/templates/livekit/livekit.yaml` by hand. A
call region set up from its own `livekit.yaml` needs it too; one run from
`region-compose.yml` has it ([call regions](https://docs.joinrift.app/regions/)).

The console image is [`ghcr.io/awais-amjed/rift-console`](https://github.com/awais-amjed/rift-self-host/pkgs/container/rift-console),
for amd64 and arm64, tagged with each release's version. The compose file names
the console by version, so a bare `docker compose pull` changes nothing.

## Message search

Messages are encrypted, so the Rift app searches them on each member's device.
For that it asks the server what was deleted or edited while the device was
away, and only a console newer than 1.9.4 can answer. Members of an older
server see "This server needs an update for search", and nothing of that
server is searchable until it updates.

When retention or a history cap removes messages, members' devices keep their
own copies by default, marked "Only on this device". An owner who would rather
devices remove them too can choose so in the app, under Manage server, beside
the retention settings, for the whole server or one channel. Server DMs follow
the server's choice.

## Documentation

**Running a server** — on the website:
[install](https://docs.joinrift.app/install/) ·
[the console](https://docs.joinrift.app/console/) ·
[updating](https://docs.joinrift.app/updating/) ·
[backups](https://docs.joinrift.app/backups/) ·
[call regions](https://docs.joinrift.app/regions/) ·
[strict networks](https://docs.joinrift.app/turn/) ·
[sizing](https://docs.joinrift.app/sizing/) ·
[troubleshooting](https://docs.joinrift.app/troubleshooting/)

**Working on it** — in this repository:

| Document | For |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | why the stack is shaped this way: the console, keys, permanent addresses, updates |
| [`docs/DEVELOPING.md`](docs/DEVELOPING.md) | the layout, building and testing, and what has been proved on a real stack |
| [`API.md`](API.md) | what a client may call, and over which transport |

## What's in here

```
docker-compose.yml     what an operator downloads
region-compose.yml     the same, for a call region on another machine
console/               the setup and management console — the one image this repo builds
migrations/            the database schema, policies and functions, split by kind
supabase/functions/    the server's edge functions
scripts/               the database test suites
```

## Development

```bash
# The schema's tests: build a scratch database from migrations/ and check
# what every role can reach. Needs a running Supabase Postgres container
# (default name supabase-db).
RIFT_PG_CONTAINER=<container> ./scripts/db_test.sh

# The functions' tests (no server needed): the permissions a moderator
# pushes onto a live connection against what its token was minted with,
# and which sealed share descriptions the voice roster hands on.
deno test --no-lock --allow-env=BUF_BIGINT_DISABLE \
  --config supabase/functions/moderate_user/deno.json supabase/functions/_shared/

# The console's own tests, and building its image.
cd console && deno task test
docker build -f console/Dockerfile -t ghcr.io/awais-amjed/rift-console:latest .
```

The build context is the repository root, because the migrations and functions
go into the image. Details, and the gotchas, are in
[`docs/DEVELOPING.md`](docs/DEVELOPING.md).

## Related repositories

| Repository | What it is |
|---|---|
| [`rift`](https://github.com/awais-amjed/rift) | the app — Flutter client for desktop, mobile and web |
| **`rift-self-host`** | this: a server anyone can run |
| [`rift-central`](https://github.com/awais-amjed/rift-central) | the optional shared service: accounts, the public directory, push relay |
| [`rift-bot-sdk-node`](https://github.com/awais-amjed/rift-bot-sdk-node) | the TypeScript SDK for building bots |
| [`rift-bot-sdk-rust`](https://github.com/awais-amjed/rift-bot-sdk-rust) | the Rust SDK for building bots |

## License

[AGPL-3.0](LICENSE). The upstream files under `console/templates/` keep their
Apache-2.0 licence (see [`console/templates/LICENSE-APACHE-2.0`](console/templates/LICENSE-APACHE-2.0)).
The typefaces in `console/fonts/` are under the SIL Open Font License, whose
text sits beside them.
