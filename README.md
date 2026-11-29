# FF LONG BIO Bot (@FFBioMakerBot)

A Telegram bot that sets a long Free Fire profile bio (up to 280 chars,
3 lines, with formatting codes) on the user's own account, through our
own access-token -> JWT -> UpdateSocialBasicInfo flow. No third-party
site or seller backend ever touches the credentials.

Two ways in (private chats only):

1. The user pastes their Free Fire access token as a text message.
2. The user uploads `guest100067.dat` as a document. The file is parsed
   in memory only (guest_uid + guest_password) and never written to
   disk, logged or echoed back.

Sessions live in memory only and are wiped as soon as the bio is set or
the flow fails. Nothing about a token, a password or a JWT is ever
logged.

## Hosting: GitHub Actions (24/7)

Runs exactly like the FF like bot: `.github/workflows/keep-bio-bot-alive.yml`
starts on `workflow_dispatch` and an hourly cron, each job runs up to
355 minutes, and a Redispatch step at the end of every job chains the
next run. The concurrency group `ff-bio-bot` (cancel-in-progress: false)
keeps exactly one job alive at a time.

### Required secret

- `BOT_TOKEN` — the Telegram bot token for @FFBioMakerBot
  (Settings -> Secrets and variables -> Actions). The token is never
  stored in this repository; `bot.py` reads it from the `BOT_TOKEN`
  environment variable that the workflow injects.

GitHub runners reach Telegram and Garena directly, so no proxy
environment is set in the workflow; the route logic in `ff_flow.py`
health-checks `BD_PROXY_URL` when present and otherwise goes direct.

## Running on the local VM (fallback)

When `BOT_TOKEN` is not set, `bot.py` falls back to the
`dynamic_credentials` surrogate for the registered
`custom.telegram-bot-ffbio` connection (the Muse VM setup used by the
systemd `bio-bot` service). That path needs the Muse connector
runtime; on plain machines just set `BOT_TOKEN`.

## Files

- `bot.py` — Telegram handlers, session state machine, Bengali UI
- `ff_flow.py` — token/guest -> JWT flow, UpdateSocialBasicInfo, verify
- `ff_majorlogin.py` — proven MajorLogin implementation
- `garena_hosts.py` — Garena host resolution helpers
- `dynamic_credentials.py` — VM-only token surrogate helper (unused on Actions)
- `run.sh` — restart loop used by the workflow
