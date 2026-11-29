# ff-long-bio-tg

Free Fire long bio generator, delivered as a Telegram bot.

Status: repository created 2026-11-29, scaffolding pending owner's brief.

## What this is meant to do (to be confirmed)

A user opens the bot, picks a style, and receives a long Free Fire bio
(multi-line profile text) they can paste into the game. Nothing here is
decided yet; the sections below are placeholders until the owner confirms
the exact behaviour.

## Planned layout

```
bot/            Telegram handlers, command routing
generator/      bio text generation (templates + variation rules)
data/           bio templates, banned-word list, style presets
tests/          offline tests that need no Telegram connection
.github/        CI
```

## Rules for this repo

- No bot token, chat id or any secret in the repository. Use environment
  variables or repository secrets only.
- Bengali is the default language for owner-facing docs; bot replies follow
  the language the user picks.
- Every claim in the README must be true of the code that exists.
