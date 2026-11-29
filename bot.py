"""FF LONG BIO bot (@FFBioMakerBot).

Sets a Free Fire profile bio (max 50 chars, measured) on the user's
own account, through our own token -> JWT -> UpdateSocialBasicInfo flow.
No third-party site or seller backend ever touches the credentials.

Two ways in (private chats only):
  1. The user pastes their Free Fire access token as a text message.
  2. The user uploads guest100067.dat as a document. The file is parsed
     in memory only (guest_uid + guest_password) and never written to
     disk, logged or echoed back.

Sessions live in memory only and are wiped as soon as the bio is set or
the flow fails (10 minute timeout). A 60 second per-user cooldown applies
between credential attempts. Nothing about a token, a password or a JWT
is ever logged: log lines carry user ids, stages and routes only.

The bot token itself is an hsurr: surrogate fetched at startup from the
registered custom.telegram-bot-ffbio connection. The egress proxy swaps
it for the real token on requests to api.telegram.org, exactly like the
Shop Bot. The real token is never read, stored or printed here.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import time

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
try:
    from dynamic_credentials import DynamicCredentialError, dynamic_credential_entry
except ImportError:  # not on the VM (e.g. GitHub Actions): BOT_TOKEN env is used
    DynamicCredentialError = Exception  # type: ignore[assignment]
    dynamic_credential_entry = None  # type: ignore[assignment]

from telegram import Update
from telegram.constants import ChatType
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

import ff_flow
from ff_flow import FlowError

logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    level=logging.INFO,
)
# httpx logs full request URLs at INFO; the Garena inspect URL carries a
# token in its query string, so keep the HTTP stack quiet.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("bio-bot")

CREDENTIAL = "custom.telegram-bot-ffbio"
SESSION_TTL = 600          # seconds a minted JWT waits for the bio text
COOLDOWN = 60              # seconds between credential attempts per user
MAX_DAT_BYTES = 64 * 1024  # guest100067.dat is ~200 bytes; cap generously
# Measured against the live server 2026-11-29: UpdateSocialBasicInfo accepts 50
# characters and rejects 51+ with 400 BR_SOCIAL_SIGNATURE_TOO_LONG. The count is in
# CHARACTERS, not bytes (48 Bengali chars = 138 bytes passed), and format tags such as
# [FF0000] count toward it at 8 characters each.
MAX_BIO_CHARS = 50
MAX_BIO_LINES = 3

STAGE_BN = {
    "guestfile": "গেস্ট ফাইল পড়া",
    "grant": "লগইন টোকেন তৈরি",
    "inspect": "টোকেন যাচাই",
    "majorlogin": "গেম সার্ভারে লগইন",
    "profile": "প্রোফাইল পড়া",
    "setbio": "বায়ো বসানো",
}

START_TEXT = (
    "👋 স্বাগতম! আমি *FF LONG BIO* বট।\n\n"
    "আমি আপনার Free Fire অ্যাকাউন্টে লম্বা বায়ো বসিয়ে দিতে পারি — "
    "সর্বোচ্চ ৫০ অক্ষর (ফরম্যাট কোডসহ), ৩ লাইন পর্যন্ত।\n\n"
    "শুরু করার দুটি উপায়:\n"
    "1️⃣ আপনার অ্যাকাউন্টের *access token* টেক্সট হিসেবে পাঠান, অথবা\n"
    "2️⃣ *guest100067.dat* ফাইলটি ডকুমেন্ট হিসেবে পাঠান।\n\n"
    "আমি অ্যাকাউন্টটি চিনে নিলে আপনি বায়োর লেখা পাঠাবেন, আমি বসিয়ে "
    "প্রোফাইল থেকে যাচাই করে দেখিয়ে দেব।\n\n"
    "⚠️ সতর্কতা — টোকেন আর গেস্ট ফাইল দুটোই অ্যাকাউন্টের চাবি:\n"
    "• আমি এগুলো কখনো সংরক্ষণ করি না। শুধু এই একবারের কাজে মেমরিতে "
    "থাকে, কাজ শেষ হলেই মুছে যায়।\n"
    "• পাঠানোর পরপরই এই চ্যাট থেকে টোকেন/ফাইলের মেসেজটি নিজে ডিলিট "
    "করে দিন।\n"
    "• চাবি আর কাউকে দেবেন না — যার হাতে চাবি, অ্যাকাউন্ট তার হাতে।"
)

ACCOUNT_OK_TEXT = (
    "✅ অ্যাকাউন্ট পাওয়া গেছে:\n"
    "👤 {name}\n"
    "🆔 UID: {account_id}\n\n"
    "এবার আপনার বায়োর লেখাটি ঠিক যেমন চান তেমন করে পাঠান "
    "(সর্বোচ্চ ৫০ অক্ষর, ফরম্যাট কোডসহ)।\n"
    "ফরম্যাট কোড চলবে: [RRGGBB] রঙ, [B] বোল্ড, [I] ইটালিক, "
    "[U] আন্ডারলাইন, [C] গ্লো।\n"
    "বাতিল করতে /cancel পাঠান।"
)

NOT_A_TOKEN_TEXT = (
    "আমি এটি বুঝতে পারিনি। শুরু করতে আপনার Free Fire *access token* "
    "টেক্সট হিসেবে পাঠান, অথবা *guest100067.dat* ফাইলটি ডকুমেন্ট "
    "হিসেবে পাঠান। সাহায্যের জন্য /start দেখুন।"
)

# user_id -> {"jwt", "base", "account_id", "name", "exp"}
sessions: dict[int, dict] = {}
# user_id -> unix time of the last credential attempt
last_attempt: dict[int, float] = {}


def _wipe(user_id: int) -> None:
    sessions.pop(user_id, None)


def _cooldown_left(user_id: int) -> int:
    left = COOLDOWN - (time.time() - last_attempt.get(user_id, 0.0))
    return int(left) + 1 if left > 0 else 0


def _stage_fail_text(err: FlowError) -> str:
    stage = STAGE_BN.get(err.stage, err.stage)
    return (
        f"❌ কাজটি হয়নি — ধাপ: *{stage}*।\n"
        "টোকেন/ফাইলটি ঠিক আছে কিনা দেখে কিছুক্ষণ পর আবার চেষ্টা করুন। "
        "বারবার ব্যর্থ হলে অ্যাকাউন্টের চাবি বদলে গেছে হতে পারে।"
    )


async def _begin_flow(update: Update, user_id: int, resolver, *args) -> None:
    """Run a credential resolver (token or guest) and open a bio session."""
    left = _cooldown_left(user_id)
    if left > 0:
        await update.message.reply_text(
            f"⏳ একটু অপেক্ষা করুন — আবার চেষ্টা করতে {left} সেকেন্ড বাকি।")
        return
    last_attempt[user_id] = time.time()
    _wipe(user_id)
    await update.message.reply_text("⏳ অ্যাকাউন্টে লগইন করা হচ্ছে…")
    try:
        res = await asyncio.to_thread(resolver, *args)
    except FlowError as err:
        logger.info("user %s flow failed at stage %s (%s)",
                    user_id, err.stage, err.detail)                    
        await update.message.reply_text(_stage_fail_text(err))
        return
    account_id = int(res["account_id"])
    name = None      
    try:
        prof = await asyncio.to_thread(
            ff_flow.fetch_profile, res["url"], res["jwt"], account_id)
        name = prof.get("name")
    except FlowError:
        name = None
    sessions[user_id] = {
        "jwt": res["jwt"],
        "base": res["url"],
        "account_id": account_id,
        "name": name,
        "exp": time.time() + SESSION_TTL,
    }
    logger.info("user %s session opened for account %s", user_id, account_id)
    await update.message.reply_text(
        ACCOUNT_OK_TEXT.format(name=name or "(নাম পড়া যায়নি)",
                               account_id=account_id))


def _validate_bio(text: str) -> str | None:
    if not text.strip():
        return "বায়ো খালি পাঠানো যাবে না। আপনার বায়োর লেখাটি পাঠান।"
    if len(text) > MAX_BIO_CHARS:
        return (f"বায়ো বেশি লম্বা: {len(text)} অক্ষর, সার্ভার সর্বোচ্চ "
                f"{MAX_BIO_CHARS} নেয়। প্রতিটি রঙের কোড (যেমন [FF0000]) ৮ অক্ষর "
                f"খায়, তাই কোড কমিয়ে বা লেখা ছোট করে আবার পাঠান।")
    if len(text.split("\n")) > MAX_BIO_LINES:
        return f"বায়োতে সর্বোচ্চ {MAX_BIO_LINES} লাইন রাখা যাবে।"
    return None


async def _handle_bio(update: Update, user_id: int, sess: dict,
                      text: str) -> None:
    err = _validate_bio(text)
    if err:
        await update.message.reply_text("⚠️ " + err)
        return
    await update.message.reply_text("⏳ বায়ো বসানো হচ্ছে…")
    jwt, base, account_id = sess["jwt"], sess["base"], sess["account_id"]
    try:
        await asyncio.to_thread(ff_flow.set_bio, base, jwt, text)
    except FlowError as flow_err:
        _wipe(user_id)
        logger.info("user %s setbio failed at stage %s (%s)",
                    user_id, flow_err.stage, flow_err.detail)
        await update.message.reply_text(_stage_fail_text(flow_err))
        return
    verified = False
    shown = None
    try:
        prof = await asyncio.to_thread(
            ff_flow.fetch_profile, base, jwt, account_id)
        shown = prof.get("bio")
        verified = shown == text
    except FlowError:
        verified = False
    if not verified:
        verified = await asyncio.to_thread(
            ff_flow.bio_is_on_profile, base, jwt, account_id, text)
        if verified:
            shown = text
    _wipe(user_id)
    logger.info("user %s bio flow done, verified=%s", user_id, verified)
    if verified:
        await update.message.reply_text(
            "✅ হয়ে গেছে! প্রোফাইল আবার পড়ে যাচাই করা হয়েছে — "
            "আপনার অ্যাকাউন্টে এখন এই বায়োটি আছে:\n\n" + (shown or text))
    else:
        await update.message.reply_text(
            "ℹ️ বায়ো বসানোর অনুরোধ সার্ভার গ্রহণ করেছে, কিন্তু প্রোফাইল "
            "আবার পড়ে এখনই মিলিয়ে দেখা যায়নি। গেমে ঢুকে প্রোফাইলে "
            "একবার দেখে নিন। সেশন মুছে দেওয়া হয়েছে।")


async def on_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or update.message.chat.type != ChatType.PRIVATE:
        return
    _wipe(update.message.from_user.id)
    await update.message.reply_text(START_TEXT)


async def on_cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or update.message.chat.type != ChatType.PRIVATE:
        return
    _wipe(update.message.from_user.id)
    await update.message.reply_text(
        "🚫 সেশন বাতিল করা হয়েছে। আবার শুরু করতে /start পাঠান।")


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or msg.chat.type != ChatType.PRIVATE or not msg.text:
        return
    user_id = msg.from_user.id
    sess = sessions.get(user_id)
    if sess and time.time() > sess["exp"]:
        _wipe(user_id)
        sess = None
        await msg.reply_text(
            "⌛ আগের সেশনের সময় শেষ। আবার টোকেন বা গেস্ট ফাইল পাঠান।")
    if sess:
        await _handle_bio(update, user_id, sess, msg.text)
        return
    token = msg.text.strip()
    if len(token) < 20 or len(token) > 512 or any(c.isspace() for c in token):
        await msg.reply_text(NOT_A_TOKEN_TEXT)
        return
    await msg.reply_text(
        "🔑 টোকেন পেয়েছি। এখনই এই টোকেনের মেসেজটি চ্যাট থেকে ডিলিট "
        "করে দিন — টোকেন মানেই অ্যাকাউন্টের চাবি।")
    await _begin_flow(update, user_id, ff_flow.resolve_from_token, token)


async def on_document(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or msg.chat.type != ChatType.PRIVATE or not msg.document:
        return
    user_id = msg.from_user.id
    doc = msg.document
    fname = (doc.file_name or "").lower()
    if not (fname.endswith(".dat") or fname.endswith(".json")):
        await msg.reply_text(
            "⚠️ শুধু *guest100067.dat* ফাইলটি ডকুমেন্ট হিসেবে পাঠান।")
        return
    if doc.file_size and doc.file_size > MAX_DAT_BYTES:
        await msg.reply_text("⚠️ ফাইলটি অস্বাভাবিক বড় — এটি গেস্ট ফাইল নয়।")
        return
    await msg.reply_text(
        "📄 গেস্ট ফাইল পেয়েছি। এখনই এই ফাইলের মেসেজটি চ্যাট থেকে "
        "ডিলিট করে দিন — ফাইলটিতে অ্যাকাউন্টের চাবি আছে।")
    raw = None
    last_err: Exception | None = None
    for attempt in range(3):
        try:
            tg_file = await context.bot.get_file(doc.file_id)
            raw = await tg_file.download_as_bytearray()
            break
        except Exception as err:  # proxy hiccups are common; retry a few times
            last_err = err
            if attempt < 2:
                await asyncio.sleep(2 * (attempt + 1))
    if raw is None:
        logger.info("user %s document download failed (%s)",
                    user_id, type(last_err).__name__ if last_err else "?")
        await msg.reply_text("❌ ফাইলটি ডাউনলোড করা যায়নি। আবার পাঠান।")
        return
    try:
        uid, password = ff_flow.parse_guest_dat(bytes(raw))
    except FlowError as err:
        await msg.reply_text(_stage_fail_text(err))
        return
    finally:
        raw = bytearray()  # drop the downloaded bytes as early as possible
    await _begin_flow(update, user_id, ff_flow.resolve_from_guest,
                      uid, password)


async def _post_init(app: Application) -> None:
    me = await app.bot.get_me()
    logger.info("polling as @%s", me.username)


def main() -> None:
    # GitHub Actions (and any plain deployment) passes the token via the
    # BOT_TOKEN secret env var. On the VM there is no BOT_TOKEN, so fall
    # back to the dynamic_credentials surrogate for the registered
    # custom.telegram-bot-ffbio connection, exactly as before.
    token = (os.environ.get("BOT_TOKEN") or "").strip()
    if not token:
        if dynamic_credential_entry is None:
            logger.error("BOT_TOKEN is not set and dynamic_credentials "
                         "is unavailable in this environment")
            raise SystemExit(1)
        try:
            entry = dynamic_credential_entry(CREDENTIAL)
            token = str(entry["surrogate"]).strip()
        except DynamicCredentialError as err:
            logger.error("bot token surrogate unavailable: %s", err)
            raise SystemExit(1)
    app = (
        Application.builder()
        .token(token)
        .post_init(_post_init)
        .connect_timeout(15)
        .read_timeout(30)
        .write_timeout(30)
        .pool_timeout(10)
        .get_updates_connect_timeout(15)
        .get_updates_read_timeout(60)
        .build()
    )
    app.add_handler(CommandHandler("start", on_start))
    app.add_handler(CommandHandler("help", on_start))
    app.add_handler(CommandHandler("cancel", on_cancel))
    app.add_handler(MessageHandler(filters.Document.ALL, on_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    logger.info("bio bot starting (polling)")
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
