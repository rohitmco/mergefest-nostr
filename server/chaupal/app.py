"""The web server: the relay's WebSocket plus a few HTTP endpoints.

Run it with:

    uvicorn chaupal.app:create_app --factory --reload
"""

import asyncio
import json
import os
import time
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from . import __version__
from .auth import pubkey_from_header
from .calendar import CALENDAR_KINDS, build_ics
from .config import Settings
from .events import HEX_64, check_event
from .relay import Relay
from .scheduler import Scheduler
from .store import Store


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = Store(settings.db_path)
    relay = Relay(store, settings)
    scheduler = Scheduler(store, relay)
    outbox_stop = asyncio.Event()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        task = asyncio.create_task(scheduler.run())
        outbox_task = asyncio.create_task(relay.run_outbox(outbox_stop))
        checkpoint_task = asyncio.create_task(checkpoint_loop(store, settings, outbox_stop))
        try:
            yield
        finally:
            scheduler.stop()
            outbox_stop.set()
            await task
            await outbox_task
            await checkpoint_task
            store.close()

    app = FastAPI(title="Chaupal", version=__version__, lifespan=lifespan)
    app.state.settings = settings
    app.state.store = store
    app.state.relay = relay
    app.state.scheduler = scheduler

    # Nostr apps on other sites need to read nostr.json and the relay info (NIP-05, NIP-11).
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"])

    @app.websocket("/")
    async def websocket(websocket: WebSocket):
        await relay.serve(websocket)

    @app.get("/")
    async def home(request: Request):
        # Nostr clients ask for the relay information document with this header (NIP-11).
        if "application/nostr+json" in request.headers.get("accept", ""):
            return JSONResponse(relay_info(settings), media_type="application/nostr+json")
        return PlainTextResponse(
            f"{settings.name} is a Nostr relay. Connect to it with a Nostr app over WebSocket.\n"
        )

    @app.get("/.well-known/nostr.json")
    async def nostr_json(name: str | None = None):
        # Maps handles to keys, so "quizclub@this-server" can be checked (NIP-05).
        if name is None:
            members = store.members()
        else:
            member = store.member_by_handle(name.lower())
            members = [member] if member else []
        return {"names": {m["handle"]: m["pubkey"] for m in members}}

    @app.get("/api/transparency/head")
    async def transparency_head(from_size: int | None = None):
        if from_size is not None:
            try:
                return store.tree_head_with_consistency_proof(from_size) or {"status": "awaiting"}
            except ValueError as error:
                raise HTTPException(400, str(error)) from error
        return store.latest_tree_head() or {"status": "awaiting"}

    @app.get("/api/transparency/{event_id}")
    async def transparency_proof(event_id: str):
        proof = store.transparency_proof(event_id)
        if proof is None:
            legacy = store.db.execute(
                "SELECT 1 FROM legacy_events WHERE event_id=?", (event_id,)
            ).fetchone()
            event = store.db.execute(
                "SELECT pubkey,kind FROM events WHERE id=?", (event_id,)
            ).fetchone()
            member = store.member(event["pubkey"]) if event else None
            if (
                legacy
                and event
                and (
                    event["kind"] != 1
                    or member
                    and member["role"] in ("club", "bhawan", "department")
                )
            ):
                return {"status": "legacy"}
            return {"status": "unsupported" if event else "missing"}
        entry = proof.get("entry")
        if (
            entry
            and entry["first_seen_at"] - entry["created_at"]
            > settings.transparency_backdate_threshold_seconds
        ):
            proof["timestamp_discrepancy"] = True
        else:
            proof["timestamp_discrepancy"] = False
        return proof

    @app.post("/api/scheduled")
    async def schedule_post(request: Request):
        pubkey, problem = pubkey_from_header(
            request.headers.get("authorization"), str(request.url), "POST"
        )
        if not pubkey:
            return JSONResponse({"error": problem}, 401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        event = body.get("event") if isinstance(body, dict) else None
        publish_at = body.get("publish_at") if isinstance(body, dict) else None
        supersedes = body.get("supersedes") if isinstance(body, dict) else None
        if (
            not isinstance(event, dict)
            or isinstance(publish_at, bool)
            or not isinstance(publish_at, int)
        ):
            return JSONResponse({"error": "send event and integer publish_at"}, 400)
        if supersedes is not None and (
            not isinstance(supersedes, str) or not HEX_64.fullmatch(supersedes)
        ):
            return JSONResponse({"error": "supersedes must be a 64-character event id"}, 400)
        if event.get("pubkey") != pubkey:
            return JSONResponse({"error": "authenticated key must match event author"}, 403)
        problem = check_event(event, settings.max_future_seconds)
        if problem:
            return JSONResponse({"error": problem}, 400)
        if len(json.dumps(event, ensure_ascii=False).encode("utf-8")) > settings.max_message_bytes:
            return JSONResponse({"error": "event is too big"}, 413)
        now = int(time.time())
        if publish_at <= now or publish_at > now + settings.scheduled_max_horizon_seconds:
            return JSONResponse({"error": "publish_at is outside the scheduling horizon"}, 400)
        if not store.member(pubkey):
            return JSONResponse({"error": "only members can schedule posts"}, 403)
        try:
            created = store.schedule_event(
                event, publish_at, now, settings.scheduled_max_pending_per_author, supersedes
            )
        except ValueError as error:
            return JSONResponse({"error": str(error)}, 409)
        return JSONResponse({"id": event["id"], "publish_at": publish_at}, 201 if created else 200)

    @app.get("/api/scheduled")
    async def scheduled_posts(request: Request):
        pubkey, problem = pubkey_from_header(
            request.headers.get("authorization"), str(request.url), "GET"
        )
        if not pubkey:
            return JSONResponse({"error": problem}, 401)
        return {"scheduled": store.scheduled_events_for_author(pubkey)}

    @app.delete("/api/scheduled/{event_id}")
    async def cancel_scheduled(event_id: str, request: Request):
        pubkey, problem = pubkey_from_header(
            request.headers.get("authorization"), str(request.url), "DELETE"
        )
        if not pubkey:
            return JSONResponse({"error": problem}, 401)
        status = store.cancel_schedule(event_id, pubkey, int(time.time()))
        if status in ("missing", "published", "rejected", "publishing"):
            return JSONResponse(
                {"error": "schedule not found or no longer cancellable"},
                404 if status == "missing" else 409,
            )
        return {"status": status}

    @app.get("/api/members")
    async def members_list():
        return {
            "members": [
                {"pubkey": m["pubkey"], "handle": m["handle"], "role": m["role"]}
                for m in store.members()
            ]
        }

    @app.get("/calendar/{handle}.ics")
    async def calendar_feed(handle: str):
        member = store.member_by_handle(handle.strip().lower())
        if not member:
            return PlainTextResponse("Member not found.\n", status_code=404)

        display_name = member["handle"]
        profiles = store.query([{"authors": [member["pubkey"]], "kinds": [0], "limit": 1}], 1)
        if profiles:
            try:
                profile_data = json.loads(profiles[0]["content"])
                if isinstance(profile_data, dict) and isinstance(profile_data.get("name"), str):
                    display_name = profile_data["name"].strip() or display_name
            except ValueError:
                pass

        events = store.query(
            [{"authors": [member["pubkey"]], "kinds": list(CALENDAR_KINDS)}],
            settings.max_limit,
        )
        ics = build_ics(events, calendar_name=f"{display_name} ({settings.name})")
        return Response(
            content=ics,
            media_type="text/calendar; charset=utf-8",
            headers={"Content-Disposition": f'inline; filename="{member["handle"]}.ics"'},
        )

    @app.post("/api/join")
    async def join(request: Request):
        if not settings.open_join:
            return JSONResponse({"error": "joining is turned off on this server"}, 403)

        pubkey, problem = pubkey_from_header(
            request.headers.get("authorization"), str(request.url), "POST"
        )
        if not pubkey:
            return JSONResponse({"error": problem}, 401)

        try:
            body = await request.json()
        except ValueError:
            body = None
        handle = body.get("handle") if isinstance(body, dict) else None
        if not isinstance(handle, str):
            return JSONResponse({"error": 'send a JSON body like {"handle": "meera"}'}, 400)

        try:
            store.add_member(pubkey, handle.strip().lower(), check_protected=True)
        except ValueError as error:
            return JSONResponse({"error": str(error)}, 409)
        return JSONResponse(store.member(pubkey), 201)

    async def require_admin(request: Request):
        pubkey, _ = pubkey_from_header(
            request.headers.get("authorization"), str(request.url), request.method, exact_url=True
        )
        if not pubkey or pubkey not in settings.admins:
            raise HTTPException(403, "admin access required")

    admin = APIRouter(prefix="/api/admin", dependencies=[Depends(require_admin)])

    @admin.get("/reports")
    async def reports():
        return JSONResponse(store.reported_posts(), headers={"Cache-Control": "no-store"})

    async def change_visibility(post_id: str, hidden: bool, request: Request):
        actor, _ = pubkey_from_header(
            request.headers.get("authorization"), str(request.url), request.method, exact_url=True
        )
        if not actor or actor not in settings.admins:
            raise HTTPException(403, "admin access required")
        if not store.set_hidden(post_id, hidden, actor):
            raise HTTPException(404, "post not found")
        await relay.visibility_changed()
        return {"id": post_id, "hidden": hidden}

    @admin.post("/posts/{post_id}/hide")
    async def hide(post_id: str, request: Request):
        return await change_visibility(post_id, True, request)

    @admin.post("/posts/{post_id}/unhide")
    async def unhide(post_id: str, request: Request):
        return await change_visibility(post_id, False, request)

    app.include_router(admin)
    return app


async def checkpoint_loop(store: Store, settings: Settings, stop: asyncio.Event) -> None:
    """Publish signed tree heads after commits on a configurable time/entry cadence."""
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=5)
            continue
        except TimeoutError:
            pass
        seed = os.getenv("CHAUPAL_TRANSPARENCY_SIGNING_KEY")
        if not seed:
            continue
        count = store.db.execute("SELECT count(*) FROM transparency_entries").fetchone()[0]
        latest = store.latest_tree_head()
        due_by_size = (
            count - (latest["tree_size"] if latest else 0)
            >= settings.transparency_checkpoint_entries
        )
        due_by_time = (
            not latest
            or int(time.time()) - latest["timestamp"] >= settings.transparency_checkpoint_seconds
        )
        if count and (due_by_size or due_by_time):
            try:
                store.save_tree_head(seed)
            except (ValueError, ImportError, OSError):
                # Keep serving posts if deployment secret/dependency configuration is wrong.
                continue


def relay_info(settings: Settings) -> dict:
    return {
        "name": settings.name,
        "description": settings.description,
        "software": "https://github.com/IMGIITRoorkee/mergefest-nostr",
        "version": __version__,
        "supported_nips": [1, 5, 9, 11, 52, 78, 98],
        "limitation": {
            "max_message_length": settings.max_message_bytes,
            "max_limit": settings.max_limit,
            "restricted_writes": True,
        },
    }
