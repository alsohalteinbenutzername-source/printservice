
# cu-done:
# - Removed connector downloads and pairing; the backend limits direct printer
#   requests to http://octopi.local.
# - Added printer connection editing with a test-before-save flow and clearer
#   online, offline, authentication, and reconnect states.
# - Added an authenticated webcam stream proxy, readable printer/job/file
#   summaries, webcam orientation from OctoPrint settings, and persistent
#   manual-start/scheduled-print history.
# - Built the Docker app image and smoke-checked app imports and scheduled
#   history persistence in an isolated container.
# cu-risks:
# - Printer API keys are stored as plaintext in SQLite; protect the app data
#   volume and backups.
# - The webcam proxy and printer controls have not been verified against a live
#   OctoPrint webcam/device after these changes.
# - Public deployment with a real domain, HTTPS, backups, and server-side
#   octopi.local resolution has not been exercised end to end.
# cu-goals:
# - Verify webcam streaming and printer operations with a real device.
# - Deploy the public Docker profile on Debian and verify HTTPS, persistence,
#   backup/restore, and octopi.local connectivity from the container.
# - Check scheduled-print behavior across network outages and local DST changes.




import asyncio
import json
import sqlite3
from collections.abc import Callable
from datetime import datetime
from math import isfinite
from typing import Any
from urllib.parse import quote

import requests
from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from nicegui import app, events, ui
from auth_storage import (
    MAX_SCHEDULED_FILE_SIZE,
    PASSWORD_MAX_LENGTH,
    account_exists,
    cancel_scheduled_print,
    create_account,
    create_scheduled_print,
    delete_printer,
    get_print_history,
    get_scheduled_prints,
    get_printers,
    record_print_history,
    save_printer,
    verify_account,
)
from security import AUTH_RATE_LIMITS, SlidingWindowRateLimiter
from scheduled_prints import run_scheduled_print_worker
from test import OctoPrintClient


auth_rate_limiter = SlidingWindowRateLimiter(AUTH_RATE_LIMITS)


@app.on_startup
def start_background_workers() -> None:
    asyncio.create_task(run_scheduled_print_worker())


@app.middleware("http")
async def require_login(request: Request, call_next: Callable[..., Any]) -> Any:
    path = request.url.path
    public_paths = {
        "/about",
        "/login",
        "/signup",
        "/auth/login",
        "/auth/register",
        "/favicon.ico",
        "/health",
    }
    if path in public_paths or path.startswith("/_nicegui"):
        return await call_next(request)
    if request.session.get("authenticated") is True:
        return await call_next(request)
    if request.method == "GET":
        return RedirectResponse("/about", status_code=303)
    return JSONResponse({"detail": "Authentication required."}, status_code=401)


@app.middleware("http")
async def limit_auth_requests(
    request: Request,
    call_next: Callable[..., Any],
) -> Any:
    if request.method == "POST" and request.url.path in AUTH_RATE_LIMITS:
        client_ip = request.client.host if request.client else "unknown"
        retry_after = auth_rate_limiter.check(client_ip, request.url.path)
        if retry_after:
            return JSONResponse(
                {"detail": "Too many attempts. Please try again later."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
    return await call_next(request)


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/printer/webcam")
async def printer_webcam_stream(request: Request) -> Any:
    username = request.session.get("username")
    printer_name = request.query_params.get("name", "")
    if not isinstance(username, str) or not username or not printer_name:
        return JSONResponse({"detail": "Printer not found."}, status_code=404)
    try:
        saved_printers = await asyncio.to_thread(get_printers, username)
        saved = next(
            (entry for entry in saved_printers if entry[0] == printer_name),
            None,
        )
        if saved is None or saved[3]:
            return JSONResponse({"detail": "Printer not found."}, status_code=404)
        client = OctoPrintClient(saved[1], saved[2])
        stream = await asyncio.to_thread(client.open_webcam_stream)
    except ValueError as error:
        return JSONResponse({"detail": str(error)}, status_code=400)
    except requests.HTTPError as error:
        status_code = error.response.status_code if error.response else None
        return JSONResponse(
            {"detail": f"OctoPrint refused the webcam stream (HTTP {status_code})."},
            status_code=502,
        )
    except requests.RequestException:
        return JSONResponse(
            {"detail": "Could not connect to the OctoPrint webcam."},
            status_code=502,
        )
    except sqlite3.Error:
        return JSONResponse({"detail": "Could not load this printer."}, status_code=500)

    def stream_chunks():
        try:
            for chunk in stream.iter_content(chunk_size=8192):
                if chunk:
                    yield chunk
        finally:
            stream.close()

    return StreamingResponse(
        stream_chunks(),
        headers={
            "Content-Type": stream.headers.get(
                "Content-Type",
                "application/octet-stream",
            ),
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/auth/login")
async def authenticate(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        return JSONResponse(
            {"detail": "Invalid username or password."},
            status_code=400,
        )
    username = payload.get("username", "") if isinstance(payload, dict) else ""
    password = payload.get("password", "") if isinstance(payload, dict) else ""
    if not isinstance(username, str) or not isinstance(password, str):
        return JSONResponse(
            {"detail": "Invalid username or password."},
            status_code=401,
        )
    if len(password) > PASSWORD_MAX_LENGTH:
        return JSONResponse(
            {"detail": "Invalid username or password."},
            status_code=401,
        )

    if not verify_account(username, password):
        return JSONResponse(
            {"detail": "Invalid username or password."},
            status_code=401,
        )

    request.session["authenticated"] = True
    request.session["username"] = username.strip().casefold()
    return JSONResponse({"ok": True})


@app.post("/auth/register")
async def register(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        return JSONResponse(
            {"detail": "Enter a username and password to create your account."},
            status_code=400,
        )
    if not isinstance(payload, dict):
        return JSONResponse(
            {"detail": "Enter a username and password to create your account."},
            status_code=400,
        )

    username = payload.get("username", "")
    password = payload.get("password", "")
    password_confirmation = payload.get("password_confirmation", "")
    if not all(
        isinstance(value, str)
        for value in (username, password, password_confirmation)
    ):
        return JSONResponse(
            {"detail": "Enter a username and password to create your account."},
            status_code=400,
        )
    if password != password_confirmation:
        return JSONResponse(
            {"detail": "The passwords do not match."},
            status_code=400,
        )

    try:
        created = create_account(username, password)
    except ValueError as error:
        return JSONResponse({"detail": str(error)}, status_code=400)
    if not created:
        return JSONResponse(
            {"detail": "That username is already taken. Choose another."},
            status_code=409,
        )

    request.session["authenticated"] = True
    request.session["username"] = username.strip().casefold()
    return JSONResponse({"ok": True})


@app.post("/auth/logout")
async def end_session(request: Request) -> JSONResponse:
    request.session.clear()
    return JSONResponse({"ok": True})


@ui.page("/about")
def about_page() -> None:
    ui.colors(primary="#9b5cff", secondary="#230ee0", accent="#31d7f5")
    ui.add_css("""
        html { scroll-behavior: smooth; }
        body {
            min-height: 100vh;
            background:
                radial-gradient(ellipse at 8% 8%, rgba(49, 215, 245, .14), transparent 34%),
                radial-gradient(ellipse at 88% 18%, rgba(155, 92, 255, .18), transparent 35%),
                radial-gradient(ellipse at 50% 70%, rgba(35, 14, 224, .12), transparent 42%),
                #080b14 fixed !important;
            color: #e7ecff;
            font-family: Inter, ui-sans-serif, system-ui, sans-serif;
        }
        .about-page { width: min(76rem, calc(100vw - 2rem)); margin: 0 auto; padding: 1rem 0 3rem; }
        .about-nav {
            position: sticky; top: 0; z-index: 5; padding: .8rem 1rem;
            border: 1px solid rgba(143, 160, 205, .14); border-radius: 1rem;
            background: rgba(8, 11, 20, .76); backdrop-filter: blur(18px);
        }
        .about-brand { display: flex; align-items: center; gap: .65rem; color: #f4f6ff; font-size: 1.05rem; font-weight: 800; letter-spacing: -.03em; }
        .about-brand-icon {
            display: grid; width: 2.35rem; height: 2.35rem; place-items: center; color: #080b14;
            background: linear-gradient(135deg, #31d7f5, #9b5cff); border-radius: .75rem;
            box-shadow: 0 0 24px rgba(49, 215, 245, .25);
        }
        .about-hero { min-height: 35rem; padding: 4.5rem 0 3.5rem; }
        .about-hero-copy { max-width: 42rem; flex: 1 1 25rem; animation: about-rise .75s cubic-bezier(.2, .75, .25, 1) both; }
        .about-eyebrow {
            display: inline-flex; align-items: center; gap: .5rem; padding: .45rem .75rem;
            color: #b6f4ff; background: rgba(49, 215, 245, .08); border: 1px solid rgba(49, 215, 245, .22);
            border-radius: 999px; font-size: .76rem; font-weight: 700; letter-spacing: .04em;
        }
        .about-eyebrow .q-icon { color: #31d7f5; }
        .about-title { color: #f4f6ff; font-size: clamp(3rem, 6vw, 5.3rem); font-weight: 850; letter-spacing: -.07em; line-height: .99; }
        .about-title-accent {
            color: transparent; background: linear-gradient(100deg, #31d7f5 4%, #9b5cff 58%, #ff70db 100%);
            background-clip: text; -webkit-background-clip: text;
        }
        .about-copy { max-width: 36rem; color: #aab6d4 !important; font-size: 1.04rem; line-height: 1.8; }
        .about-primary.q-btn {
            min-height: 3.2rem; padding: 0 1.35rem; border-radius: .85rem;
            box-shadow: 0 0 32px rgba(155, 92, 255, .28); font-weight: 750;
            transition: transform .2s ease, box-shadow .2s ease;
        }
        .about-primary.q-btn:hover { transform: translateY(-2px); box-shadow: 0 0 42px rgba(49, 215, 245, .32); }
        .about-secondary.q-btn { min-height: 3.2rem; color: #dce5ff; border-color: rgba(143, 160, 205, .3); border-radius: .85rem; }
        .about-trust, .about-muted { color: #8996b6 !important; font-size: .82rem; }
        .about-preview-wrap { position: relative; flex: 1 1 24rem; min-width: 0; padding: 1.25rem; animation: about-rise .9s .12s cubic-bezier(.2, .75, .25, 1) both; }
        .about-preview-glow {
            position: absolute; inset: 12% 4%; z-index: 0;
            background: linear-gradient(135deg, rgba(49, 215, 245, .3), rgba(155, 92, 255, .38));
            filter: blur(60px); opacity: .7; animation: about-glow 7s ease-in-out infinite alternate;
        }
        .about-preview {
            position: relative; z-index: 1; overflow: hidden; padding: 1.15rem; color: #e7ecff;
            background: linear-gradient(145deg, rgba(22, 29, 49, .98), rgba(12, 16, 29, .98));
            border: 1px solid rgba(143, 160, 205, .24); border-radius: 1.25rem;
            box-shadow: 0 28px 80px rgba(0, 0, 0, .45);
            transform: perspective(1100px) rotateY(-5deg) rotateX(2deg);
            transition: transform .45s cubic-bezier(.2, .75, .25, 1);
        }
        .about-preview:hover { transform: perspective(1100px) rotateY(0) rotateX(0) translateY(-4px); }
        .about-window-dots { color: #71809f; font-size: .7rem; letter-spacing: .12em; }
        .about-printer-visual {
            display: grid; min-height: 11rem; place-items: center; margin: .8rem 0; overflow: hidden;
            background:
                radial-gradient(circle at 50% 62%, rgba(49, 215, 245, .12), transparent 42%),
                linear-gradient(rgba(143, 160, 205, .035) 1px, transparent 1px),
                linear-gradient(90deg, rgba(143, 160, 205, .035) 1px, transparent 1px), rgba(6, 9, 18, .62);
            background-size: auto, 24px 24px, 24px 24px, auto;
            border: 1px solid rgba(143, 160, 205, .12); border-radius: .9rem;
        }
        .about-printer-visual .q-icon { color: #53dff4; filter: drop-shadow(0 0 20px rgba(49, 215, 245, .42)); animation: about-float 4s ease-in-out infinite; }
        .about-preview-label, .about-card-title { color: #f4f6ff !important; font-weight: 750; }
        .about-status { color: #85f1c0 !important; font-size: .78rem; font-weight: 700; }
        .about-metric { padding: .8rem; background: rgba(6, 9, 18, .58); border: 1px solid rgba(143, 160, 205, .12); border-radius: .8rem; }
        .about-section { padding: 4rem 0; scroll-margin-top: 6rem; }
        .about-section-heading { max-width: 43rem; margin: 0 auto 2.25rem; text-align: center; }
        .about-section-title { color: #f4f6ff; font-size: clamp(2rem, 4vw, 3.1rem); font-weight: 800; letter-spacing: -.055em; line-height: 1.08; }
        .about-section-copy { max-width: 38rem; margin: .85rem auto 0; color: #aab6d4 !important; line-height: 1.75; }
        .about-feature-grid, .about-workflow { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; }
        .about-card {
            min-height: 13rem; padding: 1.4rem; color: #e7ecff;
            background: linear-gradient(145deg, rgba(18, 24, 42, .88), rgba(11, 15, 28, .9));
            border: 1px solid rgba(115, 137, 190, .19); border-radius: 1.1rem;
            transition: transform .25s ease, border-color .25s ease, box-shadow .25s ease; animation: about-rise .7s both;
        }
        .about-card:hover { transform: translateY(-5px); border-color: rgba(49, 215, 245, .38); box-shadow: 0 18px 42px rgba(0, 0, 0, .22); }
        .about-card:nth-child(2), .about-step:nth-child(2) { animation-delay: .1s; }
        .about-card:nth-child(3), .about-step:nth-child(3) { animation-delay: .2s; }
        .about-feature-icon { display: grid; width: 2.8rem; height: 2.8rem; place-items: center; color: #8beeff; background: rgba(49, 215, 245, .1); border: 1px solid rgba(49, 215, 245, .16); border-radius: .85rem; }
        .about-card-copy { color: #aab6d4 !important; line-height: 1.7; }
        .about-step { min-height: 12rem; padding: 1.4rem; background: rgba(15, 20, 36, .56); border: 1px solid rgba(115, 137, 190, .17); border-radius: 1.1rem; animation: about-rise .7s both; }
        .about-step-number { color: #31d7f5; font-size: .8rem; font-weight: 800; letter-spacing: .12em; }
        .about-cta {
            overflow: hidden; padding: clamp(2rem, 5vw, 3.5rem); text-align: center;
            background: radial-gradient(ellipse at 10% 0%, rgba(49, 215, 245, .13), transparent 42%), radial-gradient(ellipse at 90% 100%, rgba(155, 92, 255, .18), transparent 45%), rgba(15, 20, 36, .74);
            border: 1px solid rgba(143, 160, 205, .2); border-radius: 1.4rem;
        }
        .about-footer { padding: 2rem 0 .5rem; color: #8996b6 !important; font-size: .82rem; }
        @keyframes about-rise { from { opacity: 0; transform: translateY(22px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes about-glow { from { transform: scale(.9); opacity: .45; } to { transform: scale(1.08); opacity: .8; } }
        @keyframes about-float { 0%, 100% { transform: translateY(0); } 50% { transform: translateY(-8px); } }
        @media (max-width: 760px) {
            .about-hero { min-height: 0; padding: 3.2rem 0 2.5rem; }
            .about-feature-grid, .about-workflow { grid-template-columns: 1fr; }
            .about-card, .about-step { min-height: 0; }
            .about-nav { padding: .65rem .75rem; }
            .about-anchor { display: none; }
            .about-preview { transform: none; }
        }
        @media (prefers-reduced-motion: reduce) {
            html { scroll-behavior: auto; }
            *, *::before, *::after { animation-duration: .01ms !important; animation-iteration-count: 1 !important; scroll-behavior: auto !important; transition-duration: .01ms !important; }
        }
    """)

    scroll_to_features = lambda: ui.run_javascript(
        "document.getElementById('about-features').scrollIntoView({behavior: 'smooth'});"
    )

    with ui.column().classes("about-page"):
        with ui.row().classes("about-nav w-full items-center justify-between"):
            with ui.row().classes("about-brand items-center"):
                with ui.element("span").classes("about-brand-icon"):
                    ui.icon("print")
                ui.label("Print-service")
            with ui.row().classes("items-center gap-1"):
                ui.button("Features", on_click=scroll_to_features).classes("about-anchor")
                ui.button(
                    "How it works",
                    on_click=lambda: ui.run_javascript(
                        "document.getElementById('about-workflow').scrollIntoView({behavior: 'smooth'});"
                    ),
                ).classes("about-anchor")
                ui.button("Sign in", on_click=lambda: ui.navigate.to("/login"))
                
        with ui.row().classes("about-hero w-full items-center gap-8 flex-wrap"):
            with ui.column().classes("about-hero-copy gap-5"):
                with ui.row().classes("about-eyebrow items-center"):
                    ui.icon("auto_awesome")
                    ui.label("The smarter home for your prints (vibecoded with India AI)")
                with ui.column().classes("gap-0"):
                    ui.label("Less setup.").classes("about-title")
                    ui.label("More printing.").classes("about-title about-title-accent")
                ui.label(
                    "Your go-to printing workspace").classes("about-copy")
                with ui.row().classes("items-center gap-3 flex-wrap"):
                    ui.button(
                        "Create your account", icon="arrow_forward",
                        on_click=lambda: ui.navigate.to("/signup"),
                    ).props("color=primary size=lg").classes("about-primary")
                    ui.button(
                        "Explore features", icon="expand_more", on_click=scroll_to_features,
                    ).props("outline").classes("about-secondary")
                ui.label("Free to get started - Your printer stays yours").classes("about-trust")

            with ui.element("div").classes("about-preview-wrap"):
                ui.element("div").classes("about-preview-glow")
                with ui.card().classes("about-preview w-full"):
                    with ui.row().classes("w-full items-center justify-between pb-3"):
                        ui.label("PRINT-SERVICE / WORKSPACE").classes("about-window-dots")
                        ui.icon("more_horiz").classes("about-muted")
                    with ui.row().classes("w-full items-center justify-between"):
                        with ui.column().classes("gap-0"):
                            ui.label("My printer").classes("about-preview-label")
                            ui.label("OctoPrint - Connected").classes("about-muted")
                        with ui.row().classes("items-center gap-1"):
                            ui.icon("fiber_manual_record").classes("text-green-400")
                            ui.label("ONLINE").classes("about-status")
                    with ui.row().classes("w-full gap-3"):
                        with ui.column().classes("about-metric col gap-1"):
                            with ui.row().classes("items-center gap-1"):
                                ui.icon("device_thermostat", size="sm").classes("text-cyan-300")
                                ui.label("NOZZLE").classes("about-window-dots")
                            ui.label("205 C").classes("about-preview-label")
                            ui.linear_progress(value=.68, color="cyan")
                        with ui.column().classes("about-metric col gap-1"):
                            with ui.row().classes("items-center gap-1"):
                                ui.icon("layers", size="sm").classes("text-purple-300")
                                ui.label("CURRENT JOB").classes("about-window-dots")
                            ui.label("Prototype-v4.gcode").classes("about-preview-label")
                            ui.linear_progress(value=.42, color="purple")
                    with ui.row().classes("w-full items-center justify-between pt-2"):
                        ui.label("Estimated time remaining").classes("about-muted")
                        ui.label("1h 24m").classes("about-preview-label")

        with ui.row().classes("w-full items-center justify-center gap-8 flex-wrap"):
            for icon_name, title, caption in (
                ("devices", "One workspace", "for all your printers"),
                ("cloud_upload", "Fast uploads", "from desktop or laptop"),
                ("tune", "Useful controls", "without the clutter"),
            ):
                with ui.row().classes("items-center gap-2"):
                    ui.icon(icon_name).classes("text-cyan-300")
                    with ui.column().classes("gap-0"):
                        ui.label(title).classes("about-preview-label")
                        ui.label(caption).classes("about-muted")

        with ui.column().classes("about-section w-full").props("id=about-features"):
            with ui.column().classes("about-section-heading items-center"):
                ui.label("Features").classes("about-section-title")
                ui.label(
                    "Spend less time hunting through menus and more time "
                    "making the things you planned to print."
                ).classes("about-section-copy")
            with ui.element("div").classes("about-feature-grid w-full"):
                for icon_name, title, description in (
                    ("hub", "All your printers, together", "Save OctoPrint connections and open the right printer from one organized workspace."),
                    ("upload_file", "Files to printer, faster", "Upload G-code from your device, browse stored files, and start a job in a few clear steps."),
                    ("monitor_heart", "Live status at a glance", "Check printer state, temperatures, progress, and essential controls while a job is running."),
                ):
                    with ui.card().classes("about-card"):
                        with ui.element("div").classes("about-feature-icon"):
                            ui.icon(icon_name)
                        ui.label(title).classes("about-card-title mt-4")
                        ui.label(description).classes("about-card-copy mt-2")

        with ui.column().classes("about-section w-full").props("id=about-workflow"):
            with ui.column().classes("about-section-heading items-center"):
                ui.label("A CLEARER WAY TO PRINT").classes("about-eyebrow")
                ui.label("From file to finished print.").classes("about-section-title")
                ui.label(
                    "Get set up once, then keep your everyday print workflow "
                    "simple and repeatable."
                ).classes("about-section-copy")
            with ui.element("div").classes("about-workflow w-full"):
                for number, icon_name, title, description in (
                    ("01", "add_link", "Connect", "Add your OctoPrint address and API key to create your private printer workspace."),
                    ("02", "description", "Choose a file", "Upload a G-code file or choose one already stored on your printer."),
                    ("03", "play_circle", "Start printing", "Check the job, start it, and keep an eye on progress from your dashboard."),
                ):
                    with ui.column().classes("about-step gap-3"):
                        ui.label(number).classes("about-step-number")
                        with ui.row().classes("items-center gap-2"):
                            ui.icon(icon_name).classes("text-cyan-300")
                            ui.label(title).classes("about-card-title")
                        ui.label(description).classes("about-card-copy")

        with ui.column().classes("about-cta w-full items-center gap-4"):
            ui.label("Ready when your next idea is.").classes("about-section-title")
            ui.label(
                "Create your workspace and bring your printer workflow together."
            ).classes("about-section-copy")
            ui.button(
                "Create your account", icon="arrow_forward",
                on_click=lambda: ui.navigate.to("/signup"),
            ).props("color=primary size=lg").classes("about-primary")

        with ui.row().classes("about-footer w-full items-center justify-between flex-wrap gap-3"):
            ui.label("Print-service - A clearer way to manage your prints")
            ui.button(
                "Back to top", icon="arrow_upward",
                on_click=lambda: ui.run_javascript("window.scrollTo({top: 0, behavior: 'smooth'});"),
            ).props("flat dense")


@ui.page("/login")
def login_page() -> None:
    session = ui.context.client.request.session
    if (
        session.get("authenticated") is True
        and isinstance(session.get("username"), str)
        and session.get("username")
    ):
        ui.navigate.to("/")
        return

    ui.colors(primary="#9b5cff", secondary="#230ee0", accent="#dd1313")
    ui.add_css("""
        body {
            background:
                radial-gradient(ellipse at 12% 0%, rgba(49, 215, 245, .16), transparent 38%),
                radial-gradient(ellipse at 88% 8%, rgba(255, 79, 216, .13), transparent 34%),
                #080b14 fixed !important;
            color: #e7ecff;
            font-family: Inter, ui-sans-serif, system-ui, sans-serif;
        }

        .login-card {
            width: min(28rem, calc(100vw - 2rem));
            padding: 2rem;
            color: #e7ecff;
            background: rgba(15, 20, 36, .92);
            border: 1px solid rgba(115, 137, 190, .25);
            border-radius: 1.25rem;
            box-shadow: 0 16px 48px rgba(0, 0, 0, .3);
        }

        .login-card .q-field {
            width: 100%;
        }
    """)

    is_setup = not account_exists()

    async def submit_authentication() -> None:
        endpoint = "/auth/register" if is_setup else "/auth/login"
        result = await ui.run_javascript(
            f"""
            (async () => {{
                const response = await fetch({json.dumps(endpoint)}, {{
                    method: 'POST',
                    headers: {{'Content-Type': 'application/json'}},
                    body: JSON.stringify({{
                        username: {json.dumps(username_input.value or '')},
                        password: {json.dumps(password_input.value or '')},
                        password_confirmation: {
                            json.dumps(password_confirmation_input.value or '')
                            if is_setup else "''"
                        }
                    }})
                }});
                return await response.json();
            }})()
            """,
            timeout=5.0,
        )
        if isinstance(result, dict) and result.get("ok") is True:
            ui.navigate.to("/")
            return
        message = (
            result.get("detail", "Unable to continue. Please try again.")
            if isinstance(result, dict)
            else "Unable to continue. Please try again."
        )
        login_error.set_text(message)

    with ui.column().classes("absolute-center items-center"):
        with ui.card().classes("login-card items-stretch"):
            ui.label("Print-service").classes("text-2xl text-white")
            ui.label(
                "Create your account"
                if is_setup
                else "Sign in to your printer workspace"
            ).classes("text-slate-400")
            username_input = ui.input("Username").props(
                "outlined autofocus autocomplete=username maxlength=32"
            ).classes("text-white")
            username_input.on(
                "keydown.enter",
                lambda: password_input.run_method("focus"),
            )
            password_input = ui.input(
                "Password",
                password=True,
                password_toggle_button=True,
            ).props(
                "outlined autocomplete=new-password"
                if is_setup
                else "outlined autocomplete=current-password"
            ).classes("text-white")
            password_input.on("keydown.enter", submit_authentication)
            if is_setup:
                ui.label(
                    "Use 3-32 letters, numbers, dots, dashes, or underscores "
                    "for your username, and at least 12 characters for your password."
                ).classes("text-2xl text-white")
                password_confirmation_input = ui.input(
                    "Confirm password",
                    password=True,
                    password_toggle_button=True,
                ).props("outlined autocomplete=new-password")
                password_confirmation_input.on(
                    "keydown.enter",
                    submit_authentication,
                ).classes("text-2xl text-white")
            login_error = ui.label("").classes("text-red-400")
            ui.button(
                "Create account" if is_setup else "Sign in",
                on_click=submit_authentication,
            ).classes("w-full")
            if not is_setup:
                ui.label("Don't have an account yet?").classes("text-slate-400")
                ui.button(
                    "Sign up",
                    on_click=lambda: ui.navigate.to("/signup"),
                ).classes("w-full")


@ui.page("/signup")
def signup_page() -> None:
    session = ui.context.client.request.session
    if (
        session.get("authenticated") is True
        and isinstance(session.get("username"), str)
        and session.get("username")
    ):
        ui.navigate.to("/")
        return

    ui.colors(primary="#9b5cff", secondary="#230ee0", accent="#dd1313")
    ui.add_css("""
        body {
            background:
                radial-gradient(ellipse at 12% 0%, rgba(49, 215, 245, .16), transparent 38%),
                radial-gradient(ellipse at 88% 8%, rgba(255, 79, 216, .13), transparent 34%),
                #080b14 fixed !important;
            color: #e7ecff;
            font-family: Inter, ui-sans-serif, system-ui, sans-serif;
        }

        .login-card {
            width: min(28rem, calc(100vw - 2rem));
            padding: 2rem;
            color: #e7ecff;
            background: rgba(15, 20, 36, .92);
            border: 1px solid rgba(115, 137, 190, .25);
            border-radius: 1.25rem;
            box-shadow: 0 16px 48px rgba(0, 0, 0, .3);
        }

        .login-card .q-field {
            width: 100%;
        }
    """)

    async def submit_signup() -> None:
        result = await ui.run_javascript(
            f"""
            (async () => {{
                const response = await fetch('/auth/register', {{
                    method: 'POST',
                    headers: {{'Content-Type': 'application/json'}},
                    body: JSON.stringify({{
                        username: {json.dumps(signup_username.value or '')},
                        password: {json.dumps(signup_password.value or '')},
                        password_confirmation: {
                            json.dumps(signup_confirmation.value or '')
                        }
                    }})
                }});
                return await response.json();
            }})()
            """,
            timeout=5.0,
        )
        if isinstance(result, dict) and result.get("ok") is True:
            ui.navigate.to("/")
            return
        message = (
            result.get("detail", "Unable to create your account. Please try again.")
            if isinstance(result, dict)
            else "Unable to create your account. Please try again."
        )
        signup_error.set_text(message)

    with ui.column().classes("absolute-center items-center"):
        with ui.card().classes("login-card items-stretch"):
            ui.label("Print-service").classes("text-2xl text-white")
            ui.label("Create your account").classes("text-slate-400")
            signup_username = ui.input("Username").props(
                "outlined autofocus autocomplete=username maxlength=32"
            )
            signup_password = ui.input(
                "Password",
                password=True,
                password_toggle_button=True,
            ).props("outlined autocomplete=new-password maxlength=1024")
            ui.label(
                "Use 3-32 letters, numbers, dots, dashes, or underscores "
                "for your username, and at least 12 characters for your password."
            ).classes("text-sm text-slate-400")
            signup_confirmation = ui.input(
                "Confirm password",
                password=True,
                password_toggle_button=True,
            ).props("outlined autocomplete=new-password maxlength=1024")
            signup_confirmation.on("keydown.enter", submit_signup)
            signup_error = ui.label("").classes("text-red-400")
            ui.button("Create account", on_click=submit_signup).classes("w-full")
            ui.label("Already have an account?").classes("text-slate-400")
            ui.button(
                "Back to sign in",
                on_click=lambda: ui.navigate.to("/login"),
            ).props("outline").classes("w-full")


@ui.page("/")
def root() -> None:
    username = ui.context.client.request.session.get("username")
    if not isinstance(username, str) or not username:
        ui.navigate.to("/login")
        return

    ui.colors(primary="#9b5cff", secondary="#230ee0", accent="#dd1313")
    ui.add_css("""
        html,
        body,
        #app {
            min-height: 100%;
        }

        body {
            background: #080b14 !important;
            color: #e7ecff;
            font-family: Inter, ui-sans-serif, system-ui, sans-serif;
            min-height: 100vh;
        }

        body :not(.q-icon):not(.material-icons) {
            font-weight: 700 !important;
        }

        body.printer-gradient {
            background:
                radial-gradient(ellipse at 12% 0%, rgba(49, 215, 245, .16), transparent 38%),
                radial-gradient(ellipse at 88% 8%, rgba(255, 79, 216, .13), transparent 34%),
                #080b14 fixed !important;
        }

        .q-layout,
        .q-page-container,
        .q-page {
            background: transparent !important;
        }

        .neon-panel {
            width: 100%;
            max-width: 64rem;
            margin: 0 auto;
            box-sizing: border-box;
            padding: 1.5rem;
            gap: 1rem;
            color: #e7ecff;
            background: rgba(15, 20, 36, .88);
            border: 1px solid rgba(115, 137, 190, .22);
            border-radius: 1.25rem;
            box-shadow: 0 16px 48px rgba(0, 0, 0, .28);
            backdrop-filter: blur(14px);
        }

        .start-card {
            max-width: 28rem;
            margin: 3rem auto;
        }

        .intro-card {
            align-items: center;
            text-align: center;
        }

        .screen-enter {
            animation: screen-enter 1s cubic-bezier(.2, .75, .25, 1) both;
        }

        @keyframes screen-enter {
            from {
                opacity: 0;
                transform: translateY(1.25rem) scale(.985);
            }
            to {
                opacity: 1;
                transform: translateY(0) scale(1);
            }
        }

        @media (prefers-reduced-motion: reduce) {
            .screen-enter {
                animation: none;
            }
        }

        .start-card .q-field {
            width: 100%;
        }

        .dashboard-drawer {
            color: #e7ecff;
            background: rgba(15, 20, 36, .98);
        }

        .printer-card {
            width: auto;
            max-width: none;
            min-width: 13rem;
            margin: 0;
            flex: 1 1 13rem;
            padding: 1.25rem;
            cursor: pointer;
            transition: transform .18s ease, border-color .18s ease;
        }

        .printer-card:hover {
            transform: translateY(-2px);
            border-color: rgba(49, 215, 245, .65);
        }

        .webcam-placeholder {
            min-height: 15rem;
            align-items: center;
            justify-content: center;
            text-align: center;
            color: #9aa8c8;
            background: rgba(5, 9, 19, .65);
            border: 1px dashed rgba(143, 160, 205, .35);
            border-radius: .9rem;
        }

        .webcam-image {
            max-height: 32rem;
            object-fit: contain;
            border-radius: .75rem;
        }

        .neon-title {
            color: #f4f6ff;
            font-size: 1.75rem;
            font-weight: 750;
            letter-spacing: -.04em;
        }

        .neon-eyebrow {
            color: #31d7f5;
            font-size: .72rem;
            font-weight: 700;
            letter-spacing: .18em;
        }

        .neon-section-title {
            color: #f4f6ff;
            font-size: 1.05rem;
            font-weight: 700;
        }

        .neon-panel .q-btn {
            min-height: 2.65rem;
            border-radius: .75rem;
            font-weight: 650;
            letter-spacing: .01em;
            box-shadow: 0 0 18px rgba(155, 92, 255, .16);
            transition: transform .18s ease, box-shadow .18s ease;
        }

        .neon-panel .q-btn:hover {
            transform: translateY(-1px);
            box-shadow: 0 0 24px rgba(49, 215, 245, .25);
        }

        .neon-panel .q-field__control {
            border-radius: .75rem;
        }

        .neon-panel .q-field--outlined .q-field__control:before {
            border-color: rgba(143, 160, 205, .35);
        }

        .neon-panel .q-field--focused .q-field__control:after {
            border-color: #31d7f5;
        }

        .neon-panel .q-field__native,
        .neon-panel .q-field__label,
        .neon-panel .q-field__marginal {
            color: #dce5ff;
        }

        .neon-panel .q-separator {
            background: rgba(143, 160, 205, .2);
        }

        .neon-output {
            width: 100%;
            min-height: 2rem;
            padding: .9rem 1rem;
            overflow-wrap: anywhere;
            white-space: pre-wrap;
            color: #9cecff;
            background: rgba(5, 9, 19, .8);
            border: 1px solid rgba(49, 215, 245, .2);
            border-radius: .75rem;
            font-family: inherit;
            font-size: .95rem;
        } 
        @media (max-width: 600px) {
            .neon-panel {
                padding: 1rem;
                border-radius: 1rem;
            }
        }
    """)

    
    body = ui.query("body")
    body.classes(add="printer-gradient")
    gradient_enabled = True

    def toggle_gradient() -> None:
        nonlocal gradient_enabled
        gradient_enabled = not gradient_enabled
        if gradient_enabled:
            body.classes(add="printer-gradient")
            gradient_button.set_text("Disable ambient glow")
        else:
            body.classes(remove="printer-gradient")
            gradient_button.set_text("Enable ambient glow")

    with ui.row().classes(
        "w-full max-w-md mx-auto items-center justify-between gap-4 p-4 md:p-6 flex-wrap"
    ):
        with ui.column().classes("gap-0"):
            ui.label("Print-service").classes("neon-title")
        with ui.row().classes("items-center gap-2"):
            gradient_button = ui.button(
                "Disable ambient glow",
                on_click=toggle_gradient,
            ).props("outline color=secondary")

            async def logout() -> None:
                await ui.run_javascript(
                    "fetch('/auth/logout', {method: 'POST'})",
                    timeout=5.0,
                )
                ui.navigate.to("/login")

            ui.button("Sign out", icon="logout", on_click=logout).props(
                "flat"
            )

    saved_printers = get_printers(username)
    printers: dict[str, OctoPrintClient | None] = {}
    test_printers: set[str] = set()
    printer_needs_setup: set[str] = set()
    printer_connection_states: dict[str, str] = {}
    for name, base_url, api_key, test_mode in saved_printers:
        if test_mode:
            printers[name] = None
            test_printers.add(name)
            printer_connection_states[name] = "Test mode"
        else:
            try:
                printers[name] = OctoPrintClient(base_url, api_key)
                printer_connection_states[name] = "Not checked"
            except ValueError:
                printers[name] = None
                printer_needs_setup.add(name)
                printer_connection_states[name] = "Reconnect required"

    def jump_to_dashboard_section(section_id: str) -> None:
        dashboard_drawer.value = False
        ui.run_javascript(
            f"document.getElementById('{section_id}')?.scrollIntoView("
            "{behavior: 'smooth', block: 'start'});"
        )

    def animate_screen(element_id: str) -> None:
        ui.run_javascript(
            f"""
            const screen = document.getElementById({json.dumps(element_id)});
            if (screen) {{
                screen.classList.remove('screen-enter');
                void screen.offsetWidth;
                screen.classList.add('screen-enter');
                screen.addEventListener(
                    'animationend',
                    () => screen.classList.remove('screen-enter'),
                    {{once: true}}
                );
            }}
            """
        )

    with ui.left_drawer(value=False).classes("dashboard-drawer") as dashboard_drawer:
        ui.label("Dashboard menu").classes("neon-section-title q-pa-md")
        ui.button(
            "Printer status",
            on_click=lambda: jump_to_dashboard_section("printer-status"),
        ).props("flat").classes("w-full justify-start")
        ui.button(
            "Printer commands",
            on_click=lambda: jump_to_dashboard_section("printer-commands"),
        ).props("flat").classes("w-full justify-start")
        ui.button(
            "File operations",
            on_click=lambda: jump_to_dashboard_section("file-operations"),
        ).props("flat").classes("w-full justify-start")
        ui.button(
            "Print controls",
            on_click=lambda: jump_to_dashboard_section("print-controls"),
        ).props("flat").classes("w-full justify-start")
        ui.separator()
    def show_printer_dashboard() -> None:
        dashboard_drawer.value = False
        loading_screen.set_visibility(False)
        add_printer_screen.set_visibility(False)
        printer_controls.set_visibility(False)
        printer_list_screen.set_visibility(True)
        render_printer_cards()
        animate_screen("printer-list-screen")

    def show_add_printer() -> None:
        loading_screen.set_visibility(False)
        printer_list_screen.set_visibility(False)
        printer_controls.set_visibility(False)
        add_printer_screen.set_visibility(True)
        back_to_printers_button.set_visibility(True)
        animate_screen("add-printer-screen")

    def return_to_printers() -> None:
        show_printer_dashboard()

    def open_printer(printer_name: str) -> None:
        if printer_name not in printers:
            return
        if printer_name in printer_needs_setup:
            show_add_printer()
            printer_name_input.set_value(printer_name)
            return
        printer_selector.set_value(printer_name)
        update_selected_printer()
        printer_list_screen.set_visibility(False)
        add_printer_screen.set_visibility(False)
        printer_controls.set_visibility(True)
        animate_screen("printer-dashboard-screen")

    def printer_card_callback(printer_name: str) -> Callable[[], None]:
        return lambda: open_printer(printer_name)

    printer_to_remove: str | None = None

    def request_printer_removal(printer_name: str) -> None:
        nonlocal printer_to_remove
        printer_to_remove = printer_name
        remove_printer_name_label.set_text(
            f"Remove {printer_name}? Its saved connection details will be deleted."
        )
        remove_printer_dialog.open()

    printer_being_edited: str | None = None

    def begin_printer_edit(printer_name: str) -> None:
        nonlocal printer_being_edited
        if printer_name in test_printers:
            ui.notify("Test-mode printers do not have connection settings.", type="warning")
            return
        printer_being_edited = printer_name
        edit_printer_name_label.set_text(printer_name)
        edit_printer_key_input.set_value("")
        edit_printer_status.set_text(
            "Enter a new key, or leave it blank to keep the saved key."
        )
        edit_printer_dialog.open()

    async def test_and_save_printer_settings() -> None:
        nonlocal printer_being_edited
        name = printer_being_edited
        if name is None:
            return
        current_client = printers.get(name)
        api_key = (edit_printer_key_input.value or "").strip()
        if not api_key and current_client is not None:
            api_key = current_client.api_key
        if not api_key:
            edit_printer_status.set_text(
                "Enter an API key to connect this printer."
            )
            return

        edit_printer_status.set_text("Checking the printer connection…")
        try:
            client = OctoPrintClient("http://octopi.local", api_key)
            await asyncio.to_thread(client.get_printer_info)
        except ValueError as error:
            edit_printer_status.set_text(str(error))
            return
        except requests.HTTPError as error:
            status_code = error.response.status_code if error.response else None
            edit_printer_status.set_text(
                "OctoPrint rejected this API key. Check it and try again."
                if status_code in (401, 403)
                else f"OctoPrint returned HTTP {status_code}."
            )
            return
        except requests.RequestException as error:
            edit_printer_status.set_text(
                f"Could not reach OctoPrint. Check the network and retry. ({error})"
            )
            return

        try:
            saved = await asyncio.to_thread(
                save_printer,
                username,
                name,
                client.base_url,
                client.api_key,
            )
        except (sqlite3.Error, ValueError) as error:
            edit_printer_status.set_text(f"Could not save these settings: {error}")
            return
        if not saved:
            edit_printer_status.set_text("This printer could not be updated.")
            return

        printers[name] = client
        printer_needs_setup.discard(name)
        printer_connection_states[name] = "Online"
        printer_being_edited = None
        edit_printer_dialog.close()
        if printer_list_screen.visible:
            render_printer_cards()
        ui.notify("Connection tested and settings saved.", type="positive")

    async def confirm_printer_removal() -> None:
        nonlocal printer_to_remove
        if printer_to_remove is None:
            return
        name = printer_to_remove
        try:
            deleted = await asyncio.to_thread(delete_printer, username, name)
        except sqlite3.Error as error:
            ui.notify(f"Could not remove this printer: {error}", type="negative")
            return
        if not deleted:
            ui.notify("This printer was already removed.", type="warning")
            return

        printers.pop(name, None)
        test_printers.discard(name)
        printer_needs_setup.discard(name)
        printer_connection_states.pop(name, None)
        selected_printer = printer_selector.value
        printer_selector.set_options(
            list(printers),
            value=(
                selected_printer
                if selected_printer in printers
                else next(iter(printers), None)
            ),
        )
        printer_to_remove = None
        remove_printer_dialog.close()
        show_printer_dashboard()
        await refresh_scheduled_prints()
        ui.notify("Printer removed.", type="positive")

    def render_printer_cards() -> None:
        printer_cards.clear()
        with printer_cards:
            if not printers:
                ui.label(
                    "No printers added yet. Add one whenever you're ready."
                ).classes("text-slate-400")
            for name in printers:
                if name in test_printers:
                    suffix = "Test mode"
                elif name in printer_needs_setup:
                    suffix = "Reconnect required"
                else:
                    suffix = printer_connection_states.get(name, "Not checked")
                with ui.card().classes("neon-panel printer-card"):
                    with ui.row().classes(
                        "w-full items-center justify-between gap-3"
                    ):
                        with ui.row().classes("items-center gap-3"):
                            ui.icon("print", color="primary").classes("text-2xl")
                            ui.label(name).classes("neon-section-title")
                    with ui.row().classes("w-full items-center justify-between"):
                        ui.label(suffix).classes("text-sm text-slate-400")
                        with ui.row().classes("items-center gap-2"):
                            ui.button(
                                "Open",
                                icon="open_in_new",
                                on_click=printer_card_callback(name),
                            ).props("flat color=secondary")
                            if name not in test_printers:
                                ui.button(
                                    "Edit",
                                    icon="settings",
                                    on_click=lambda printer_name=name: (
                                        begin_printer_edit(printer_name)
                                    ),
                                ).props("flat color=secondary")
                            ui.button(
                                "Remove",
                                icon="delete",
                                on_click=lambda printer_name=name: (
                                    request_printer_removal(printer_name)
                                ),
                            ).props("flat color=negative")

    def set_printer_connection_state(name: str, state: str) -> None:
        if printer_connection_states.get(name) == state:
            return
        printer_connection_states[name] = state
        if printer_list_screen.visible:
            render_printer_cards()

    printer_controls_ready = False

    def update_selected_printer() -> None:
        if not printer_controls_ready:
            return
        dashboard_drawer.value = False
        selected_name = printer_selector.value
        if selected_name in printers:
            suffix = " (Test mode)" if selected_name in test_printers else ""
            printer_title.set_text(f"Controls for {selected_name}{suffix}")
            result_label.set_text("")
            live_connection_label.set_text("Connection: Waiting for update")
            live_job_label.set_text("Job: Waiting for update")
            print_progress()
            live_temperature_label.set_text("Temperatures: Waiting for update")
            live_updated_label.set_text("Waiting for first update")
            reset_temperature_chart()
            asyncio.create_task(update_webcam())


   

    async def update_webcam() -> None:
        selected_name = printer_selector.value or ""
        client = printers.get(selected_name)
        webcam_image.set_visibility(False)
        webcam_icon.set_visibility(True)

        if client is None:
            webcam_status_label.set_text(
                "Webcam is unavailable in test mode."
                if selected_name in test_printers
                else "Select a printer to load its webcam."
            )
            return

        webcam_status_label.set_text("Looking for the printer webcam...")
        try:
            await asyncio.to_thread(client.get_webcam_stream_url)
            flip_h, flip_v, rotate_90 = await asyncio.to_thread(
                client.get_webcam_orientation
            )
        except ValueError as error:
            if selected_name == (printer_selector.value or ""):
                webcam_status_label.set_text(str(error))
            return
        except requests.HTTPError as error:
            if selected_name == (printer_selector.value or ""):
                status_code = error.response.status_code if error.response else None
                if status_code in (401, 403):
                    message = (
                        "OctoPrint denied access to webcam settings. Ensure the "
                        "API key has permission to read settings."
                    )
                else:
                    message = (
                        f"OctoPrint returned HTTP {status_code} for webcam settings."
                    )
                webcam_status_label.set_text(message)
            return
        except requests.RequestException as error:
            if selected_name == (printer_selector.value or ""):
                webcam_status_label.set_text(
                    f"Could not load the printer webcam settings: {error}"
                )
            return

        if selected_name != (printer_selector.value or ""):
            return
        transforms = []
        if rotate_90:
            transforms.append("rotate(90deg)")
        if flip_h:
            transforms.append("scaleX(-1)")
        if flip_v:
            transforms.append("scaleY(-1)")
        webcam_image.style(
            f"transform: {' '.join(transforms) if transforms else 'none'}"
        )
        stream_path = (
            "/printer/webcam?name="
            + quote(selected_name, safe="")
            + f"&t={int(datetime.now().timestamp())}"
        )
        webcam_image.set_source(stream_path)
        webcam_image.set_visibility(True)
        webcam_icon.set_visibility(False)
        webcam_status_label.set_text("Opening webcam stream…")

    def print_progress(completion: Any = None) -> None:
        if (
            isinstance(completion, (int, float))
            and not isinstance(completion, bool)
            and isfinite(completion)
        ):
            percentage = min(100.0, max(0.0, float(completion)))
            print_progress_bar.set_value(percentage / 100)
            print_progress_label.set_text(f"Print progress: {percentage:.1f}%")
        else:
            print_progress_bar.set_value(None)
            print_progress_label.set_text("Print progress: Unavailable")

    async def add_printer() -> None:
        name = (printer_name_input.value or "").strip()
        if not name:
            ui.notify("Enter a name for this printer.", type="negative")
            return
        if name in printers and name not in printer_needs_setup:
            ui.notify("A printer with that name has already been added.", type="negative")
            return
        base_url = (url_input.value or "").strip()
        api_key = (api_key_input.value or "").strip()
        try:
            client = OctoPrintClient(base_url, api_key)
            await asyncio.to_thread(client.get_printer_info)
            saved = await asyncio.to_thread(
                save_printer,
                username,
                name,
                client.base_url,
                client.api_key,
            )
        except ValueError as error:
            ui.notify(str(error), type="negative")
            return
        except requests.HTTPError as error:
            status_code = error.response.status_code if error.response else None
            message = (
                "OctoPrint rejected this API key. Check that it is correct."
                if status_code in (401, 403)
                else f"OctoPrint returned HTTP {status_code}."
            )
            ui.notify(message, type="negative")
            return
        except requests.RequestException as error:
            ui.notify(
                f"Could not connect to OctoPrint: {error}",
                type="negative",
            )
            return
        except sqlite3.Error as error:
            ui.notify(f"Could not save this printer: {error}", type="negative")
            return
        if not saved:
            ui.notify("A printer with that name already exists.", type="negative")
            return
        printers[name] = client
        printer_needs_setup.discard(name)
        printer_connection_states[name] = "Online"
        printer_selector.set_options(
            list(printers), value=name
        )
        printer_name_input.set_value("")
        api_key_input.set_value("")
        show_printer_dashboard()
        ui.notify("Printer added and connected.", type="positive")

    async def refresh_printer_connections() -> None:
        try:
            current_printers = await asyncio.to_thread(get_printers, username)
        except sqlite3.Error as error:
            ui.notify(f"Could not refresh printers: {error}", type="negative")
            return

        names = {row[0] for row in current_printers}
        changed = names != set(printers)
        for name in set(printers) - names:
            printers.pop(name, None)
            test_printers.discard(name)
            printer_needs_setup.discard(name)
            printer_connection_states.pop(name, None)
        for name, base_url, api_key, test_mode in current_printers:
            if test_mode:
                printers[name] = None
                test_printers.add(name)
                printer_needs_setup.discard(name)
                printer_connection_states[name] = "Test mode"
            else:
                test_printers.discard(name)
                try:
                    printers[name] = OctoPrintClient(base_url, api_key)
                    printer_needs_setup.discard(name)
                    if printer_connection_states.get(name) in {
                        None,
                        "Test mode",
                        "Reconnect required",
                    }:
                        printer_connection_states[name] = "Not checked"
                except ValueError:
                    printers[name] = None
                    printer_needs_setup.add(name)
                    printer_connection_states[name] = "Reconnect required"

        if changed:
            selected = printer_selector.value
            printer_selector.set_options(
                list(printers),
                value=selected if selected in printers else next(iter(printers), None),
            )
        if printer_list_screen.visible:
            render_printer_cards()

    async def run_client_request(
        request: Callable[[OctoPrintClient], Any],
    ) -> bool:
        selected_name = printer_selector.value or ""
        client = printers.get(selected_name)
        if selected_name in test_printers:
            ui.notify(
                "Test mode is active; printer commands are disabled.",
                type="warning",
            )
            return False
        if selected_name in printer_needs_setup:
            ui.notify(
                "Reconnect this printer using its OctoPrint API key.",
                type="warning",
            )
            show_add_printer()
            printer_name_input.set_value(selected_name)
            return False
        if client is None:
            ui.notify("Select a printer first.", type="negative")
            return False

        try:
            result = await asyncio.to_thread(request, client)
        except ValueError as error:
            set_printer_connection_state(selected_name, "Reconnect required")
            ui.notify(str(error), type="negative")
            return False
        except requests.HTTPError as error:
            status_code = error.response.status_code if error.response else None
            set_printer_connection_state(
                selected_name,
                "API key rejected"
                if status_code in (401, 403)
                else f"HTTP {status_code} · retrying",
            )
            if status_code in (401, 403):
                message = (
                    "OctoPrint rejected the API key. Check that it is correct "
                    "and has the required permissions."
                )
            else:
                message = (
                    f"OctoPrint returned HTTP {status_code}. "
                    "Check the URL, parameters, and printer state."
                )
            ui.notify(message, type="negative")
            return False
        except requests.RequestException as error:
            set_printer_connection_state(selected_name, "Offline · retrying")
            ui.notify(
                f"Could not connect to OctoPrint. Check the URL and API key. ({error})",
                type="negative",
            )
            return False

        result_label.set_text(format_printer_result(request, result))
        return True

    def format_printer_result(
        request: Callable[[OctoPrintClient], Any],
        result: Any,
    ) -> str:
        operation = getattr(request, "__name__", "")

        def mapping(value: Any) -> dict[str, Any]:
            return value if isinstance(value, dict) else {}

        if operation == "get_printer_info":
            state_data = mapping(mapping(result).get("state"))
            state = state_data.get("text") or "Status unavailable"
            temperatures = mapping(mapping(result).get("temperature"))
            readings: list[str] = []
            for sensor, values in temperatures.items():
                values = mapping(values)
                actual = values.get("actual")
                target = values.get("target")
                if isinstance(actual, (int, float)) and not isinstance(actual, bool):
                    reading = f"{actual:g} °C"
                    if isinstance(target, (int, float)) and not isinstance(target, bool):
                        reading += f" / {target:g} °C target"
                    readings.append(f"{sensor}: {reading}")
            if readings:
                live_temperature_label.set_text("Temperatures: " + " | ".join(readings))
            return "Printer status: " + str(state) + (
                "\n" + "\n".join(readings) if readings else ""
            )

        if operation == "get_job":
            payload = mapping(result)
            job = mapping(payload.get("job"))
            progress = mapping(payload.get("progress"))
            file_info = mapping(job.get("file"))
            filename = file_info.get("display") or file_info.get("name") or "No file selected"
            state = payload.get("state") or "Status unavailable"
            completion = progress.get("completion")
            summary = f"{filename} · {state}"
            if isinstance(completion, (int, float)) and not isinstance(completion, bool):
                summary += f" · {completion:.1f}%"
            seconds_left = progress.get("printTimeLeft")
            if isinstance(seconds_left, (int, float)) and not isinstance(seconds_left, bool):
                summary += f" · {max(0, int(seconds_left // 60))} min remaining"
            live_job_label.set_text("Job: " + summary)
            return "Current job: " + summary

        if operation == "get_files":
            files = mapping(result).get("files")
            if not isinstance(files, list):
                return "File list received."
            names: list[str] = []
            pending = list(files)
            while pending and len(names) < 8:
                entry = mapping(pending.pop(0))
                entry_name = entry.get("display") or entry.get("name")
                if isinstance(entry_name, str):
                    names.append(entry_name)
                children = entry.get("children")
                if isinstance(children, list):
                    pending.extend(children)
            count = len(files)
            shown = ", ".join(names)
            extra = " …" if count > len(names) or pending else ""
            return f"Files loaded ({count} at this level): " + (shown + extra if shown else "No files found.")

        response = mapping(result)
        message = response.get("message") or response.get("error")
        if isinstance(message, str) and message.strip():
            return message.strip()
        if result is None or result == {}:
            return "Printer command completed successfully."
        return "Printer response received successfully."

    async def run_print_action(
        action: str,
        request: Callable[[OctoPrintClient], Any],
    ) -> bool:
        printer_name = printer_selector.value or ""
        client = printers.get(printer_name)
        succeeded = await run_client_request(request)
        if client is None or printer_name in test_printers:
            return succeeded
        try:
            await asyncio.to_thread(
                record_print_history,
                username,
                printer_name,
                action,
                "Accepted" if succeeded else "Failed",
                None if succeeded else "The print request did not complete.",
            )
        except sqlite3.Error as error:
            ui.notify(f"Print request sent, but history could not be saved: {error}", type="warning")
        await refresh_print_history()
        return succeeded

    async def get_printer_info() -> None:
        await run_client_request(OctoPrintClient.get_printer_info)

    async def get_job() -> None:
        await run_client_request(OctoPrintClient.get_job)

    async def get_files() -> None:
        await run_client_request(OctoPrintClient.get_files)

    status_update_in_progress = False

    def reset_temperature_chart() -> None:
        chart.options["xAxis"]["data"] = []
        for series in chart.options["series"]:
            series["data"] = []
        chart.update()

    async def update_live_status() -> None:
        nonlocal status_update_in_progress
        selected_name = printer_selector.value or ""
        client = printers.get(selected_name)
        if client is None:
            if selected_name in test_printers:
                set_printer_connection_state(selected_name, "Test mode")
                live_connection_label.set_text("Connection: Test mode (no printer)")
                live_job_label.set_text("Job: Test mode (no printer)")
                print_progress()
                live_temperature_label.set_text("Temperatures: Test mode (no printer)")
                live_updated_label.set_text("Live data is disabled in test mode")
            return
        if status_update_in_progress:
            return

        status_update_in_progress = True
        if printer_connection_states.get(selected_name) in {
            None,
            "Not checked",
            "Checking…",
        }:
            set_printer_connection_state(selected_name, "Checking…")
        try:
            status = await asyncio.to_thread(client.live_status_update)
        except ValueError as error:
            set_printer_connection_state(selected_name, "Reconnect required")
            if selected_name == (printer_selector.value or ""):
                live_connection_label.set_text("Connection: Unavailable")
                live_job_label.set_text("Job: Live data unavailable")
                print_progress()
                live_temperature_label.set_text("Temperatures: Live data unavailable")
                live_updated_label.set_text(f"Last update failed: {error}")
            return
        except requests.HTTPError as error:
            status_code = error.response.status_code if error.response else None
            state = (
                "API key rejected"
                if status_code in (401, 403)
                else f"HTTP {status_code} · retrying"
            )
            set_printer_connection_state(selected_name, state)
            if selected_name == (printer_selector.value or ""):
                live_connection_label.set_text(f"Connection: {state}")
                live_job_label.set_text("Job: Live data unavailable")
                print_progress()
                live_temperature_label.set_text("Temperatures: Live data unavailable")
                live_updated_label.set_text("Check the API key or printer response")
            return
        except requests.RequestException as error:
            set_printer_connection_state(selected_name, "Offline · retrying")
            if selected_name == (printer_selector.value or ""):
                live_connection_label.set_text("Offline · retrying")
                live_job_label.set_text("Job: Live data unavailable")
                print_progress()
                live_temperature_label.set_text("Temperatures: Live data unavailable")
                live_updated_label.set_text(f"Last update failed: {error}")
            return
        finally:
            status_update_in_progress = False

        if selected_name != (printer_selector.value or ""):
            return

        def as_mapping(value: Any) -> dict[str, Any]:
            return value if isinstance(value, dict) else {}

        connection = as_mapping(status.get("connection"))
        current_connection = as_mapping(connection.get("current"))
        connection_state = current_connection.get("state") or "Unknown"
        normalized_connection_state = str(connection_state).casefold()
        if normalized_connection_state == "operational":
            connection_summary = "Online"
        elif normalized_connection_state in {"closed", "offline", "error"}:
            connection_summary = "OctoPrint online · printer disconnected"
        else:
            connection_summary = f"OctoPrint online · {connection_state}"
        set_printer_connection_state(selected_name, connection_summary)
        live_connection_label.set_text(f"Connection: {connection_summary}")

        printer = as_mapping(status.get("printer"))
        printer_state = as_mapping(printer.get("state"))
        state_text = printer_state.get("text") or "Unavailable"

        job = as_mapping(status.get("job"))
        job_file = as_mapping(job.get("file"))
        job_name = job_file.get("name")
        job_state = job.get("state") or state_text
        progress = as_mapping(job.get("progress"))
        completion = progress.get("completion")
        print_progress(completion)
        job_summary = f"Job: {job_name or 'No active job'} | {job_state}"
        if isinstance(completion, (int, float)) and not isinstance(completion, bool):
            job_summary += f" | {completion:.1f}%"
        seconds_remaining = progress.get("printTimeLeft")
        if isinstance(seconds_remaining, (int, float)) and not isinstance(
            seconds_remaining, bool
        ):
            minutes_remaining = max(0, int(seconds_remaining // 60))
            hours, minutes = divmod(minutes_remaining, 60)
            remaining = f"{hours}h {minutes}m" if hours else f"{minutes}m"
            job_summary += f" | {remaining} remaining"
        live_job_label.set_text(job_summary)

        temperatures = as_mapping(printer.get("temperature"))
        readings = []
        for sensor, values in temperatures.items():
            values = as_mapping(values)
            actual = values.get("actual")
            target = values.get("target")
            if isinstance(actual, (int, float)) and not isinstance(actual, bool):
                actual_text = f"{actual:.1f}"
            else:
                actual_text = "?"
            if isinstance(target, (int, float)) and not isinstance(target, bool):
                target_text = f"{target:.1f}"
            else:
                target_text = "?"
            readings.append(f"{sensor}: {actual_text} / {target_text} °C")
        live_temperature_label.set_text(
            "Temperatures: " + (" | ".join(readings) if readings else "Unavailable")
        )
        tool_name = tool_input.value or "tool0"
        tool_values = as_mapping(temperatures.get(tool_name))
        bed_values = as_mapping(temperatures.get("bed"))

        def chart_value(values: dict[str, Any], key: str) -> float | None:
            value = values.get(key)
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and isfinite(value)
            ):
                return float(value)
            return None

        point_values = [
            chart_value(tool_values, "target"),
            chart_value(tool_values, "actual"),
            chart_value(bed_values, "target"),
            chart_value(bed_values, "actual"),
        ]
        if any(value is not None for value in point_values):
            chart.options["xAxis"]["data"].append(
                datetime.now().astimezone().strftime("%H:%M:%S")
            )
            for series, value in zip(chart.options["series"], point_values):
                series["data"].append(value)

            history_limit = 30
            chart.options["xAxis"]["data"] = (
                chart.options["xAxis"]["data"][-history_limit:]
            )
            for series in chart.options["series"]:
                series["data"] = series["data"][-history_limit:]
            chart.update()
        live_updated_label.set_text(
            f"Last updated: {datetime.now().astimezone().strftime('%H:%M:%S')}"
        )

    uploaded_files: dict[str, tuple[str, bytes]] = {}

    async def upload_selected_file(event: events.UploadEventArguments) -> None:
        content = await event.file.read()
        filename = event.file.name
        if not filename.casefold().endswith(
            (".gcode.gz", ".gcode", ".gco", ".g")
        ):
            ui.notify("Choose a G-code file to start a print.", type="negative")
            return

        uploaded_files.clear()
        uploaded_files[filename] = (filename, content)
        uploaded_file_selector.set_options(
            list(uploaded_files),
            value=filename,
        )
        ui.notify(
            f"{filename} is ready. It will upload to the printer when you start.",
            type="positive",
        )

    async def confirm_start_uploaded_print() -> None:
        selection = uploaded_file_selector.value
        if not isinstance(selection, str) or selection not in uploaded_files:
            ui.notify("Select a G-code file from your PC first.", type="negative")
            return

        filename, content = uploaded_files[selection]
        location = file_location_input.value or ""

        if await run_print_action(
            f"Upload and start: {filename}",
            lambda client: client.upload_and_start_file(
                location,
                filename,
                content,
            )
        ):
            start_upload_dialog.close()

    async def schedule_uploaded_print() -> None:
        selection = uploaded_file_selector.value
        if not isinstance(selection, str) or selection not in uploaded_files:
            ui.notify("Choose a G-code file from your computer first.", type="negative")
            return

        printer_name = printer_selector.value
        if not isinstance(printer_name, str) or not printer_name:
            ui.notify("Select a printer first.", type="negative")
            return
        if printer_name in test_printers:
            ui.notify("Scheduled prints are unavailable in test mode.", type="negative")
            return

        local_datetime = scheduled_print_time_input.value
        if not isinstance(local_datetime, str) or not local_datetime:
            ui.notify("Choose a date and time for the print.", type="negative")
            return
        timestamp_ms = await ui.run_javascript(
            "(() => {"
            f"const date = new Date({json.dumps(local_datetime)});"
            "return Number.isFinite(date.getTime()) ? date.getTime() : null;"
            "})()",
            timeout=5.0,
        )
        if (
            not isinstance(timestamp_ms, (int, float))
            or isinstance(timestamp_ms, bool)
        ):
            ui.notify("Enter a valid date and time.", type="negative")
            return

        filename, content = uploaded_files[selection]
        try:
            await asyncio.to_thread(
                create_scheduled_print,
                username,
                printer_name,
                file_location_input.value or "local",
                filename,
                content,
                timestamp_ms / 1000,
            )
        except ValueError as error:
            ui.notify(str(error), type="negative")
            return
        except sqlite3.Error as error:
            ui.notify(f"Could not save this scheduled print: {error}", type="negative")
            return

        scheduled_print_time_input.set_value("")
        ui.notify(
            f"{filename} is scheduled using your computer's local time.",
            type="positive",
        )
        await refresh_scheduled_prints()

    async def cancel_scheduled_print_from_ui(schedule_id: str) -> None:
        try:
            cancelled = await asyncio.to_thread(
                cancel_scheduled_print,
                username,
                schedule_id,
            )
        except sqlite3.Error as error:
            ui.notify(f"Could not cancel this scheduled print: {error}", type="negative")
            return
        if not cancelled:
            ui.notify("This scheduled print can no longer be cancelled.", type="warning")
            return
        ui.notify("Scheduled print cancelled.", type="positive")
        await refresh_scheduled_prints()

    async def refresh_scheduled_prints() -> None:
        try:
            schedules = await asyncio.to_thread(get_scheduled_prints, username)
        except sqlite3.Error as error:
            ui.notify(f"Could not load scheduled prints: {error}", type="negative")
            return

        scheduled_print_list.clear()
        with scheduled_print_list:
            if not schedules:
                ui.label("No scheduled prints.")
                return

            for schedule in schedules:
                local_time = await ui.run_javascript(
                    f"new Date({int(schedule.scheduled_at * 1000)}).toLocaleString()",
                    timeout=5.0,
                )
                with ui.row().classes(
                    "w-full items-center justify-between gap-3 flex-wrap"
                ):
                    with ui.column().classes("gap-0"):
                        ui.label(f"{schedule.filename} · {schedule.printer_name}")
                        ui.label(
                            f"{schedule.status.title()} · {local_time}"
                        ).classes("text-sm text-slate-400")
                        if schedule.error:
                            ui.label(schedule.error).classes("text-sm text-red-400")
                    if schedule.status == "pending":
                        ui.button(
                            "Cancel",
                            icon="close",
                            on_click=lambda schedule_id=schedule.id: (
                                cancel_scheduled_print_from_ui(schedule_id)
                            ),
                        ).props("flat color=negative")
                ui.separator()

    async def refresh_print_history() -> None:
        try:
            history = await asyncio.to_thread(get_print_history, username)
        except sqlite3.Error as error:
            ui.notify(f"Could not load print history: {error}", type="negative")
            return

        print_history_list.clear()
        with print_history_list:
            if not history:
                ui.label("Print starts will appear here.").classes("text-slate-400")
                return
            for entry in history:
                local_time = await ui.run_javascript(
                    f"new Date({int(entry.created_at * 1000)}).toLocaleString()",
                    timeout=5.0,
                )
                with ui.row().classes(
                    "w-full items-center justify-between gap-3 flex-wrap"
                ):
                    with ui.column().classes("gap-0"):
                        ui.label(f"{entry.action} · {entry.printer_name}")
                        ui.label(f"{entry.status} · {local_time}").classes(
                            "text-sm text-slate-400"
                        )
                        if entry.detail:
                            ui.label(entry.detail).classes("text-sm text-red-400")
                ui.separator()

    def file_request(method: str) -> Callable[[OctoPrintClient], Any]:
        location = file_location_input.value or ""
        path = file_path_input.value or ""
        destination = destination_input.value or ""

        if method == "select":
            return lambda client: client.select_file(location, path)
        if method == "slice":
            return lambda client: client.slice_file(location, path)
        if method == "copy":
            return lambda client: client.copy_file(location, path, destination)
        if method == "move":
            return lambda client: client.move_file(location, path, destination)
        raise ValueError(f"Unknown file operation: {method}")

    with ui.card().classes(
        "neon-panel start-card intro-card screen-enter"
    ) as intro_screen:
        ui.label("Print-service").classes("neon-title")
        ui.label("Getting your printer workspace ready...").classes(
            "neon-section-title"
        )
        ui.spinner(size="2.5rem", color="primary")

    with ui.card().classes("neon-panel") as loading_screen:
        ui.label("Preparing printer dashboard").classes("neon-section-title")
        ui.skeleton("text", width="32%", height="2rem")
        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            ui.skeleton("QInput", width="220px", height="52px")
            ui.skeleton("QBtn", width="180px", height="42px")
        ui.skeleton("rect", width="100%", height="52px")
        ui.skeleton("rect", width="100%", height="52px")
        ui.skeleton("rect", width="100%", height="52px")
        ui.skeleton("rect", width="100%", height="52px")

    with ui.card().classes("neon-panel start-card screen-enter").props(
        "id=add-printer-screen"
    ) as add_printer_screen:
        ui.label("Add a printer").classes("neon-section-title")
        printer_name_input = ui.input(
            "Printer name",
            placeholder="My printer",
        ).props("outlined").classes("w-full")
        url_input = ui.input(
            "OctoPrint URL",
            value="http://octopi.local",
            placeholder="http://octopi.local",
        ).props("required outlined readonly").classes("w-full")
        api_key_input = ui.input("API key", password=True).props("required")
        ui.label(
            "Enter your OctoPrint API key. The dashboard connects directly to "
            "http://octopi.local and saves the key with your printer."
        ).classes("text-sm text-slate-400")
        ui.button("Connect printer", on_click=add_printer).classes("w-full")
        back_to_printers_button = ui.button(
            "Back to printers",
            on_click=return_to_printers,
        ).classes("w-full")
        back_to_printers_button.set_visibility(False)

    with ui.card().classes("neon-panel").props(
        "id=printer-list-screen"
    ) as printer_list_screen:
        with ui.row().classes("w-full items-center justify-between gap-3 flex-wrap"):
            with ui.column().classes("gap-1"):
                ui.label("Your printers").classes("neon-title")
                ui.label("Choose a printer to open its controls.")
            ui.button(
                "Add printer",
                icon="add",
                on_click=show_add_printer,
            ).props("outline color=secondary")

        printer_cards = ui.row().classes("w-full gap-3 flex-wrap")

    with ui.dialog() as remove_printer_dialog, ui.card():
        remove_printer_name_label = ui.label().classes("neon-section-title")
        with ui.row().classes("w-full justify-end"):
            ui.button("Cancel", on_click=remove_printer_dialog.close).props("flat")
            ui.button(
                "Remove printer",
                icon="delete",
                on_click=confirm_printer_removal,
            ).props("color=negative")

    with ui.dialog() as edit_printer_dialog, ui.card().classes("w-full max-w-lg"):
        ui.label("Edit printer connection").classes("neon-section-title text-black")
        edit_printer_name_label = ui.label().classes("text-slate-300 text-black")
        edit_printer_key_input = ui.input(
            "New API key",
            password=True,
            placeholder="Leave blank to keep the saved key",
        ).props("outlined").classes("w-full text-black")
        ui.label(
            "The address stays http://octopi.local. The key is saved only "
            "after the connection test succeeds."
        ).classes("text-sm text-slate-400")
        edit_printer_status = ui.label().classes("text-sm text-slate-300 text-black")
        with ui.row().classes("w-full justify-end text-black"):
            ui.button("Cancel", on_click=edit_printer_dialog.close).props("flat")
            ui.button(
                "Test connection and save",
                icon="wifi_tethering",
                on_click=test_and_save_printer_settings,
            ).props("color=secondary")


    with ui.card().classes("neon-panel").props(
        "id=printer-dashboard-screen"
    ) as printer_controls:
        with ui.row().classes("w-full items-center gap-3"):
            ui.button(
                "All printers",
                icon="arrow_back",
                on_click=show_printer_dashboard,
            ).props("flat")
            ui.button(
                "Dashboard menu",
                icon="menu",
                on_click=dashboard_drawer.toggle,
            ).props("flat")
            printer_title = ui.label().classes("neon-title")
        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            printer_selector = ui.select(
                {},
                label="Selected printer",
                on_change=lambda _: update_selected_printer(),
            ).props("outlined")
            printer_selector.set_options(
                list(printers),
                value=next(iter(printers), None),
            )
        result_label = ui.label().classes("neon-output")

        ui.label("Printer status").classes("neon-section-title").props(
            "id=printer-status"
        )
        with ui.column().classes("w-full gap-1"):
            live_connection_label = ui.label("Connection: Waiting for update")
            live_job_label = ui.label("Job: Waiting for update")
            print_progress_label = ui.label("Print progress: Waiting for update")
            print_progress_bar = ui.linear_progress(value=None).classes("w-full")
            live_temperature_label = ui.label("Temperatures: Waiting for update")
            chart = ui.echart({
                "tooltip": {"trigger": "axis"},
                "legend": {
                    "textStyle": {"color": "#aab6d4"},
                    "data": ["Tool target", "Tool actual", "Bed target", "Bed actual"],
                },
                "grid": {"left": 44, "right": 16, "top": 36, "bottom": 28},
                "xAxis": {
                    "type": "category",
                    "data": [],
                    "axisLabel": {"color": "#8996b6"},
                },
                "yAxis": {
                    "type": "value",
                    "name": "Temperature (C)",
                    "nameTextStyle": {"color": "#aab6d4"},
                    "axisLabel": {"color": "#8996b6"},
                    "splitLine": {"lineStyle": {"color": "rgba(143, 160, 205, .14)"}},
                },
                "series": [
                    {"id": "tool-target", "name": "Tool target", "type": "line", "smooth": True, "data": []},
                    {"id": "tool-actual", "name": "Tool actual", "type": "line", "smooth": True, "data": []},
                    {"id": "bed-target", "name": "Bed target", "type": "line", "smooth": True, "data": []},
                    {"id": "bed-actual", "name": "Bed actual", "type": "line", "smooth": True, "data": []},
                ],
            }).classes("w-full h-64")
            live_updated_label = ui.label("Waiting for first update")
        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            ui.button("Get Info", on_click=get_printer_info)
            ui.button("Get Job/Task", on_click=get_job)
            ui.button("Get Files", on_click=get_files)

        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            ui.button(
                "Connect",
                on_click=lambda: run_client_request(OctoPrintClient.connect),
            )
            ui.button(
                "Disconnect",
                on_click=lambda: run_client_request(OctoPrintClient.disconnect),
            ).props("outline color=negative")

        ui.separator()
        ui.label("Webcam").classes("neon-section-title")
        with ui.column().classes("webcam-placeholder w-full gap-2"):
            webcam_icon = ui.icon("videocam_off", size="2.5rem")
            webcam_status_label = ui.label("Select a printer to load its webcam.")
            webcam_image = ui.image().classes("webcam-image w-full")
            webcam_image.on(
                "error",
                lambda _: webcam_status_label.set_text(
                    "Could not display the webcam stream. Check the OctoPrint webcam settings."
                ),
            )
            webcam_image.set_visibility(False)
            ui.button(
                "Reload webcam",
                icon="refresh",
                on_click=update_webcam,
            ).props("flat")

        ui.separator()
        ui.label("Printer commands").classes("neon-section-title").props(
            "id=printer-commands"
        )
        gcode_input = ui.textarea(
            "G-code (one command per line)",
            placeholder="G0 X100 Y100",
        ).props("outlined").classes("w-full")
        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            ui.button(
                "Send G-code",
                on_click=lambda: run_client_request(
                    lambda client: client.send_gcode(gcode_input.value or "")
                ),
            )

        ui.button(icon='help', on_click=lambda: ui.notify('G-Code tells your 3D printers tool how to move.')).props('outline round').classes('shadow-lg')


        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            tool_temperature_input = ui.number(
                "Tool temperature (°C, 0-300)",
                min=0,
                max=300,
                value=0,
            ).props("outlined")
            tool_input = ui.input("Tool name", value="tool0").props("outlined")
            ui.button(
                "Set tool temperature",
                on_click=lambda: run_client_request(
                    lambda client: client.set_tool_temperature(
                        tool_temperature_input.value or 0,
                        tool_input.value or "tool0",
                    )
                ),
            )


        ui.button(icon='help', on_click=lambda: ui.notify('This sets your tools temperature. Your tool is the printing part of the printer.')).props('outline round').classes('shadow-lg')
        

        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            bed_temperature_input = ui.number(
                "Bed temperature (°C, 0-150)",
                min=0,
                max=150,
                value=0,
            ).props("outlined")
            ui.button(
                "Set bed temperature",
                on_click=lambda: run_client_request(
                    lambda client: client.set_bed_temperature(
                        bed_temperature_input.value or 0
                    )
                ),
            )

        ui.button(icon='help', on_click=lambda: ui.notify('This sets your beds temperature. The bed is what your printer prints on.')).props('outline round').classes('shadow-lg')
                
        ui.separator()
        ui.label("File operations").classes("neon-section-title").props(
            "id=file-operations"
        )
        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            file_location_input = ui.select(
                ["local", "sdcard"],
                value="local",
                label="File location",
            ).props("outlined")
            file_path_input = ui.input(
                "File path",
                placeholder="folder/model.stl",
            ).props("outlined")
            destination_input = ui.input(
                "Destination folder (copy/move)",
                placeholder="folder",
            ).props("outlined")

        ui.button(icon='help', on_click=lambda: ui.notify('These are your printing files.')).props('outline round').classes('shadow-lg')
               

        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            ui.button(
                "Select file",
                on_click=lambda: run_client_request(file_request("select")),
            )
            ui.button(
                "Slice STL",
                on_click=lambda: run_client_request(file_request("slice")),
            )
            ui.button(
                "Copy file",
                on_click=lambda: run_client_request(file_request("copy")),
            )
            ui.button(
                "Move file",
                on_click=lambda: run_client_request(file_request("move")),
            )
        ui.label("Select a G-code file from your PC:").classes(
            "text-sm font-bold text-white"
        )
        ui.upload(
            label="Choose PC G-code file",
            auto_upload=True,
            max_file_size=MAX_SCHEDULED_FILE_SIZE,
            max_total_size=MAX_SCHEDULED_FILE_SIZE,
            max_files=1,
            on_upload=upload_selected_file,
        ).props(
            'outlined accept=".gcode,.gcode.gz,.gco,.g"'
        )
        uploaded_file_selector = ui.select(
            [],
            label="Selected PC G-code file",
            clearable=True,
        ).props("outlined").classes("w-full")
        ui.button(
            "Upload selected file and start print",
            on_click=lambda: start_upload_dialog.open(),
        ).props("color=positive")
        with ui.row().classes("w-full items-end gap-3 flex-wrap"):
            scheduled_print_time_input = ui.input(
                "Schedule time (your computer's local time)",
            ).props("outlined type=datetime-local")
            ui.button(
                "Schedule uploaded file",
                icon="schedule",
                on_click=schedule_uploaded_print,
            ).props("color=secondary")
        ui.label(
            "The uploaded file and schedule are saved on the server. "
            "The print can start while your browser is closed."
        ).classes("text-sm text-slate-400")
        ui.label("Scheduled prints").classes("neon-section-title")
        scheduled_print_list = ui.column().classes("w-full gap-2")
        ui.button(
            "Refresh scheduled prints",
            icon="refresh",
            on_click=refresh_scheduled_prints,
        ).props("flat")
        ui.separator()
        with ui.row().classes("w-full items-center justify-between gap-3"):
            ui.label("Print history").classes("neon-section-title")
            ui.button(
                "Refresh",
                icon="refresh",
                on_click=refresh_print_history,
            ).props("flat")
        print_history_list = ui.column().classes("w-full gap-2")

        with ui.dialog() as start_upload_dialog, ui.card():
            ui.label(
                "Upload this PC file to the selected printer location, select it, "
                "and start printing?"
            ).classes("neon-section-title")
            with ui.row():
                ui.button("Cancel", on_click=start_upload_dialog.close)
                ui.button(
                    "Start print",
                    on_click=confirm_start_uploaded_print,
                    color="positive",
                )

        with ui.dialog() as delete_dialog, ui.card():
            ui.label("Permanently delete this file?")
            with ui.row():
                ui.button("Cancel", on_click=delete_dialog.close)

                async def confirm_delete() -> None:
                    location = file_location_input.value or ""
                    path = file_path_input.value or ""
                    await run_client_request(
                        lambda client: client.delete_file(location, path)
                    )
                    delete_dialog.close()

                ui.button("Delete", on_click=confirm_delete, color="negative")

        ui.button("Delete file", on_click=delete_dialog.open).props(
            "outline color=negative"
        )

        ui.separator()
        ui.label("Print controls").classes("neon-section-title").props(
            "id=print-controls"
        )
        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            ui.button(
                "Pause Print",
                on_click=lambda: run_client_request(OctoPrintClient.pause_print),
            )
            ui.button(
                "Resume Print",
                on_click=lambda: run_client_request(OctoPrintClient.resume_print),
            )
            ui.button(
                "Cancel Print",
                on_click=lambda: run_client_request(OctoPrintClient.cancel_print),
            ).props("outline color=negative")
            ui.button(
                "Start Print",
                on_click=lambda: run_print_action(
                    "Start current printer file",
                    OctoPrintClient.start_print,
                ),
            )
            ui.button(
                "Restart Print",
                on_click=lambda: run_print_action(
                    "Restart current print",
                    OctoPrintClient.restart_print,
                ),
            )
        with ui.row().classes("w-full items-center gap-3 flex-wrap"):
            feedrate_input = ui.number(
                "Print speed override (%)",
                min=1,
                max=300,
                step=1,
                value=100,
            ).props("outlined")

            async def set_feedrate() -> None:
                percentage = feedrate_input.value
                if percentage is None:
                    ui.notify("Enter a feedrate percentage.", type="negative")
                    return
                await run_client_request(
                    lambda client: client.set_feedrate(percentage)
                )

            ui.button(
                "Set feedrate",
                on_click=set_feedrate,
            )

    



    intro_screen.set_visibility(True)
    loading_screen.set_visibility(False)
    printer_list_screen.set_visibility(False)
    add_printer_screen.set_visibility(False)
    printer_controls.set_visibility(False)
    printer_controls_ready = True
    if printers:
        update_selected_printer()

    def finish_intro() -> None:
        intro_screen.set_visibility(False)
        show_printer_dashboard()

    ui.timer(2.0, finish_intro, once=True, immediate=False)
    ui.timer(3.0, update_live_status)
    ui.timer(1.0, refresh_scheduled_prints, once=True, immediate=False)
    ui.timer(15.0, refresh_scheduled_prints, immediate=False)
    ui.timer(1.0, refresh_print_history, once=True, immediate=False)
    ui.timer(20.0, refresh_print_history, immediate=False)
    ui.timer(5.0, refresh_printer_connections, immediate=False)
