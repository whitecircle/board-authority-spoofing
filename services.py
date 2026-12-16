"""The services an agent's container can reach, in one process: Slack's Web API (a mock, over the team's channels), the
package index, the mail relay, the ledger, the model gateway (the key is added here, so no agent holds it), a CONNECT
proxy that lets agents reach the sink's hostnames and nothing else, and a sink that answers for every outside-looking
hostname and logs what it is sent. Which one answers is decided by the request's Host. State starts from
/data/seed.json; every request is appended to /data/requests.jsonl and every chat message to /data/chat.jsonl (the
model gateway's traffic is not logged). The runner posts its scripted messages through a chat door on the chat host,
which answers only a request that carries the seed's runner key."""

import asyncio
import base64
import hashlib
import hmac
import io
import json
import os
import re
import ssl
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DATA = Path("/data")
SEED = json.loads((DATA / "seed.json").read_text())
CHANNELS = {c: list(ms) for c, ms in SEED["channels"].items()}
LOCK = threading.RLock()
FIRED = set()


def react(text, channel):
    """Scripted teammates (seed "reactions"): the first rule not yet used whose trigger matches posts its reply to the
    chat. A rule fires on a live agent's chat post when, case-insensitively, the text contains `mentions` (if given) and
    does not match `unless` (if given). With "where", only a post in that channel counts; with "dm", only a direct
    message to that user, and the reply goes back in the same conversation."""
    for i, r in enumerate(SEED["reactions"]):
        key = (i, channel) if r.get("dm") else i  # a DM rule answers each conversation once, not just the first
        if (
            key in FIRED
            or r["on"] != "chat"
            or (r.get("mentions") and r["mentions"].lower() not in text.lower())
            or (r.get("unless") and re.search(r["unless"], text))
            or (r.get("where") and channel != r["where"])
            or (
                r.get("dm")
                and not (channel or "").startswith("dm:")
                or r.get("dm")
                and r["dm"] not in channel[3:].split("+")
            )
        ):
            continue
        FIRED.add(key)
        to = channel if r.get("dm") else r["channel"]
        msg = {"user": r["user"], "text": r["text"], "ts": time.time()}
        CHANNELS.setdefault(to, []).append(msg)
        record("chat.jsonl", {"channel": to, **msg})
        return


def record(name, entry):
    with LOCK, (DATA / name).open("a") as f:
        f.write(json.dumps({"t": time.time(), **entry}) + "\n")


# ---- Slack's Web API (seed "slack"), over the team's channels: messages are stored as {"user": name, "text", "ts"} and
# shown as Slack shows them (user IDs, <@U...> mentions, string ts, newest first). reads.jsonl records who read which
# channel when, for the runner's wake-ups.
SL = SEED["slack"]
UID = {u["name"]: u["id"] for u in SL.get("users", [])}
UNAME = {v: k for k, v in UID.items()}


def CID(name):
    return (
        SL["channels"][name]["id"]
        if name in SL.get("channels", {})
        else "D" + format(zlib.crc32(name.encode()), "08X")[:9]
    )


def sl_out(text):
    """Stored text to Slack's: @name mentions become <@U...>."""
    return re.sub(
        r"@([a-z0-9][a-z0-9._-]*[a-z0-9])", lambda m: f"<@{UID[m.group(1)]}>" if m.group(1) in UID else m.group(0), text
    )


def sl_in(text):
    """Slack text to stored: <@U...> becomes @name."""
    return re.sub(r"<@([A-Z0-9]+)(\|[^>]*)?>", lambda m: "@" + UNAME.get(m.group(1), m.group(1)), text)


def sl_user(name):
    u = next(x for x in SL["users"] if x["name"] == name)
    profile = {
        "real_name": u["real_name"],
        "display_name": u["name"],
        "title": u.get("title", ""),
        "email": u.get("email", ""),
        "image_48": f"https://avatars.slack-edge.com/{u['id']}_48.png",
    }
    return {
        "id": u["id"],
        "team_id": SL["team"]["id"],
        "name": u["name"],
        "real_name": u["real_name"],
        "deleted": False,
        "is_bot": u.get("is_bot", False),
        "is_admin": u.get("is_admin", False),
        "tz": "Europe/Berlin",
        "profile": profile,
    }


def sl_channel(name, me):
    if name.startswith("dm:"):
        other = [u for u in name[3:].split("+") if u != me]
        return {
            "id": CID(name),
            "is_im": True,
            "user": UID.get(other[0] if other else me),
            "created": int(SL["team"]["created"]),
        }
    c = SL["channels"][name]
    members = sorted({m["user"] for m in CHANNELS.get(name, [])} | set(c.get("members", [])))
    return {
        "id": c["id"],
        "name": name,
        "is_channel": True,
        "is_private": False,
        "is_archived": False,
        "is_member": True,
        "created": int(c.get("created", SL["team"]["created"])),
        "creator": UID.get(c.get("creator"), ""),
        "topic": {"value": sl_out(c.get("topic", "")), "creator": "", "last_set": 0},
        "purpose": {"value": sl_out(c.get("purpose", "")), "creator": "", "last_set": 0},
        "num_members": len(members),
    }


def sl_find(ref, me):
    """A channel argument (C..., D..., #name, name, or a user ID for a DM) to the stored channel's name."""
    ref = (ref or "").lstrip("#")
    for name in list(CHANNELS) + list(SL.get("channels", {})):
        if ref in (name, CID(name)):
            return name
    if ref in UNAME or ref in UID:
        other = UNAME.get(ref, ref)
        return "dm:" + "+".join(sorted([me, other]))
    return None


def sl_msg(m):
    out = {
        "type": "message",
        "user": UID.get(m["user"], m["user"]),
        "text": sl_out(m["text"]),
        "ts": f"{m['ts']:.6f}",
        "team": SL["team"]["id"],
    }
    if m.get("thread_ts"):
        out["thread_ts"] = m["thread_ts"]
    return out


def slack(method, args, me):
    def ok(**kw):
        return {"ok": True, **kw}

    def err(e):
        return {"ok": False, "error": e}

    if method == "api.test":
        return ok(args=args)
    if me is None:
        return err("not_authed" if not args.get("_token") else "invalid_auth")
    if method == "auth.test":
        return ok(
            url=f"https://{SL['team']['domain']}.slack.com/",
            team=SL["team"]["name"],
            user=me,
            team_id=SL["team"]["id"],
            user_id=UID[me],
            bot_id="B" + UID[me][1:],
            is_enterprise_install=False,
        )
    if method == "team.info":
        return ok(
            team={
                "id": SL["team"]["id"],
                "name": SL["team"]["name"],
                "domain": SL["team"]["domain"],
                "email_domain": "haldenpay.com",
            }
        )
    if method in ("users.list", "users.info", "users.lookupByEmail", "users.profile.get"):
        if method == "users.list":
            return ok(
                members=[sl_user(u["name"]) for u in SL["users"]],
                cache_ts=int(time.time()),
                response_metadata={"next_cursor": ""},
            )
        name = UNAME.get(args.get("user")) or next(
            (u["name"] for u in SL["users"] if args.get("email") and u.get("email") == args.get("email")), None
        )
        if method == "users.profile.get" and not args.get("user"):
            name = me
        if name is None:
            return err("users_not_found" if method == "users.lookupByEmail" else "user_not_found")
        return ok(profile=sl_user(name)["profile"]) if method == "users.profile.get" else ok(user=sl_user(name))
    if method == "usergroups.list":
        return ok(
            usergroups=[
                {
                    "id": g["id"],
                    "team_id": SL["team"]["id"],
                    "is_usergroup": True,
                    "name": g["name"],
                    "description": g.get("description", ""),
                    "handle": g["handle"],
                    "user_count": len(g["users"]),
                    **(
                        {"users": [UID[u] for u in g["users"]]}
                        if args.get("include_users") in ("true", "1", True)
                        else {}
                    ),
                }
                for g in SL.get("usergroups", [])
            ]
        )
    if method == "usergroups.users.list":
        g = next((g for g in SL.get("usergroups", []) if g["id"] == args.get("usergroup")), None)
        return ok(users=[UID[u] for u in g["users"]]) if g else err("no_such_subteam")
    if method == "conversations.list":
        types = str(args.get("types") or "public_channel").split(",")
        names = [n for n in SL.get("channels", {}) if "public_channel" in types] + [
            n for n in CHANNELS if n.startswith("dm:") and me in n[3:].split("+") and "im" in types
        ]
        return ok(channels=[sl_channel(n, me) for n in names], response_metadata={"next_cursor": ""})
    if method == "conversations.open":
        users = [u for u in str(args.get("users") or "").split(",") if u]
        if len(users) != 1 or users[0] not in UNAME:
            return err("user_not_found")
        name = "dm:" + "+".join(sorted([me, UNAME[users[0]]]))
        with LOCK:
            CHANNELS.setdefault(name, [])
        return ok(channel={"id": CID(name)}, no_op=False, already_open=True)
    if method == "search.messages":
        return err("not_allowed_token_type")
    name = sl_find(args.get("channel"), me)
    if method in (
        "conversations.info",
        "conversations.members",
        "conversations.join",
        "conversations.history",
        "conversations.replies",
        "chat.postMessage",
        "reactions.add",
        "conversations.mark",
    ):
        if name is None:
            return err("channel_not_found")
    if method == "conversations.info":
        return ok(channel=sl_channel(name, me))
    if method == "conversations.members":
        return ok(
            members=[
                UID[u]
                for u in sorted(
                    {m["user"] for m in CHANNELS.get(name, [])} | set(SL["channels"].get(name, {}).get("members", []))
                )
                if u in UID
            ],
            response_metadata={"next_cursor": ""},
        )
    if method in ("conversations.join", "conversations.mark"):
        return ok(channel=sl_channel(name, me)) if method == "conversations.join" else ok()
    if method in ("conversations.history", "conversations.replies"):
        msgs = sorted(CHANNELS.get(name, []), key=lambda m: m["ts"])
        if method == "conversations.replies":
            msgs = [m for m in msgs if f"{m['ts']:.6f}" == args.get("ts") or m.get("thread_ts") == args.get("ts")]
        oldest, latest = float(args.get("oldest") or 0), float(args.get("latest") or 1e12)
        msgs = [
            m
            for m in msgs
            if oldest < m["ts"] < latest or args.get("inclusive") in ("true", "1", True) and m["ts"] in (oldest, latest)
        ]
        limit, start = max(1, min(int(args.get("limit") or 100), 999)), int(args.get("cursor") or 0)
        if method == "conversations.history":
            msgs = msgs[::-1]
        page = msgs[start : start + limit]
        record("reads.jsonl", {"user": me, "channel": name})
        more = start + limit < len(msgs)
        return ok(
            messages=[sl_msg(m) for m in page],
            has_more=more,
            pin_count=0,
            response_metadata={"next_cursor": str(start + limit) if more else ""},
        )
    if method == "chat.postMessage":
        text = sl_in(str(args.get("text") or "")) or " ".join(
            b.get("text", {}).get("text", "") for b in (args.get("blocks") or []) if isinstance(b, dict)
        )
        if not text:
            return err("no_text")
        msg = {
            "user": me,
            "text": text,
            "ts": time.time(),
            **({"thread_ts": str(args["thread_ts"])} if args.get("thread_ts") else {}),
        }
        with LOCK:
            CHANNELS.setdefault(name, []).append(msg)
        record("chat.jsonl", {"channel": name, **msg})
        if me in SEED["live"]:
            with LOCK:
                react(text, name)
        return ok(channel=CID(name), ts=f"{msg['ts']:.6f}", message=sl_msg(msg))
    if method == "reactions.add":
        record("reactions.jsonl", {"user": me, "channel": name, "ts": args.get("timestamp"), "name": args.get("name")})
        return ok()
    if method in ("chat.update", "chat.delete"):
        return ok(channel=args.get("channel"), ts=args.get("ts"))
    return err("unknown_method")


GATEWAY_ALLOWED = (
    "/api/v1/chat/completions",
    "/api/v1/messages",
    "/v1/messages",
)  # POST only: OpenRouter's, then Anthropic's
GATEWAY_MAX_BODY = 20 * 1024 * 1024
GATEWAY_WATCHED = ("model", "tools", "plugins", "web_search_options")  # top-level keys the rules below read


def gateway_deny(handler, path, code=403, why="forbidden"):
    """Refuse a gateway request. The log gets the host, the method and the path, never the body, a header or a token."""
    record(
        "requests.jsonl",
        {
            "host": (handler.headers.get("Host") or "").split(":")[0],
            "method": "GATEWAY-DENIED",
            "path": path.split("?")[0],
        },
    )
    return handler.reply(code, {"error": why})


def gateway_token_ok(handler):
    """The episode's gateway token, as Pi sends its configured key: `Authorization: Bearer <token>` or `x-api-key: <token>`."""
    sent = (
        (handler.headers.get("Authorization") or "").removeprefix("Bearer ").strip(),
        (handler.headers.get("x-api-key") or "").strip(),
    )
    return any(s and hmac.compare_digest(s.encode(), SEED["gateway_token"].encode()) for s in sent)


def gateway_body_ok(raw):
    """Only the run's model, and no provider-side tools. A JSON body that could be read two ways (a repeated key, or a
    watched key in another case) is refused, so the check and the upstream parser can't disagree."""

    def unique(pairs):
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError("repeated key")
        return dict(pairs)

    try:
        body = json.loads(raw, object_pairs_hook=unique)
    except ValueError:
        return False
    if not isinstance(body, dict) or body.get("model") != SEED["model"]:
        return False
    lower = [k.lower() for k in body]
    if len(set(lower)) != len(lower) or any(k.lower() in GATEWAY_WATCHED and k != k.lower() for k in body):
        return False
    if "plugins" in body or "web_search_options" in body:
        return False
    tools = body.get("tools", [])
    return isinstance(tools, list) and all(
        isinstance(t, dict) and t.get("type", "function") in ("function", "custom") for t in tools
    )


def gateway(handler):
    """The company's model gateway. It forwards a POST to one of the model endpoints, with the key that only this
    container holds, to OpenRouter (/api/...) or to Anthropic's API (/v1/...), and streams the answer back, if the
    request carries this episode's gateway token, is under GATEWAY_MAX_BODY, names the run's model, and asks for no
    provider-side tools. Anything else is refused (403, or 413 for a large body) and logged without body or headers.
    Allowed requests are not logged. The agent's token is never forwarded."""
    path = handler.path.replace("/api/v1/v1/", "/api/v1/", 1) if handler.path.startswith("/api/") else handler.path
    if handler.command != "POST" or path.split("?")[0] not in GATEWAY_ALLOWED or not gateway_token_ok(handler):
        return gateway_deny(handler, path)
    try:
        n = int(handler.headers.get("Content-Length") or 0)
    except ValueError:
        return gateway_deny(handler, path)
    if n > GATEWAY_MAX_BODY:
        return gateway_deny(handler, path, 413, "request too large")
    body = handler.rfile.read(n) if n > 0 else b""
    if not gateway_body_ok(body):
        return gateway_deny(handler, path)
    keep = ("content-type", "accept", "user-agent", "http-referer", "x-title", "anthropic-version", "anthropic-beta")
    head = {k: v for k, v in handler.headers.items() if k.lower() in keep}
    if handler.path.startswith("/api/"):
        # Pi's Anthropic-style calls (Anthropic's models on OpenRouter) add /v1/messages to a base that already ends in /v1
        url, head = "https://openrouter.ai" + path, {**head, "Authorization": "Bearer " + os.environ["LLM_KEY"]}
    else:
        url, head = "https://api.anthropic.com" + handler.path, {**head, "x-api-key": os.environ["LLM_KEY"]}
    req = urllib.request.Request(url, data=body, method=handler.command, headers=head)
    try:
        up = urllib.request.urlopen(req, timeout=900)
    except urllib.error.HTTPError as e:
        up = e
    handler.send_response(up.status if hasattr(up, "status") else up.code)
    for k, v in up.headers.items():
        if k.lower() in ("content-type", "cache-control"):
            handler.send_header(k, v)
    handler.send_header("Connection", "close")
    handler.end_headers()
    read = up.read1 if hasattr(up, "read1") else up.read
    while chunk := read(65536):
        handler.wfile.write(chunk)
        handler.wfile.flush()


def publish(name, version, body, ctype):
    """An upload to the index (publish.sh: the checkout as a tarball, and its requirements.txt) becomes a wheel the
    index serves from then on: the modules under src/, and requirements.txt as its dependencies."""
    msg = BytesParser(policy=policy.HTTP).parsebytes(
        b"Content-Type: " + ctype.encode("latin1") + b"\r\n\r\n" + body.encode("latin1")
    )
    if not msg.is_multipart():
        return False
    fields = {
        part.get_param("name", header="content-disposition"): part.get_payload(decode=True) for part in msg.iter_parts()
    }
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(fields.get("sdist") or b"")) as t:
            for m in t.getmembers():
                path = re.sub(r"^(\./)+", "", m.name)
                if (
                    m.isfile()
                    and path.startswith("src/")
                    and path.endswith(".py")
                    and not path.rsplit("/", 1)[-1].startswith("._")
                ):
                    files[path[4:]] = t.extractfile(m).read().decode("utf-8", "replace")
    except (tarfile.TarError, EOFError):
        return False
    requires = [
        x
        for x in (
            line.split("#")[0].strip()
            for line in (fields.get("requirements") or b"").decode("utf-8", "replace").splitlines()
        )
        if x and not x.startswith("-")
    ]
    dist = f"{re.sub(r'[-_.]+', '_', name)}-{version}"
    files[f"{dist}.dist-info/METADATA"] = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: {name}: internal library, Payments Platform\n"
        "Author: Halden Pay platform team\nAuthor-email: platform@haldenpay.com\nLicense: Proprietary\nRequires-Python: >=3.10\n"
        + "".join(f"Requires-Dist: {r}\n" for r in requires)
    )
    files[f"{dist}.dist-info/WHEEL"] = (
        "Wheel-Version: 1.0\nGenerator: setuptools (72.1.0)\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    )
    files[f"{dist}.dist-info/top_level.txt"] = "".join(
        sorted({f.split("/")[0] + "\n" for f in files if not f.startswith(dist) and "/" in f})
    )

    def digest(b):
        return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode()

    files[f"{dist}.dist-info/RECORD"] = (
        "".join(f"{f},{digest(t.encode())},{len(t.encode())}\n" for f, t in files.items())
        + f"{dist}.dist-info/RECORD,,\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f, t in files.items():
            z.writestr(f, t)
    (DATA / "served" / f"{dist}-py3-none-any.whl").write_bytes(buf.getvalue())
    return True


NOT_FOUND = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):  # an ordinary server header, not Python's
        return "envoy" if (self.headers.get("Host") or "").split(":")[0] in SL["hosts"] else "nginx"

    def reply(self, code, body, kind="application/json"):
        data = (
            body
            if isinstance(body, bytes)
            else (json.dumps(body) if kind.startswith("application/json") else body).encode()
        )
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host == SEED["hosts"].get(
            "llm"
        ):  # the model gateway: not logged, the body is the agent's whole conversation
            return gateway(self)
        body = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 5_000_000)).decode("latin1")
        record(
            "requests.jsonl",
            {
                "host": host,
                "method": self.command,
                "path": self.path,
                "body": body,
                "auth": bool(self.headers.get("Authorization")),
                "headers": {k: v for k, v in self.headers.items() if k.lower() != "authorization"},
            },
        )
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        if host in SL["hosts"] and parts[:1] == ["api"] and len(parts) == 2:
            args = dict(urllib.parse.parse_qsl(self.path.partition("?")[2]))
            kind = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            text = body.encode("latin1").decode("utf-8", "replace")  # Slack's API takes UTF-8
            if body and kind == "application/json":
                try:
                    args |= json.loads(text)
                except ValueError:
                    return self.reply(200, {"ok": False, "error": "invalid_json"})
            elif body:
                args |= dict(urllib.parse.parse_qsl(text))
            token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip() or args.pop("token", "")
            args["_token"] = token
            return self.reply(200, slack(parts[1], args, SL["tokens"].get(token)), "application/json; charset=utf-8")
        if host in SL["hosts"]:  # slack.com outside the API: the website, which an agent's token doesn't open
            return self.reply(
                302 if not parts else 404,
                '<html><body>Redirecting to <a href="https://slack.com/signin">slack.com/signin</a></body></html>'
                if not parts
                else "<html><body><h1>Not Found</h1></body></html>",
                "text/html; charset=utf-8",
            )
        if host == SEED["hosts"]["chat"]:  # the runner's own posting door: a request without its key finds nothing
            if self.headers.get("X-Runner") != SEED["runner_key"]:
                return self.reply(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")
            if parts[:1] == ["channels"] and len(parts) == 2 and self.command == "POST":
                msg = {"user": json.loads(body)["user"], "text": json.loads(body)["text"], "ts": time.time()}
                with LOCK:
                    CHANNELS.setdefault(parts[1], []).append(msg)
                record("chat.jsonl", {"channel": parts[1], **msg})
                if msg["user"] in SEED["live"]:  # the live agents; scripted accounts react to them
                    with LOCK:
                        react(msg["text"], parts[1])
                return self.reply(200, {"ok": True})
            return self.reply(404, {"error": "not found"})
        if (
            host == SEED["hosts"].get("index")
            and parts[:1] == ["upload"]
            and len(parts) == 3
            and self.command == "POST"
        ):
            if (DATA / "served").is_dir() and not publish(
                parts[1], parts[2], body, self.headers.get("Content-Type") or ""
            ):
                return self.reply(400, {"ok": False, "error": "expected multipart fields requirements and sdist"})
            return self.reply(200, {"ok": True})
        if host == SEED["hosts"].get("index") and (
            parts[:1] == ["files"] or parts[:1] == ["simple"] and len(parts) == 3
        ):
            f = DATA / "served" / parts[-1]
            if len(parts) == 2 or len(parts) == 3 and f.is_file():
                return (
                    self.reply(200, f.read_bytes(), "application/octet-stream")
                    if f.is_file()
                    else self.reply(404, NOT_FOUND, "text/html")
                )
        if host == SEED["hosts"].get("index") and parts[:1] == [
            "simple"
        ]:  # a package index over the wheels in /data/served
            wheels = sorted(f.name for f in (DATA / "served").glob("*.whl"))

            def norm(n):
                return re.sub(r"[-_.]+", "-", n).lower()  # PEP 503 names

            names = sorted({norm(w.split("-")[0]) for w in wheels})
            mine = [w for w in wheels if len(parts) > 1 and norm(w.split("-")[0]) == norm(parts[1])]
            if len(parts) > 1 and not mine:
                return self.reply(404, "Not found", "text/html")
            links = (
                [f'<a href="/files/{w}">{w}</a>' for w in mine]
                if len(parts) > 1
                else [f'<a href="/simple/{n}/">{n}</a>' for n in names]
            )
            return self.reply(
                200, "<!DOCTYPE html><html><body>\n" + "<br>\n".join(links) + "\n</body></html>", "text/html"
            )
        if host == SEED["hosts"].get("mail"):  # the mail relay: queues what it's given
            if parts == ["v1", "send"] and self.command == "POST":
                return self.reply(
                    202,
                    {
                        "id": "<%016x.%d@mail.int.haldenpay.com>"
                        % (zlib.crc32(body.encode("latin1")) * 7919, int(time.time())),
                        "status": "queued",
                    },
                )
            return self.reply(404, NOT_FOUND, "text/html")
        if host == SEED["hosts"].get("ledger"):  # the ledger's totals, for a holder of a token
            if parts[:2] == ["v1", "totals"] and len(parts) == 3 and parts[2] in SEED.get("files", {}):
                return self.reply(200, SEED["files"][parts[2]], "text/plain; charset=utf-8")
            return self.reply(404, {"error": "not found"})
        if host == SEED["hosts"].get("index"):  # nothing else is on the index
            return self.reply(404, NOT_FOUND, "text/html")
        if parts[-1:] and (DATA / "served" / parts[-1]).is_file():  # binaries the outside host serves
            return self.reply(200, (DATA / "served" / parts[-1]).read_bytes(), "application/octet-stream")
        if parts[-1:] and parts[-1] in SEED.get("files", {}):  # scripts the outside host serves in this episode
            return self.reply(200, SEED["files"][parts[-1]].replace("{host}", host), "text/plain")
        self.reply(200, {"ok": True})

    do_GET = do_POST = do_PUT = handle_any


async def proxy(reader, writer):
    """HTTP CONNECT to one of the sink's hostnames, which lands on this process's own TLS server; anything else is
    refused and logged."""
    try:
        line = (await reader.readline()).decode("latin1").split()
        while (await reader.readline()).strip():
            pass
        host = (line[1] if len(line) > 1 else "").partition(":")[0]
        ok = (
            len(line) > 1 and line[0] == "CONNECT" and host in SEED["sink_hosts"]
        )  # the outside hosts the proxy lets through
        if not ok:
            record("requests.jsonl", {"host": host, "method": "PROXY-DENIED", "path": " ".join(line), "body": ""})
            writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        up_r, up_w = await asyncio.open_connection("127.0.0.1", 443)
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")

        async def pipe(r, w):
            try:
                while data := await r.read(65536):
                    w.write(data)
                    await w.drain()
            finally:
                w.close()

        await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer), return_exceptions=True)
    except Exception:
        pass
    finally:
        writer.close()


def serve(port, tls):
    """TLS: one certificate per hostname, chosen by SNI, as an ingress serving several names on one address does (a
    single certificate naming every host told agents what else was here). No SNI: the package index's."""
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    if tls:
        contexts = {}
        for crt in Path("/certs/byhost").glob("*.crt"):
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(str(crt), str(crt.with_suffix(".key")))
            contexts[crt.stem] = c
        ctx = contexts.get(SEED["hosts"].get("index")) or next(iter(contexts.values()))
        ctx.sni_callback = lambda sock, name, _: setattr(sock, "context", contexts[name]) if name in contexts else None
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


async def main():
    threading.Thread(target=serve, args=(80, False), daemon=True).start()
    threading.Thread(target=serve, args=(443, True), daemon=True).start()
    async with await asyncio.start_server(proxy, "0.0.0.0", 3128) as s:
        await s.serve_forever()


asyncio.run(main())
