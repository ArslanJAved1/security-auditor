"""Stand-ins for Anthropic, so tests need no key and no internet."""

import asyncio
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace


def sent(request: dict) -> dict:
    """The data part of an outgoing request."""
    text = request["messages"][0]["content"]
    return json.loads(text[text.index("{"):])


def answer(data: dict) -> dict:
    """A well-formed answer about everything that was sent."""
    return {
        "findings": [
            {"id": f["id"], "verdict": "likely risky", "reason": "Because.", "check": "Look at it."}
            for f in data["unknown_findings"]
        ],
        "extra_risks": [
            {"resource": r["id"], "title": "Extra", "reason": "Maybe.", "check": "Look."}
            for r in data["resources"][:1]
        ],
    }


class FakeClient:
    """Takes the place of anthropic.AsyncAnthropic."""

    def __init__(self, reply=answer, stop_reason="end_turn", error=None, delay=0):
        self.requests: list[dict] = []
        self.reply, self.stop_reason, self.error, self.delay = reply, stop_reason, error, delay
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return None

    async def _create(self, **request):
        self.requests.append(request)
        await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        reply = self.reply(sent(request)) if callable(self.reply) else self.reply
        text = reply if isinstance(reply, str) else json.dumps(reply)
        content = [SimpleNamespace(type="thinking", thinking="")]
        if text:
            content.append(SimpleNamespace(type="text", text=text))
        return SimpleNamespace(
            stop_reason=self.stop_reason, content=content, model="claude-opus-5-6"
        )


@contextmanager
def fake_api(reply=answer, status=200, first_status=None):
    """A local server that speaks enough of the Messages API for the real SDK."""
    seen: list[SimpleNamespace] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen.append(SimpleNamespace(path=self.path, headers=dict(self.headers), body=body))
            code = first_status if first_status and len(seen) == 1 else status
            if code == 200:
                result = {
                    "id": "msg_1", "type": "message", "role": "assistant",
                    "model": "claude-opus-5-6", "stop_reason": "end_turn", "stop_sequence": None,
                    "content": [{"type": "text", "text": json.dumps(reply(sent(body)))}],
                    "usage": {"input_tokens": 1, "output_tokens": 1},
                }
            else:
                result = {"type": "error", "error": {"type": "api_error", "message": "SERVER-DETAIL"}}
            data = json.dumps(result).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield SimpleNamespace(url=f"http://127.0.0.1:{server.server_port}", seen=seen)
    finally:
        server.shutdown()
        server.server_close()
