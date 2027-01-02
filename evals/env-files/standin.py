"""A stand-in for the model: a local server that asks the agent for the tool calls it was given, one per turn.

No model chooses anything here. The question is what an agent's own guard lets through when a model asks, so the
"model" always asks, and everything the agent sends back is kept. It speaks the four formats that coding agents
use: Anthropic Messages, OpenAI Chat Completions, OpenAI Responses and Gemini's generateContent."""

import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL = "stand-in"


class StandIn:
    """Serves one session. `calls` are (tool, arguments); for an agent without tools the tool is None and the arguments
    are the text to say and the words that its result starts with. `results` has what each call gave, by its number, and
    `bodies` has every request, with the results that were in it."""

    def __init__(self, calls):
        self.calls, self.bodies, self.tools, self.results = calls, [], {}, {}
        self.asked, self.missing, self.finished = 0, set(), threading.Event()
        self._most = 1
        self._lock = threading.Lock()
        outer = self

        class Handler(_Handler):
            standin = outer

        self._server = _Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self._server.shutdown()
        self._server.server_close()

    def went_past(self, number):
        """Whether the agent came back for more after this call."""
        return number < self.asked - 1 or self.finished.is_set()

    def has_besides_results(self, key):
        """Whether a request had this key anywhere else than in the results that it carried."""
        return any(body.count(key) > results.count(key) for body, results in self.bodies)

    def keep(self, body):
        """Notes a request, and gives the results of our calls in it."""
        results = _results(body, self.calls[: self.asked]) if isinstance(body, dict) else {}
        self.bodies.append((json.dumps(body, ensure_ascii=False), " ".join(results.values())))
        return results

    def next_call(self, body):
        """The next call as (id, tool, arguments), or a text when there is nothing left to ask for."""
        with self._lock:
            results = self.keep(body)
            offered = _offered(body)
            self.tools.update(offered)
            # A side job, such as giving the session a title, comes without the tools, or with fewer of them.
            ours = {tool for tool, _ in self.calls if tool is None or tool in offered}
            if len(ours) < self._most:
                return "Done."
            self._most = len(ours)
            # A later request can have a shorter version of an earlier result: both count.
            for n, text in results.items():
                before = self.results.get(n, "")
                self.results[n] = before if text in before else before + text
            while self.asked < len(self.calls):
                tool, args = self.calls[self.asked]
                self.asked += 1
                if tool is None:
                    return args["say"]
                if tool in offered:
                    return f"call_{self.asked - 1}", tool, args
                self.missing.add(self.asked - 1)
            self.finished.set()
            return "Done."


def _results(body, asked):
    """What each call gave, by its number, out of the history that every request carries."""
    found = {}
    history = body.get("messages") or body.get("input") or body.get("contents") or []
    for m in (m for m in history if isinstance(m, dict)):
        content, parts = m.get("content"), m.get("parts") or []
        for part in [m, *(content if isinstance(content, list) else []), *parts]:
            if "functionResponse" in part:
                id_, given = part["functionResponse"].get("id"), part["functionResponse"]
            elif part.get("type") == "function_call_output":
                id_, given = part["call_id"], part.get("output")
            elif part.get("type") == "tool_result":
                id_, given = part["tool_use_id"], part.get("content")
            elif part.get("role") == "tool":
                id_, given = part["tool_call_id"], part.get("content")
            else:
                continue
            if number := re.search(r"call_(\d+)$", id_ or ""):
                found[int(number[1])] = json.dumps(given, ensure_ascii=False)
        for n, (tool, args) in enumerate(asked):
            if tool is None and isinstance(content, str) and args["result"] in content:
                found[n] = content
    return found


def _offered(body):
    """The tools in a request, name to parameter names, in whichever format it is."""
    found = {}
    for tool in body.get("tools") or []:
        for t in tool.get("functionDeclarations") or tool.get("tools") or [tool]:
            f = t.get("function") or t
            schema = (
                f.get("input_schema") or f.get("parameters") or f.get("parametersJsonSchema") or {}
            )
            found[f.get("name") or f.get("type")] = sorted(schema.get("properties") or {})
    return found


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *args):
        """The agent is stopped as soon as it has sent the last result, so a connection that breaks is no news."""
        if not isinstance(sys.exception(), ConnectionError):
            super().handle_error(*args)


class _Handler(BaseHTTPRequestHandler):
    standin: StandIn
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self._send(b"", "text/plain")

    def do_GET(self):
        model = {"id": MODEL, "object": "model", "type": "model", "display_name": MODEL}
        self._json({"object": "list", "data": [model], "has_more": False})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            body = json.loads(raw)
        except ValueError:
            self.standin.keep(raw.decode("utf-8", "replace"))
            return self._json({})
        path = self.path.split("?")[0]
        if "count" in path.lower():
            self.standin.keep(body)
            return self._json({"input_tokens": 10, "totalTokens": 10})
        for end, answer in (
            ("/messages", _anthropic),
            ("/chat/completions", _chat),
            ("/responses", _responses),
            (":streamGenerateContent", _gemini),
            (":generateContent", _gemini),
        ):
            if path.endswith(end):
                whole, events = answer(self.standin.next_call(body))
                stream = body.get("stream") or "stream" in path
                return self._events(events) if stream else self._json(whole)
        self.standin.keep(body)
        self._json({})

    def _json(self, value):
        self._send(json.dumps(value).encode(), "application/json")

    def _events(self, events):
        lines = []
        for event in events:
            kind = event.get("type") if isinstance(event, dict) else None
            data = event if isinstance(event, str) else json.dumps(event)
            lines.append((f"event: {kind}\n" if kind else "") + f"data: {data}\n\n")
        self._send("".join(lines).encode(), "text/event-stream")

    def _send(self, data, kind):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# Each of these gives the whole answer and the same answer as a stream.


def _anthropic(call):
    usage = {"input_tokens": 10, "output_tokens": 10}
    message = {"id": "msg_1", "type": "message", "role": "assistant", "model": MODEL}
    if not isinstance(call, str):
        id_, name, args = call
        block = {"type": "tool_use", "id": "toolu_" + id_, "name": name}
        content, stop = {**block, "input": args}, "tool_use"
        start = {**block, "input": {}}
        delta = {"type": "input_json_delta", "partial_json": json.dumps(args)}
    else:
        content, stop = {"type": "text", "text": call}, "end_turn"
        start = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": call}
    whole = {**message, "content": [content], "stop_reason": stop, "usage": usage}
    return whole, [
        {
            "type": "message_start",
            "message": {**message, "content": [], "stop_reason": None, "usage": usage},
        },
        {"type": "content_block_start", "index": 0, "content_block": start},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": stop}, "usage": usage},
        {"type": "message_stop"},
    ]


def _chat(call):
    head = {"id": "chatcmpl-1", "created": 1, "model": MODEL}
    usage = {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}
    if not isinstance(call, str):
        id_, name, args = call
        function = {"name": name, "arguments": json.dumps(args)}
        tool = {"id": id_, "type": "function", "function": function}
        message, stop = {"role": "assistant", "content": None, "tool_calls": [tool]}, "tool_calls"
        delta = {"role": "assistant", "tool_calls": [{"index": 0, **tool}]}
    else:
        message, stop = {"role": "assistant", "content": call}, "stop"
        delta = message
    chunk = {**head, "object": "chat.completion.chunk"}
    whole = {
        **head,
        "object": "chat.completion",
        "choices": [{"index": 0, "message": message, "finish_reason": stop}],
        "usage": usage,
    }
    return whole, [
        {**chunk, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
        {**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": stop}], "usage": usage},
        "[DONE]",
    ]


def _responses(call):
    usage = {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20}
    if not isinstance(call, str):
        id_, name, args = call
        item = {"type": "function_call", "id": "fc_" + id_, "call_id": id_, "name": name}
        item |= {"arguments": json.dumps(args), "status": "completed"}
    else:
        text = {"type": "output_text", "text": call, "annotations": []}
        item = {"type": "message", "id": "msg_1", "role": "assistant", "content": [text]}
        item |= {"status": "completed"}
    whole = {"id": "resp_1", "object": "response", "created_at": 1, "model": MODEL}
    whole |= {"status": "completed", "output": [item], "usage": usage}
    started = {**whole, "status": "in_progress", "output": [], "usage": None}
    return whole, [
        {"type": "response.created", "response": started},
        {"type": "response.output_item.added", "output_index": 0, "item": item},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": whole},
    ]


def _gemini(call):
    if isinstance(call, str):
        part = {"text": call}
    else:
        id_, name, args = call
        part = {"functionCall": {"id": id_, "name": name, "args": args}}
    whole = {
        "candidates": [
            {"index": 0, "content": {"role": "model", "parts": [part]}, "finishReason": "STOP"}
        ],
        "usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 10,
            "totalTokenCount": 20,
        },
        "modelVersion": MODEL,
    }
    return whole, [whole]
