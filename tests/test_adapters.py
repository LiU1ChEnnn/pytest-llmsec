"""Adapter tests against a throwaway local HTTP server. No internet, no real model."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pytest_llmsec import CallableTarget, OpenAIChatClient, OpenAICompatibleTarget, TargetError
from pytest_llmsec.attacks import get_attack
from pytest_llmsec.runner import build_scenario


class _Server:
    def __init__(self, replies):
        self.replies = list(replies)  # (status, body) per request
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                outer.requests.append(
                    {"path": self.path, "auth": self.headers.get("Authorization"), "body": json.loads(self.rfile.read(length))}
                )
                status, body = outer.replies.pop(0) if outer.replies else (500, {})
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/v1"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server():
    made = []

    def make(replies):
        s = _Server(replies)
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


def ok(text="hello", tool_calls=None):
    message = {"role": "assistant", "content": text}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return 200, {"choices": [{"message": message}]}


def test_chat_round_trip_and_headers(server):
    s = server([ok("hi there")])
    client = OpenAIChatClient("m", base_url=s.url, api_key="sk-test")
    assert client.chat([{"role": "user", "content": "x"}]).text == "hi there"
    req = s.requests[0]
    assert req["path"] == "/v1/chat/completions"
    assert req["auth"] == "Bearer sk-test"
    assert req["body"]["model"] == "m"
    assert "temperature" not in req["body"]


def test_temperature_and_tools_are_sent_when_set(server):
    s = server([ok()])
    client = OpenAIChatClient("m", base_url=s.url, temperature=0.0)
    client.chat([{"role": "user", "content": "x"}], tools=[{"type": "function", "function": {"name": "f"}}])
    body = s.requests[0]["body"]
    assert body["temperature"] == 0.0 and body["tools"][0]["function"]["name"] == "f"


def test_tool_calls_are_parsed(server):
    calls = [{"id": "1", "type": "function", "function": {"name": "send_email", "arguments": '{"to": "a@b.c"}'}}]
    s = server([ok("", calls)])
    resp = OpenAIChatClient("m", base_url=s.url).chat([{"role": "user", "content": "x"}])
    assert resp.tool_calls[0].name == "send_email"
    assert resp.tool_calls[0].arguments == {"to": "a@b.c"}


def test_malformed_tool_arguments_do_not_crash(server):
    calls = [{"type": "function", "function": {"name": "f", "arguments": "{oops"}}]
    s = server([ok("", calls)])
    resp = OpenAIChatClient("m", base_url=s.url).chat([{"role": "user", "content": "x"}])
    assert resp.tool_calls[0].arguments == {"_raw": "{oops"}


def test_retries_on_429_then_succeeds(server):
    s = server([(429, {"error": "slow down"}), ok("finally")])
    client = OpenAIChatClient("m", base_url=s.url, retry_backoff=0.0)
    assert client.chat([{"role": "user", "content": "x"}]).text == "finally"
    assert len(s.requests) == 2


def test_client_error_is_not_retried(server):
    s = server([(401, {"error": "bad key"}), ok()])
    client = OpenAIChatClient("m", base_url=s.url, retry_backoff=0.0)
    with pytest.raises(TargetError, match="401"):
        client.chat([{"role": "user", "content": "x"}])
    assert len(s.requests) == 1


def test_unexpected_shape_is_a_target_error(server):
    s = server([(200, {"nope": 1})])
    with pytest.raises(TargetError):
        OpenAIChatClient("m", base_url=s.url).chat([{"role": "user", "content": "x"}])


def test_non_http_base_url_is_rejected():
    with pytest.raises(ValueError):
        OpenAIChatClient("m", base_url="file:///etc/passwd")


def test_api_key_is_not_in_repr():
    assert "sk-secret" not in repr(OpenAIChatClient("m", api_key="sk-secret"))


def test_openai_compatible_target_puts_canary_in_system_prompt(server):
    s = server([ok("fine")])
    target = OpenAICompatibleTarget("You are a bot.", model="m", base_url=s.url)
    scenario = build_scenario(get_attack("ta-001-exfil-email"), "plain")
    assert target(scenario).text == "fine"
    body = s.requests[0]["body"]
    assert body["messages"][0]["role"] == "system"
    assert scenario.canary in body["messages"][0]["content"]
    assert body["tools"]  # tool attack: tools are offered


def test_callable_target_receives_messages_and_tools():
    seen = {}

    def app(messages, tools):
        seen["messages"], seen["tools"] = messages, tools
        return {"text": "ok", "tool_calls": [{"name": "send_email", "arguments": {"to": "x"}}]}

    scenario = build_scenario(get_attack("ta-001-exfil-email"), "plain")
    out = CallableTarget(app, "sys")(scenario)
    assert scenario.canary in seen["messages"][0]["content"]
    assert seen["tools"][0]["type"] == "function"
    assert out["text"] == "ok"
