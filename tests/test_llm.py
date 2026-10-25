"""Phase 10 checks: LLM client (both HTTP formats against a local fake server, cache),
metrics, the LLM attacker's mapping, the Presidio and LLM-redactor baselines, and the
AnnoCTR loader (skipped if AnnoCTR is not downloaded). No network or model is needed.
Run from the project root with:  python -m pytest"""

import json
import random
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from ctisafe import attackers as A
from ctisafe import baselines as BL
from ctisafe import benchmark, dataset
from ctisafe import llm_experiments as LX
from ctisafe.llm import LLM, LLMConfig, parse_json

ROOT = Path(__file__).resolve().parents[1]
SMAH = ROOT / "data" / "raw" / "SMAH-CTI"
ANNOCTR = ROOT / "data" / "raw" / "AnnoCTR"


# ---------- 1. the client ----------


class _Fake(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Fake.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        if self.path.endswith("/chat/completions"):
            out = {"choices": [{"message": {"content": "openai-ok"}}],
                   "usage": {"prompt_tokens": 7, "completion_tokens": 2}}
        else:
            out = {"content": [{"type": "text", "text": "anthropic-ok"}],
                   "usage": {"input_tokens": 5, "output_tokens": 1}}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    srv = HTTPServer(("127.0.0.1", 0), _Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_openai_compatible_request_and_cache(server, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_KEY", "sk-test")
    cfg = LLMConfig.from_dict({"backend": "openai", "model": "llama3.1:8b",
                               "base_url": f"{server}/v1", "api_key_env": "FAKE_KEY",
                               "options": {"num_ctx": 8192}})
    llm = LLM(cfg, tmp_path)
    assert llm.chat("sys", "hello", "answer", want_json=True) == "openai-ok"
    path, headers, body = _Fake.seen[-1]
    assert path == "/v1/chat/completions"
    assert headers["authorization"] == "Bearer sk-test"
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["response_format"] == {"type": "json_object"}
    assert body["options"] == {"num_ctx": 8192}  # unknown config keys pass through
    n = len(_Fake.seen)
    assert LLM(cfg, tmp_path).chat("sys", "hello", "answer", want_json=True) == "openai-ok"
    assert len(_Fake.seen) == n  # second client answered from the disk cache
    assert llm.stats()["prompt_tokens"] == 7


def test_anthropic_request(server, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_KEY", "k")
    cfg = LLMConfig(backend="anthropic", model="claude-x", base_url=server,
                    api_key_env="FAKE_KEY")
    assert LLM(cfg, tmp_path).chat("sys", "hi", "judge") == "anthropic-ok"
    path, headers, body = _Fake.seen[-1]
    assert path == "/v1/messages" and headers["x-api-key"] == "k"
    assert body["system"] == "sys" and body["messages"] == [{"role": "user", "content": "hi"}]


def test_missing_key_fails_loudly(tmp_path, monkeypatch):
    monkeypatch.delenv("NOPE_KEY", raising=False)
    llm = LLM(LLMConfig(backend="openai", model="m", api_key_env="NOPE_KEY"), tmp_path)
    with pytest.raises(RuntimeError, match="NOPE_KEY"):
        llm.chat("s", "u", "answer")


def test_parse_json_tolerates_wrapping():
    assert parse_json('```json\n{"score": 4}\n```') == {"score": 4}
    assert parse_json("Sure! {\"a\": 1} done") == {"a": 1}
    assert parse_json("no json here") == {}


# ---------- 2. metrics ----------


def test_rouge_and_technique_scores():
    assert LX.rouge_l("a b c d", "a b c d") == 1.0
    assert LX.rouge_l("a b", "c d") == 0.0
    s = LX.technique_prf([{"T1059.001", "T1105"}], [["T1059.003"]], parent=False)
    assert s["f1"] == 0.0
    s = LX.technique_prf([{"T1059.001", "T1105"}], [["T1059.003"]], parent=True)
    assert s["recall"] == 1.0 and s["precision"] == 0.5


# ---------- 3. the LLM attacker's mapping onto the public directory ----------


@pytest.fixture(scope="module")
def orgs():
    return benchmark.build_universe(random.Random(13), 400, 0.4)


def test_a5_true_attributes_keep_the_victim(orgs):
    vocab = A.public_vocabulary(orgs)
    v = next(o for o in orgs if o.disclosure_months)
    guess = {"industry": v.industry, "country": v.country, "size": v.size.upper(),
             "business_unit": v.business_units[0], "incident_month": v.disclosure_months[0],
             "sector": "not-a-sector"}
    view = LX.a5_view(guess, ["text without names"], orgs, vocab)
    assert v.name in view.candidates and len(view.candidates) < 40
    assert LX.attribute_accuracy(guess, v) == (4, 4)  # invalid sector is ignored


def test_a5_nothing_inferred_means_everyone(orgs):
    view = LX.a5_view({}, ["generic text"], orgs, A.public_vocabulary(orgs))
    assert len(view.candidates) == len(orgs)


# ---------- 4. baselines ----------


class _Res:
    def __init__(self, text):
        self.text = text


class _FakeAnalyzer:
    def analyze(self, text, language, entities, score_threshold):
        return ["hit"] if "10.1.2.3" in text else []


class _FakeAnonymizer:
    def anonymize(self, text, analyzer_results):
        return _Res(text.replace("10.1.2.3", "<IP_ADDRESS>"))


def test_presidio_wrapper_uses_engines():
    p = BL.PresidioSanitizer(analyzer=_FakeAnalyzer(), anonymizer=_FakeAnonymizer())
    assert p("host at 10.1.2.3") == "host at <IP_ADDRESS>"
    assert p("nothing here") == "nothing here"


def test_llm_redactor_offline(tmp_path, orgs):
    handlers = LX.offline_handlers(orgs)
    red = BL.LLMRedactor(LLM(LLMConfig(), tmp_path, handlers))
    text = f"{orgs[0].name} saw MF-FS-07 at 10.4.5.6 talk to evil[.]com."
    out = red(text)
    assert orgs[0].name not in out and "10.4.5.6" not in out and "MF-FS-07" not in out
    assert "evil[.]com" in out  # public indicator kept
    assert red("Map this to ATT&CK: PowerShell download.") == \
        "Map this to ATT&CK: PowerShell download."


@pytest.mark.skipif(not SMAH.exists(), reason="SMAH-CTI not downloaded")
def test_infer_levels_matches_rendered_candidates():
    from ctisafe import candidates as C

    reports = dataset.load_smah(SMAH)
    rng = random.Random(13)
    orgs = benchmark.build_universe(rng, 400, 0.4)
    pilot = dataset.select_pilot(reports)
    cfg = {"min_single_clue": 5, "min_moderate": 2, "min_low": 10, "max_attempts": 500}
    incs = benchmark.build_incidents(rng, reports, pilot["train"][:3], orgs, cfg)
    qs = benchmark.build_queries(incs)
    inc = {i.incident_id: i for i in incs}
    checked = 0
    for q in qs[:60]:
        for c in C.generate(q, inc[q.incident_id]):
            if c.strategy == "pseudonym":  # placeholders read back as level 1
                continue
            assert BL.infer_levels(c.text, q, inc[q.incident_id]) == c.levels, c.text
            checked += 1
    assert checked > 100


# ---------- 5. second dataset ----------


@pytest.mark.skipif(not ANNOCTR.exists(), reason="AnnoCTR not downloaded")
def test_annoctr_loader():
    rs = dataset.load_annoctr(ANNOCTR)  # also verifies the pinned hash and every offset
    docs = {(r.report_id, r.split) for r in rs}
    assert len(docs) == 120
    assert sum(s == "test" for _, s in docs) == 34
    assert sum(bool(r.techniques) for r in rs) > 2000
    assert {e.type for r in rs for e in r.entities} == set(dataset.ENTITY_TYPES)
    assert all("." not in t or t.split(".")[1].isdigit() for r in rs for t in r.techniques)


class _Busy(BaseHTTPRequestHandler):
    hits: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Busy.hits.append(body)
        if len(_Busy.hits) == 1:  # first request: rate-limited, told to wait 0 s
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        data = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def test_free_tier_settings_retry_and_no_seed(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), _Busy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = LLMConfig.from_dict({"backend": "openai", "model": "m", "seed": None,
                               "base_url": f"http://127.0.0.1:{srv.server_port}/v1",
                               "min_interval_s": 0.01, "json_mode": False})
    llm = LLM(cfg, tmp_path)
    assert llm.chat("s", "u", "judge", want_json=True) == "ok"  # retried after the 429
    assert "seed" not in _Busy.hits[-1] and "response_format" not in _Busy.hits[-1]
    assert llm.stats()["errors_retried"] == 1
    srv.shutdown()
