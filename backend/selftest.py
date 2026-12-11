"""
Offline test of the whole backend (no admin rights, no network, no real capture):
    python -m backend.selftest              # API + database + rules, using the built-in demo traffic
    python -m backend.selftest --model      # also runs one flow through the real MLP and reads its activations
"""
import argparse
import os
import sys
import tempfile
import time

os.environ["NETSAFE_HOME"] = tempfile.mkdtemp(prefix="netsafe_test_")

from fastapi.testclient import TestClient            # noqa: E402

from . import capture                                  # noqa: E402
from .api import create_app                            # noqa: E402
from .categories import CATEGORIES                     # noqa: E402

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS  " if cond else "FAIL  ") + name)


def run(with_model: bool):
    app = create_app(token="secret", db_path=os.path.join(os.environ["NETSAFE_HOME"], "t.db"))
    c = TestClient(app)
    H = {"X-NetSafe-Token": "secret"}

    check("health is open, everything else needs the token",
          c.get("/health").status_code == 200 and c.get("/state").status_code == 401
          and c.get("/state", headers={"X-NetSafe-Token": "bad"}).status_code == 401 and c.get("/state", headers=H).status_code == 200)
    check("bad allowlist entry is rejected", c.put("/settings", json={"allowlist": ["not-an-ip"]}, headers=H).status_code == 422)
    check("settings are saved", c.put("/settings", json={"source": "demo", "ml_enabled": False, "allowlist": ["10.0.0.1"]},
                                      headers=H).json()["allowlist"] == ["10.0.0.1"])
    c.put("/settings", json={"mode": "enforce", "source": "scapy"}, headers=H)
    check("enforce + passive source is refused with a clear message", c.post("/capture/start", headers=H).status_code == 409)
    c.put("/settings", json={"mode": "monitor", "source": "demo"}, headers=H)

    Orig = capture.DemoSource                          # speed the demo up for the test
    capture.DemoSource = lambda handler: Orig(handler, speed=8, attack_every=1.2, seed=3)
    st = c.post("/capture/start", headers=H).json()
    check("capture starts (demo source)", st["state"] == "running" and st["source"] == "demo")
    time.sleep(7)

    pk = c.get("/packets?limit=300", headers=H).json()
    rows = pk["packets"]
    check("packets are stored with ports, protocol, info and flow id",
          len(rows) > 50 and all(r["flow_id"] and r["info"] and r["proto"] for r in rows))
    check("tail request returns packets oldest first", [r["id"] for r in rows] == sorted(r["id"] for r in rows))
    time.sleep(1)
    newer = c.get(f"/packets?since={pk['last_id']}", headers=H).json()["packets"]
    check("polling with since= returns only newer packets", newer and min(r["id"] for r in newer) > pk["last_id"])

    th = c.get("/threats", headers=H).json()["threats"]
    check("rule detections become threats with a known category", len(th) >= 2 and all(t["type"] in CATEGORIES for t in th))
    kinds = {t["label"] for t in th}
    check("several different attacks were recognised", len(kinds) >= 2)
    t0 = th[0]
    st = app.state.store
    levels = [r[0] for r in st.db.execute("SELECT level FROM packets WHERE flow_id=?", (t0["id"],))]
    check("packets of a flagged connection are marked as threat", levels and set(levels) == {"threat"})

    check("quarantine works", c.post(f"/threats/{t0['id']}/status", json={"status": "quarantined"}, headers=H).json()["ok"])
    check("status is kept", c.get("/threats", headers=H).json()["threats"][0]["status"] == "quarantined")
    check("unknown threat gives 404", c.post("/threats/nope/status", json={"status": "allowed"}, headers=H).status_code == 404)

    c.post("/capture/pause", headers=H)
    time.sleep(0.6)
    a = c.get("/state", headers=H).json()["last_packet_id"]
    time.sleep(1.0)
    b = c.get("/state", headers=H).json()["last_packet_id"]
    check("pause stops storing packets", a == b)
    c.post("/capture/start", headers=H)
    time.sleep(1.0)
    check("resume continues", c.get("/state", headers=H).json()["last_packet_id"] > b)

    s = c.post("/capture/stop", headers=H).json()
    capture.DemoSource = Orig
    check("capture stops", s["state"] == "stopped")
    stats = c.get("/stats", headers=H).json()
    check("statistics are counted", stats["total_packets"] > 50 and stats["total_threats"] >= 2 and sum(stats["by_type"].values()) >= 2)
    check("events are logged", len(c.get("/events", headers=H).json()) >= 2)
    c.delete("/threats", headers=H)
    c.delete("/packets", headers=H)
    check("clear works", c.get("/threats", headers=H).json()["threats"] == [] and c.get("/packets", headers=H).json()["packets"] == [])

    if with_model:
        from nips.ml import FlowML
        from nips.selftest import ME, pk as mkpkt
        eng = app.state.engine
        scorer = eng.load_scorer()
        check("model loads", scorer is not None)
        if scorer is None:
            print("   ", eng.scorer_error)
        else:
            done = []
            ml = FlowML(scorer, lambda *a: done.append(a), expire=15, close_grace=1)
            t = 9000.0
            atk = "203.0.113.77"
            seq = [mkpkt(atk, ME, 40000, 8080, "S", t=t), mkpkt(ME, atk, 8080, 40000, "SA", inbound=False, t=t + .01),
                   mkpkt(atk, ME, 40000, 8080, "A", t=t + .02), mkpkt(atk, ME, 40000, 8080, "PA", b"GET / HTTP/1.1\r\n\r\n", t=t + .03),
                   mkpkt(ME, atk, 8080, 40000, "PA", b"ok", inbound=False, t=t + .1), mkpkt(atk, ME, 40000, 8080, "FA", t=t + .2),
                   mkpkt(ME, atk, 8080, 40000, "FA", inbound=False, t=t + .21)]
            for p in seq:
                ml.feed(p)
            ml.tick(t + 5)
            recent = scorer.recent(5)
            check("a real flow is scored by the MLP", len(done) == 1 and recent and recent[0]["label"])
            if recent:
                r = c.get(f"/model/activations?flow_id={recent[0]['id']}", headers=H)
                j = r.json() if r.status_code == 200 else {}
                check("real activations come back for that flow", r.status_code == 200 and j["sizes"][-1] == 15 and len(j["layers"]) >= 3)
                print("   layers:", j.get("sizes"), "->", j.get("label"), j.get("confidence"))

    bad = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(bad)}/{len(results)} checks passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", action="store_true", help="also test the real MLP (needs the model folder)")
    run(ap.parse_args().model)
