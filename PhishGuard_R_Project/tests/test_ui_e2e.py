# ==============================================================================
# PhishGuard Live Browser End-to-End (E2E) UI Test Suite (5 Live UI Tests)
# Run from PhishGuard_R_Project/ with: python tests/test_ui_e2e.py
# Verifies real-time auto-refresh on URL typing, model switching, threshold
# sliding, and dynamic Model Performance KPI recalculation in a real browser.
# ==============================================================================
import os, sys, time, json, asyncio, subprocess, urllib.request, tempfile, shutil
import websockets

PROJ    = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RSCRIPT = r"C:\Program Files\R\R-4.6.1\bin\Rscript.exe"
EDGE    = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
PORT    = 4797
CDP     = 9237

def wait_http(url, timeout=25):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.35)
    return False

async def run_e2e():
    with urllib.request.urlopen(f"http://127.0.0.1:{CDP}/json") as r:
        ws_url = next(t["webSocketDebuggerUrl"] for t in json.loads(r.read().decode()) if t.get("type") == "page")

    mid = 0
    async with websockets.connect(ws_url, max_size=20_000_000) as ws:
        async def cdp(method, params=None):
            nonlocal mid; mid += 1; cid = mid
            await ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
            while True:
                d = json.loads(await ws.recv())
                if d.get("id") == cid:
                    return d.get("result", {})

        async def js(expr):
            return (await cdp("Runtime.evaluate", {"expression": expr, "returnByValue": True})).get("result", {}).get("value")

        await cdp("Page.enable"); await cdp("Runtime.enable")
        await cdp("Page.navigate", {"url": f"http://127.0.0.1:{PORT}"})
        await asyncio.sleep(3.5)

        # E2E-01: Safe URL auto-refresh (NO button click)
        await js("""
          var el = document.getElementById('url_input');
          el.value = 'https://www.comsats.edu.pk/admissions';
          el.dispatchEvent(new Event('input', {bubbles: true}));
          el.dispatchEvent(new Event('change', {bubbles: true}));
        """)
        await asyncio.sleep(1.3)
        v1 = await js("document.getElementById('verdict').innerText")
        assert "LEGITIMATE" in v1, f"E2E-01 failed: {v1}"
        print("[PASS] E2E-01: Auto-refresh on Safe URL typing -> LEGITIMATE")

        # E2E-02: Phishing URL auto-refresh (NO button click)
        await js("""
          var el = document.getElementById('url_input');
          el.value = 'http://192.168.1.9/pay-pal-verify/urgent-login';
          el.dispatchEvent(new Event('input', {bubbles: true}));
          el.dispatchEvent(new Event('change', {bubbles: true}));
        """)
        await asyncio.sleep(1.3)
        v2 = await js("document.getElementById('verdict').innerText")
        assert "PHISHING" in v2, f"E2E-02 failed: {v2}"
        print("[PASS] E2E-02: Auto-refresh on Phishing URL typing -> PHISHING")

        # E2E-03: Dynamic Model Switch -> Random forest
        await js("Shiny.setInputValue('model', 'Random forest');")
        await asyncio.sleep(0.9)
        v3 = await js("document.getElementById('verdict').innerText")
        assert "RANDOM FOREST" in v3.upper(), f"E2E-03 failed: {v3}"
        print("[PASS] E2E-03: Model dropdown switch -> RANDOM FOREST updates immediately")

        # E2E-04: Dynamic Threshold Slider -> 0.95 flips verdict
        await js("Shiny.setInputValue('thr', 0.95);")
        await asyncio.sleep(0.9)
        v4 = await js("document.getElementById('verdict').innerText")
        assert "THR: 95%" in v4.upper() and "LEGITIMATE" in v4.upper(), f"E2E-04 failed: {v4}"
        print("[PASS] E2E-04: Threshold slider -> 0.95 flips verdict dynamically")

        # E2E-05: Model Performance tab live KPIs update with model & threshold
        await js("Array.from(document.querySelectorAll('a[data-toggle=\"tab\"], a[data-bs-toggle=\"tab\"]')).find(a => a.textContent.includes('Model performance'))?.click()")
        await asyncio.sleep(1.0)
        k5 = await js("document.getElementById('live_perf_kpis').innerText")
        assert "0.95" in k5 and "100.00%" in k5, f"E2E-05 failed: {k5}"
        print("[PASS] E2E-05: Model Performance live KPIs recalculate for active model & threshold")
        print("\nALL 5 LIVE BROWSER E2E TESTS PASSED!")

def main():
    r_proc = e_proc = None
    tmp = tempfile.mkdtemp(prefix="pg_e2e_")
    try:
        r_proc = subprocess.Popen(
            [RSCRIPT, "-e", f"setwd('{PROJ.replace(chr(92), '/')}'); shiny::runApp('app', port={PORT}, host='127.0.0.1', launch.browser=FALSE)"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        if not wait_http(f"http://127.0.0.1:{PORT}"):
            raise RuntimeError("Shiny app did not start!")
        e_proc = subprocess.Popen(
            [EDGE, "--headless", "--disable-gpu", f"--remote-debugging-port={CDP}",
             f"--user-data-dir={tmp}", "--no-first-run", "--no-default-browser-check", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        if not wait_http(f"http://127.0.0.1:{CDP}/json"):
            raise RuntimeError("Edge CDP did not start!")
        asyncio.run(run_e2e())
    finally:
        for p in (e_proc, r_proc):
            if p and p.poll() is None:
                p.terminate()
                try: p.wait(timeout=3)
                except Exception: p.kill()
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
