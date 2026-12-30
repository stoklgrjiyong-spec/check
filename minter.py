import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SENSOR_JS = os.path.join(HERE, "px_sensor.js")
BROWSER_JS = os.path.join(HERE, "px_browser.js")
PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or os.environ.get("HTTP_PROXY")


def mint(sensor_url, mode="jsdom", wait="6000", log=print):
    if mode == "browser":
        env = dict(os.environ, PX_WAIT=wait, PX_HEADLESS=os.environ.get("PX_HEADLESS", "0"))
        out = subprocess.run(["node", BROWSER_JS, sensor_url, PROXY or ""],
                             capture_output=True, text=True, timeout=90, env=env)
    else:
        env = dict(os.environ, PX_WAIT=wait, NODE_PATH=os.path.join(HERE, "pxtest", "node_modules"))
        out = subprocess.run(["node", SENSOR_JS, sensor_url, "PXzC5j78di"],
                             capture_output=True, text=True, timeout=60, env=env)
    if out.stderr.strip():
        log("[px]", out.stderr.strip()[:200])
    lines = [l for l in out.stdout.strip().splitlines() if l.strip()]
    if not lines:
        return {}
    return json.loads(lines[-1])


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("url"); ap.add_argument("--mode", default="jsdom"); ap.add_argument("--wait", default="6000")
    a = ap.parse_args()
    print(json.dumps(mint(a.url, a.mode, a.wait, log=lambda *x: print(*x, file=sys.stderr))))
