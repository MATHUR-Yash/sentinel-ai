"""Record the demo video from a running server. Uses the installed Chrome in a temporary, separate profile.

    pip install playwright imageio imageio-ffmpeg
    python scripts/record_demo.py http://localhost:8000
"""
import bisect
import io
import sys
import time
from pathlib import Path

import imageio.v2 as imageio
from playwright.sync_api import sync_playwright

URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
OUT = Path(__file__).resolve().parent.parent / "docs/demo.mp4"
FPS = 12
frames = []      # (seconds since start, jpeg)

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome")
    page = browser.new_page(viewport={"width": 1440, "height": 1080})
    page.goto(URL)
    page.evaluate("document.fonts.ready")
    page.evaluate("""() => {
        const c = document.createElement('div'); c.id = 'caption';
        c.style.cssText = 'position:fixed;left:50%;bottom:28px;transform:translateX(-50%);z-index:9;padding:14px 24px;' +
            'border-radius:12px;background:#e8ecf8;color:#090c18;font:600 22px "IBM Plex Sans",sans-serif;max-width:1100px;text-align:center';
        document.body.append(c); }""")
    start = time.monotonic()

    def snap():
        frames.append((time.monotonic() - start, page.screenshot(type="jpeg", quality=85)))

    def caption(text):
        page.evaluate("t => document.querySelector('#caption').textContent = t", text)

    def hold(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            snap()

    def until(script, limit=90):
        end = time.monotonic() + limit
        while not page.evaluate(script):
            if time.monotonic() > end:
                raise TimeoutError(script)
            snap()

    page.click("#btnReplay")
    page.click("#btnSpeed")
    caption("SentinelAI reads one day of logs from a simulated company")
    until("document.querySelector('#nAlerts').textContent >= 1")
    caption("02:00: someone is guessing SSH passwords")
    until("document.querySelector('#nAlerts').textContent >= 2")
    caption("The guessing worked. The risk score goes up")
    until("document.querySelector('#nAlerts').textContent >= 3")
    caption("09:38: Priya opens an email attachment")
    until("document.querySelector('#nAlerts').textContent >= 6")
    caption("The attacker moves to the file server. Related alerts join one incident")
    until("document.querySelector('#nAlerts').textContent >= 10")
    caption("2.4 GB leaves the network")
    until("document.querySelector('#aiState').textContent.includes('INC-002 ready')")
    caption("Every sentence in the report cites the log lines that prove it")
    page.click("#sum .cite >> nth=1")
    hold(5)
    caption("A person approves each response")
    page.evaluate("window.scrollTo({top: 420, behavior: 'smooth'})")
    while page.locator(".act:not(:disabled)").count():
        page.locator(".act:not(:disabled)").first.click()
        hold(.7)
    page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
    hold(3)
    caption("Hunt: search every event")
    page.click("[data-view=hunt]")
    page.fill("#hq", "priya")
    page.click("#huntForm button")
    hold(4)
    caption("Model: tested on a public attack dataset, weak spots included")
    page.click("[data-view=model]")
    hold(5)
    browser.close()

OUT.parent.mkdir(exist_ok=True)
times = [t for t, _ in frames]
with imageio.get_writer(OUT, fps=FPS, codec="libx264", macro_block_size=8, ffmpeg_params=["-crf", "27", "-pix_fmt", "yuv420p"]) as video:
    last, image = -1, None
    for n in range(int(times[-1] * FPS)):
        i = max(0, bisect.bisect_right(times, n / FPS) - 1)
        if i != last:
            last, image = i, imageio.imread(io.BytesIO(frames[i][1]))
        video.append_data(image)
print(f"{OUT.name}: {times[-1]:.0f} seconds, {len(frames)} captured frames, {OUT.stat().st_size / 1e6:.1f} MB")
