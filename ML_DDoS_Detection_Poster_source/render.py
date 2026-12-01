"""Render poster.html: report column overflow, write a PNG preview and the A2 PDF."""
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright
src = Path(sys.argv[1]).resolve(); pdf = Path(sys.argv[2]); png = Path(sys.argv[3])
MM = 96 / 25.4
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page(viewport={"width": round(420 * MM), "height": round(594 * MM)}, device_scale_factor=1.6)
    page.goto(src.as_uri(), wait_until="load"); page.wait_for_timeout(600)
    info = page.evaluate("""() => [...document.querySelectorAll('.col')].map(c => {
        const last = c.lastElementChild.getBoundingClientRect(), box = c.getBoundingClientRect();
        return {free_mm: ((box.bottom - 15) - last.bottom) / (96/25.4), scroll: c.scrollHeight - c.clientHeight}; })""")
    print("columns (free space at bottom in mm, overflow px):", info)
    fonts = page.evaluate("""async () => { await document.fonts.ready;
        const t = ['Comic Sans MS','Trebuchet MS','Times New Roman','Calibri','Arial','Georgia'];
        return Object.fromEntries(t.map(f => [f, document.fonts.check('12px "'+f+'"')])); }""")
    print("fonts available:", fonts)
    page.screenshot(path=str(png), full_page=False)
    page.pdf(path=str(pdf), width="420mm", height="594mm", print_background=True, margin={"top": "0", "right": "0", "bottom": "0", "left": "0"})
    b.close()
print("wrote", pdf.name, png.name)
