"""Render an HTML page to PDF (given page size in mm) + PNG preview of page 1; report overflow."""
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright
src, pdf, png, w_mm, h_mm = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), Path(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
MM = 96 / 25.4
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page(viewport={"width": round(w_mm * MM), "height": round(h_mm * MM)}, device_scale_factor=2.5)
    page.goto(src.as_uri(), wait_until="load"); page.wait_for_timeout(700)
    info = page.evaluate("""() => [...document.querySelectorAll('.col')].map(c => {
        const kids = [...c.children]; const need = kids.reduce((s, k) => s + k.getBoundingClientRect().height, 0);
        const cs = getComputedStyle(c); const avail = c.clientHeight - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom);
        const gaps = (kids.length - 1) * parseFloat(cs.rowGap || 0);
        return {spare_mm: ((avail - need - gaps) / (96/25.4)).toFixed(1)}; })""")
    if info: print("columns:", info)
    page.screenshot(path=str(png))
    page.pdf(path=str(pdf), width=f"{w_mm}mm", height=f"{h_mm}mm", print_background=True,
             margin={"top": "0", "right": "0", "bottom": "0", "left": "0"}, prefer_css_page_size=True)
    b.close()
