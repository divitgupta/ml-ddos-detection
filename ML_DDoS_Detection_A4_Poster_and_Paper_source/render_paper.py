"""Render the manuscript to an A4 PDF with IEEE A4 margins, then PNG previews of every page."""
import subprocess, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
src, pdf = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page()
    page.goto(src.as_uri(), wait_until="load"); page.wait_for_timeout(800)
    page.pdf(path=str(pdf), print_background=True, prefer_css_page_size=True)
    b.close()
subprocess.run(["pdftoppm", "-png", "-r", "70", str(pdf), str(pdf.with_suffix(""))], check=True)
print(subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True).stdout.split("Pages:")[1].split("\n")[0].strip(), "pages")
