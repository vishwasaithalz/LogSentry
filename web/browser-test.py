"""Browser acceptance: real imports, filters, exports, and network isolation."""
import io
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

root=Path(__file__).resolve().parent
server=subprocess.Popen(["python","-m","http.server","8765","--bind","127.0.0.1","--directory",str(root)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
    with sync_playwright() as p:
        chrome=shutil.which("google-chrome") or shutil.which("chromium")
        browser=p.chromium.launch(executable_path=chrome,headless=True,args=["--no-sandbox"])
        page=browser.new_page(viewport={"width":1440,"height":1000},accept_downloads=True)
        errors=[]; external=[]
        page.on("pageerror",lambda err:errors.append(str(err)))
        page.on("request",lambda req:external.append(req.url) if not req.url.startswith("http://127.0.0.1:8765/") else None)
        for _ in range(12):
            try:
                page.goto("http://127.0.0.1:8765/",timeout=3000);break
            except Exception:
                time.sleep(.25)
        expect(page.locator("#total")).to_have_text("10")
        expect(page.locator("#failed")).to_have_text("6")
        expect(page.locator("#signals")).to_have_text("4")
        expect(page.locator("#mode")).to_have_text("SYNTHETIC TRAINING SAMPLE")
        page.locator("#id").select_option("4625")
        expect(page.locator("#total")).to_have_text("6")
        expect(page.locator("#signals")).to_have_text("1")
        page.locator("#threshold").fill("7")
        expect(page.locator("#signals")).to_have_text("0")
        page.locator("#threshold").fill("5")
        page.locator("#rows button").first.click()
        expect(page.locator("#detail")).to_contain_text("Synthetic failed logon")
        page.locator("#reset").click()
        expect(page.locator("#total")).to_have_text("10")
        page.locator("#file").set_input_files({"name":"actual-format.json","mimeType":"application/json","buffer":json.dumps([{"Id":4625,"TimeCreated":"2026-12-15T01:00:00Z","ProviderName":"Security","MachineName":"TEST-PRIVATE","Message":"<script>not executable</script>"},{"Id":4624,"TimeCreated":"2026-12-15T01:01:00Z","ProviderName":"Security","Message":"=1+1"}]).encode()})
        expect(page.locator("#total")).to_have_text("2")
        expect(page.locator("#mode")).not_to_be_visible()
        page.locator("#rows button").last.click()
        expect(page.locator("#detail")).to_contain_text("<script>not executable</script>")
        with page.expect_download() as info:
            page.locator("#json").click()
        report=json.loads(Path(info.value.path()).read_text())
        assert report["summary"]["total"]==2
        assert "TEST-PRIVATE" not in json.dumps(report)
        with page.expect_download() as info:
            page.locator("#csv").click()
        csv=Path(info.value.path()).read_text()
        assert "TEST-PRIVATE" in csv and "'=1+1" in csv
        page.locator("#file").set_input_files({"name":"sample.csv","mimeType":"text/csv","buffer":b'Id,Message\r\n4625,"a,b"\r\n'})
        expect(page.locator("#total")).to_have_text("1")
        page.locator("#file").set_input_files({"name":"broken.json","mimeType":"application/json","buffer":b'{bad'})
        expect(page.locator("#status")).to_contain_text("Import rejected")
        expect(page.locator("#total")).to_have_text("1")
        page.locator("#clear").click()
        expect(page.locator("#total")).to_have_text("0")
        expect(page.locator("#csv")).to_be_disabled()
        page.locator("#sample").click()
        expect(page.locator("#total")).to_have_text("10")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        Path("artifacts").mkdir(exist_ok=True)
        page.screenshot(path="artifacts/logsentry-desktop.png",full_page=True)
        page.set_viewport_size({"width":390,"height":844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.screenshot(path="artifacts/logsentry-mobile.png",full_page=True)
        assert not errors,errors
        assert not external,external
        print("Browser acceptance passed: sample, filter, threshold, evidence, JSON, CSV, invalid input, clear, desktop/mobile, no external requests.")
        browser.close()
finally:
    server.terminate()
    server.wait(timeout=10)
