"""Optional browser smoke checks. Only open the synthetic offline fixture."""
from pathlib import Path
import json

from playwright.sync_api import sync_playwright

BASE = Path(__file__).resolve().parents[1]
OUT = BASE / "browser-output"


def check(browser, width):
    page = browser.new_page(viewport={"width": width, "height": 960}, accept_downloads=True)
    page.set_default_timeout(10000)
    errors, external = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda req: external.append(req.url) if req.url.startswith(("http:", "https:")) else None)
    page.route("**/*", lambda route: route.abort() if route.request.url.startswith(("http:", "https:"))
               else route.continue_())
    page.goto((BASE / "HostLens-Demo.html").as_uri())

    def click(selector):
        page.locator(selector).first.click()

    def capture(view):
        overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert overflow <= 1, (width, view, overflow)
        assert not errors, errors
        page.screenshot(path=OUT / f"{view}-{width}.png", full_page=True)

    page.locator("#content .banner").wait_for()
    assert page.locator('#nav [data-to]').count() == 8
    assert page.locator('#nav').evaluate("nav => nav.scrollWidth <= nav.clientWidth + 1")
    capture("overview")
    click('#nav [data-to="defense"]')
    click('[data-act="peerExample"]')
    assert "只读预览" in page.locator("#inside").inner_text()
    assert page.locator('#inside [data-act="guardApply"]').count() == 0
    click('#inside [data-act="close"]')
    click('[data-type="quick"]')
    click('[data-act="guardApply"]')
    assert "已隔离" in page.locator(".guardPage").inner_text()
    click('[data-type="outbound"]')
    click('[data-act="guardApply"]')
    capture("defense")
    click('#guardRules [data-type="undo"]')
    click('[data-act="guardApply"]')
    assert page.locator('#guardRules [data-type="undo"]').count() == 0
    click('#nav [data-to="health"]')
    assert page.locator('[data-act="healthPick"]').count() == 60
    click('[data-act="healthIssue"]')
    assert page.locator('.column.marked').get_attribute('data-i') == '51'
    assert page.locator('.hLegend .hc-empty').evaluate("el => el.offsetHeight <= 12")
    assert page.locator('.hColumns .hc-empty').first.evaluate("el => el.offsetHeight <= 24")
    assert page.locator('.hRun').count() == 4
    click('[data-act="healthRun"][data-i="41"]')
    assert "没有记录" in page.locator(".hAdvice").inner_text()
    page.keyboard.press("ArrowLeft")
    assert page.locator('.column.marked').get_attribute('data-i') == '40'
    page.keyboard.press("End")
    assert page.locator('.column.marked').get_attribute('data-i') == '59'
    capture("health")
    click('[data-act="healthRange"][data-hours="24"]')
    assert page.locator('[data-act="healthPick"]').count() == 24
    with page.expect_download() as event:
        click('[data-act="healthExport"]')
    detail = json.loads(event.value.path().read_bytes())
    assert detail["source"] == "synthetic" and len(detail["slots"]) == 24
    click('#nav [data-to="files"]')
    click('[data-act="fileLab"]')
    page.locator(".lessonMatrix").wait_for()
    capture("files")
    click('[data-act="drillStep"][data-i="5"]')
    assert "无法唯一配对" in page.locator(".lessonBody").inner_text()
    click('[data-act="changes"]')
    click('[data-act="demoBatch"]')
    click('[data-act="scanReview"]')
    page.locator("#batchNote").fill("Synthetic rollout")
    click('[data-act="batchSave"][data-status="closed"]')
    page.locator('[data-act="scanExport"]').wait_for()
    assert page.locator('[data-act="scanReview"]').count() == 0
    click('#modal [data-act="close"]')
    click('#nav [data-to="home"]')
    click('.jumpGroup [data-act="scenes"]')
    page.locator("#sceneDisplay").wait_for()
    capture("scenes")
    assert not errors and not external, (errors, external)
    page.close()
    print(f"Browser smoke passed at {width} px")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    with sync_playwright() as pw:
        chromium = pw.chromium.launch()
        for size in (1440, 1241, 1024, 890, 390, 320):
            check(chromium, size)
        chromium.close()
