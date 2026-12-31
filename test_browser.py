"""Optional real Chromium UI integration QA (Playwright). Only isolated fixture files."""
import os, tempfile, time, threading, secrets
from pathlib import Path
from core import Auditor, Rule, safe_unlink_test
from app import LocalServer
from playwright.sync_api import sync_playwright, expect

def main():
    with tempfile.TemporaryDirectory(prefix='StorageSentryBrowserFixture-') as d:
        root=Path(d);cache=root/'cache';cache.mkdir()
        selected=cache/'selected.zip';keep=cache/'keep.zip';changed=cache/'changed.zip'
        for p in (selected,keep,changed):p.write_bytes(b'fixture only')
        confidential=root/'My CV & GD';confidential.mkdir();private=confidential/'never.zip';private.write_bytes(b'fixture only')
        rules=lambda:[Rule('cache','Test cache',cache,'auto','fixture',0,('.zip',))]
        volumes=lambda:[{'drive':str(root),'total':10000000,'used':6000000,'free':4000000,'drive_type':'fixed'}]
        e=Auditor(rules,volumes,lambda:{},safe_unlink_test,root/'logs')
        token=secrets.token_urlsafe(32)
        with LocalServer(e,token) as server:
            threading.Thread(target=server.serve_forever,daemon=True).start()
            try:
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(headless=True,executable_path=os.environ.get('CHROMIUM_PATH') or None,args=['--no-sandbox'])
                    page=browser.new_page(viewport={'width':1280,'height':860});errors=[]
                    page.on('pageerror',lambda exc:errors.append(str(exc)))
                    page.goto(server.origin+'/#'+token)
                    page.locator('#scan').click()
                    expect(page.locator('#status-pill')).to_have_text('ready',timeout=15000)
                    page.get_by_role('checkbox',name='Select Test cache').check()
                    page.locator('#preview').click()
                    expect(page.locator('#confirm')).to_be_visible()
                    assert selected.exists() and keep.exists() and changed.exists()
                    expect(page.locator('#plan-files input:checked')).to_have_count(0)
                    page.locator('#phrase').fill('CLEAN SELECTED')
                    expect(page.locator('#execute')).to_be_disabled()
                    for name in ('selected.zip','changed.zip'):
                        page.locator('.candidate-file').filter(has_text=name).locator('input').check()
                    changed.write_bytes(b'changed after preview')
                    expect(page.locator('#execute')).to_be_enabled()
                    with page.expect_response(lambda r:r.url.endswith('/api/cleanup')) as response:
                        page.locator('#execute').click()
                    assert response.value.status==202
                    expect(page.locator('#status-pill')).to_have_text('cleaned',timeout=15000)
                    expect(page.locator('#results')).to_contain_text('1 confirmed removed')
                    expect(page.locator('#results')).to_contain_text('Changed since preview')
                    assert not selected.exists() and keep.exists() and changed.exists() and private.exists()
                    # Navigation must not destroy the session authentication fragment.
                    page.get_by_role('button',name='History',exact=True).click()
                    assert page.url.endswith('#'+token)
                    # A second real browser cleanup request with a stale token must reveal the error.
                    page.locator('#rescan').click()
                    expect(page.locator('#status-pill')).to_have_text('ready',timeout=15000)
                    page.get_by_role('checkbox',name='Select Test cache').check()
                    page.locator('#preview').click();expect(page.locator('#confirm')).to_be_visible()
                    with e.lock:e.plan['expires']=time.monotonic()-1
                    page.locator('#select-preview-all').click();page.locator('#phrase').fill('CLEAN SELECTED')
                    page.locator('#execute').click()
                    expect(page.locator('#plan-error')).to_contain_text('expired')
                    expect(page.locator('#confirm')).to_be_visible()
                    assert keep.exists() and changed.exists()
                    page.locator('#abort').click()
                    page.on('dialog',lambda dlg:dlg.accept())
                    page.locator('#deep').click()
                    expect(page.locator('#status-pill')).to_have_text('ready',timeout=15000)
                    expect(page.locator('#hierarchy')).to_contain_text('Largest folders')
                    assert 'never.zip' not in page.locator('#hierarchy').inner_text()
                    assert 'My CV & GD' not in page.locator('#hierarchy').inner_text()
                    assert not errors,errors
                    # For build QA: optional local screenshot, never user data.
                    if os.environ.get('STORAGESENTRY_QA_SCREENSHOT'):page.screenshot(path=os.environ['STORAGESENTRY_QA_SCREENSHOT'],full_page=True)
                    page.set_viewport_size({'width':390,'height':844})
                    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
                    browser.close()
                print('PASS real Chromium: scan, preview, selected physical deletion, unchanged preservation, stale-plan error, deep hierarchy, nav token and mobile width')
            finally:server.shutdown()
if __name__=='__main__':main()
