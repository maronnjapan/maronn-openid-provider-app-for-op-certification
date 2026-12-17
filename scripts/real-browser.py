#!/usr/bin/env python3
"""Drive the screens of the modules that ask for a screenshot in a real, visible Chromium.

`pnpm run conformance:prepare --real-browser` gives those modules no steps for
the suite's scripted browser, which can only store a page's source, and keeps
their steps under `real_browser` in the module config. The suite then asks the
user to visit each URL, as it does for a tester working by hand.

While the official runner runs, this script watches for each such module, opens
the URLs the suite asks to be visited in Chromium on a virtual screen of its own
(one per module, so cookies stay with the module as in a tester's browser),
follows the same steps, and uploads a capture of the whole screen, the address
bar included, to the module's image placeholder (POST /api/log/{id}/images/{placeholder}).

Environment: CONFORMANCE_SERVER (ends with /), CONFORMANCE_TOKEN.
Usage: real-browser.py --stop-file FILE [--out DIR]
  Runs until FILE exists, then waits for the modules it is driving and prints a summary.
"""
import argparse
import asyncio
import base64
import io
import json
import os
import re
import subprocess
import time
import traceback

import httpx
import mss
from PIL import Image
from playwright.async_api import TimeoutError as PlaywrightTimeout
from playwright.async_api import async_playwright

WIDTH, HEIGHT = 1280, 900
LIMIT = 500 * 1024  # the suite's upload limit, decoded bytes
MODULE_TIMEOUT = 200  # seconds; the runner waits 240 for a module to finish
PARALLEL = 6
FINAL = ('FINISHED', 'INTERRUPTED')


def simple_match(pattern, value):
    """Spring's PatternMatchUtils.simpleMatch, which the suite uses for 'match'."""
    return re.fullmatch('.*'.join(re.escape(part) for part in pattern.split('*')), value, re.S) is not None


class Suite:
    def __init__(self):
        self.base = os.environ['CONFORMANCE_SERVER']
        self.http = httpx.AsyncClient(timeout=60, headers={
            'Authorization': 'Bearer ' + os.environ['CONFORMANCE_TOKEN'], 'Accept': 'application/json'})

    async def get(self, path):
        response = await self.http.get(self.base + path)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()

    async def post(self, path, content=None, params=None, content_type='text/plain'):
        response = await self.http.post(self.base + path, content=content, params=params,
                                        headers={'Content-Type': content_type})
        response.raise_for_status()
        return response


class Module:
    """One running module, its own screen and browser."""

    def __init__(self, suite, playwright, test_id, name, steps, display, out):
        self.suite, self.playwright, self.id, self.name = suite, playwright, test_id, name
        self.steps = json.loads(json.dumps(steps))  # match-limit is counted down per module
        self.display, self.out = display, out
        self.captures = []

    async def run(self):
        xvfb = subprocess.Popen(['Xvfb', ':%d' % self.display, '-screen', '0', '%dx%dx24' % (WIDTH, HEIGHT), '-nolisten', 'tcp'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            await asyncio.sleep(1)
            browser = await self.playwright.chromium.launch(
                headless=False, env={**os.environ, 'DISPLAY': ':%d' % self.display},
                args=['--window-position=0,0', '--window-size=%d,%d' % (WIDTH, HEIGHT), '--lang=en-US'])
            try:
                context = await browser.new_context(no_viewport=True, locale='en-US')
                page = await context.new_page()
                await self.follow(page)
            finally:
                await browser.close()
        finally:
            xvfb.terminate()
            xvfb.wait()

    async def follow(self, page):
        done = set()
        deadline = time.time() + MODULE_TIMEOUT
        while time.time() < deadline:
            info = await self.suite.get('api/info/' + self.id)
            if info and info.get('status') in FINAL:
                return
            status = await self.suite.get('api/runner/' + self.id)
            for item in ((status or {}).get('browser') or {}).get('urlsWithMethod') or []:
                url, method = item['url'], item.get('method') or 'GET'
                if url in done:
                    continue
                done.add(url)
                await self.suite.post('api/runner/browser/%s/visit' % self.id, params={'url': url})
                await self.visit(page, url, method)
            await asyncio.sleep(1)
        raise RuntimeError('the module did not finish within %d seconds' % MODULE_TIMEOUT)

    def entry_for(self, url):
        for entry in self.steps:
            if not simple_match(entry['match'], url):
                continue
            if 'match-limit' in entry:
                if entry['match-limit'] <= 0:
                    continue
                entry['match-limit'] -= 1
            return entry
        return None

    async def visit(self, page, url, method):
        print('%s %s: visiting %s' % (self.id, self.name, url.split('?')[0]), flush=True)
        entry = self.entry_for(url)
        if method == 'POST':
            action, _, query = url.partition('?')
            fields = ''.join('<input type="hidden" name="%s" value="%s">' % (html_escape(k), html_escape(v))
                             for k, v in parse_query(query))
            async with page.expect_navigation(timeout=20000):
                await page.set_content('<form method="post" action="%s">%s</form><script>document.forms[0].submit()</script>'
                                       % (html_escape(action), fields))
        else:
            await page.goto(url, wait_until='load', timeout=20000)
        if entry is None:
            print('%s %s: no steps for this URL, left as it is' % (self.id, self.name), flush=True)
            return
        for task in entry['tasks']:
            if not simple_match(task.get('match') or '*', page.url):
                if task.get('optional'):
                    continue
                raise RuntimeError('unexpected page for "%s": %s' % (task['task'], page.url))
            await page.wait_for_load_state('load')
            for command in task.get('commands') or []:
                await self.command(page, command)

    async def command(self, page, command):
        kind, by, target = command[0], command[1], command[2]
        selector = {'id': '#' + str(target), 'name': '[name="%s"]' % target, 'css': target, 'xpath': 'xpath=' + str(target)}.get(by)
        if kind == 'text':
            if await page.locator(selector).count() == 0:
                if len(command) >= 5 and command[4] == 'optional':
                    return
                raise RuntimeError('no field %s' % target)
            await page.locator(selector).first.fill(str(command[3]))
        elif kind == 'click':
            if await page.locator(selector).count() == 0:
                if len(command) >= 4 and command[3] == 'optional':
                    return
                raise RuntimeError('no element %s' % target)
            try:
                async with page.expect_navigation(timeout=15000):
                    await page.locator(selector).first.click()
            except PlaywrightTimeout:
                pass  # the click did not leave the page
        elif kind == 'wait':
            seconds = int(command[3])
            if by == 'contains':
                await page.wait_for_url(lambda u: str(target) in u, timeout=seconds * 1000)
            elif by == 'match':
                await page.wait_for_url(re.compile(str(target)), timeout=seconds * 1000)
            elif len(command) >= 5 and command[4]:
                pattern = re.compile(str(command[4]))
                end = time.time() + seconds
                while not pattern.search(await page.locator('html').inner_text()):
                    if time.time() > end:
                        raise RuntimeError('timed out waiting for "%s" on %s' % (command[4], page.url))
                    await asyncio.sleep(0.1)
                if len(command) >= 6 and str(command[5]).startswith('update-image-placeholder'):
                    await self.capture(page, optional=command[5].endswith('-optional'), expected=command[4])
            else:
                await page.locator(selector).first.wait_for(state='attached', timeout=seconds * 1000)
        else:
            raise RuntimeError('unknown command %s' % kind)

    async def capture(self, page, optional, expected):
        images = await self.suite.get('api/log/%s/images' % self.id) or []
        open_placeholders = [e['upload'] for e in images if e.get('upload') and not e.get('img')]
        if not open_placeholders:
            if optional:
                return
            raise RuntimeError('no image placeholder to fill')
        await page.bring_to_front()
        picture = await self.grab()
        for quality in (90, 80, 70, 55, 40):
            data = io.BytesIO()
            picture.save(data, 'JPEG', quality=quality)
            jpeg = data.getvalue()
            if len(jpeg) <= LIMIT:
                break
        placeholder = open_placeholders[0]
        await self.suite.post('api/log/%s/images/%s' % (self.id, placeholder),
                              ('data:image/jpeg;base64,' + base64.b64encode(jpeg).decode()).encode())
        name = '%s-%s-%d.jpg' % (self.name, self.id, len(self.captures) + 1)
        with open(os.path.join(self.out, name), 'wb') as f:
            f.write(jpeg)
        self.captures.append({'file': name, 'url': page.url, 'expected': expected, 'placeholder': placeholder})
        print('%s %s: uploaded a capture of %s (%d KB)' % (self.id, self.name, page.url.split('?')[0], len(jpeg) // 1024), flush=True)


    async def grab(self):
        """The whole screen, once the browser window has painted its toolbar and the page."""
        for _ in range(30):
            await asyncio.sleep(0.5)
            with mss.mss(display=':%d' % self.display) as screen:
                shot = screen.grab(screen.monitors[0])
            picture = Image.frombytes('RGB', shot.size, shot.bgra, 'raw', 'BGRX')
            toolbar = picture.crop((0, 0, WIDTH, 80)).convert('L').getextrema()
            content = picture.crop((0, 100, WIDTH // 2, 400)).convert('L').getextrema()
            if toolbar[0] != toolbar[1] and content[0] != content[1]:
                return picture
        raise RuntimeError('the browser window did not paint within 15 seconds')


def html_escape(value):
    return str(value).replace('&', '&amp;').replace('"', '&quot;').replace('<', '&lt;').replace('>', '&gt;')


def parse_query(query):
    from urllib.parse import parse_qsl
    return parse_qsl(query, keep_blank_values=True)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--stop-file', required=True)
    parser.add_argument('--out', default='real-browser')
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    suite = Suite()
    seen = set(await suite.get('api/runner/running') or [])  # modules started before this run
    slots = asyncio.Queue()
    for display in range(90, 90 + PARALLEL):
        slots.put_nowait(display)
    results, tasks = [], []

    async def drive(playwright, test_id):
        info = None
        for _ in range(10):  # the test info is written right after the module is created
            info = await suite.get('api/info/' + test_id)
            if info:
                break
            await asyncio.sleep(1)
        steps = ((info or {}).get('config') or {}).get('real_browser')
        if not steps:
            return
        display = await slots.get()
        module = Module(suite, playwright, test_id, info.get('testName'), steps, display, args.out)
        error = None
        try:
            await module.run()
        except Exception as e:  # report and go on; the module's own result shows in the run
            error = '%s: %s' % (type(e).__name__, e)
            traceback.print_exc()
        finally:
            slots.put_nowait(display)
        results.append({'id': test_id, 'name': module.name, 'captures': module.captures, 'error': error})
        print('%s %s: %s' % (test_id, module.name, error or 'done, %d captures' % len(module.captures)), flush=True)

    async with async_playwright() as playwright:
        while not os.path.exists(args.stop_file):
            try:
                running = await suite.get('api/runner/running') or []
            except httpx.HTTPError as e:
                print('could not list the running modules: %s' % e, flush=True)
                running = []
            for test_id in running:
                if test_id not in seen:
                    seen.add(test_id)
                    tasks.append(asyncio.create_task(drive(playwright, test_id)))
            await asyncio.sleep(1)
        await asyncio.gather(*tasks)
    with open(os.path.join(args.out, 'index.json'), 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2)
    failed = [r for r in results if r['error']]
    print('real browser: %d modules, %d captures uploaded, %d errors' % (
        len(results), sum(len(r['captures']) for r in results), len(failed)), flush=True)
    for r in failed:
        print('  %s %s: %s' % (r['id'], r['name'], r['error']), flush=True)


if __name__ == '__main__':
    asyncio.run(main())
