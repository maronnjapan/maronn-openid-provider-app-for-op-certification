#!/usr/bin/env python3
"""Attach an image of every page the scripted browser captured for review.

The suite's scripted browser (HtmlUnit) cannot take screenshots: for each image
placeholder of a REVIEW module it stores the page source instead, which the
suite shows only as text ("captured response to review"). The OpenID
Foundation's instructions say a screen capture is uploaded as evidence for
these tests, so this script renders each captured page in Chromium and uploads
the picture to the module with the suite's image API (POST
/api/log/{id}/images), described as rendered from the captured page.

Reads index.json and the .html files that review-screenshots.py wrote. A module
that already has an uploaded image (src _image-api) is left alone, so the
script can run again.

Environment: CONFORMANCE_SERVER (ends with /), CONFORMANCE_TOKEN.
Usage: upload-review-images.py <review-screenshots output dir> [--dry-run]
"""
import base64
import json
import os
import sys
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

UPLOAD_SOURCE = '_image-api'
LIMIT = 500 * 1024  # the suite's upload limit, decoded bytes
WIDTH, HEIGHT = 1280, 800


def call(path, data=None, content_type=None):
    headers = {'Authorization': 'Bearer ' + os.environ['CONFORMANCE_TOKEN'], 'Accept': 'application/json'}
    if content_type:
        headers['Content-Type'] = content_type
    request = urllib.request.Request(os.environ['CONFORMANCE_SERVER'] + path, data=data, headers=headers,
                                     method='POST' if data is not None else 'GET')
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def render(page, source):
    """JPEG of the page, under the upload limit."""
    page.set_content(source, wait_until='load', timeout=30000)
    for quality in (85, 70, 55, 40):
        data = page.screenshot(type='jpeg', quality=quality, full_page=True)
        if len(data) <= LIMIT:
            return data
    return page.screenshot(type='jpeg', quality=40, full_page=False)


def main():
    out = sys.argv[1]
    dry = '--dry-run' in sys.argv
    modules = [m for m in json.load(open(os.path.join(out, 'index.json'), encoding='utf-8')) if m['result'] == 'REVIEW']
    uploaded = skipped = 0
    samples = {}
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={'width': WIDTH, 'height': HEIGHT})
        for module in modules:
            log = call('api/log/{0}'.format(module['id']))
            if any(e.get('src') == UPLOAD_SOURCE and e.get('img') for e in log):
                skipped += 1
                continue
            for image in module['images']:
                if not image['file'] or not image['file'].endswith('.html'):
                    continue
                source = open(os.path.join(out, image['file']), encoding='utf-8').read()
                jpeg = render(page, source)
                name = image['file'][:-5] + '.jpg'
                with open(os.path.join(out, name), 'wb') as f:
                    f.write(jpeg)
                samples.setdefault(module['name'], name)
                description = ('{0} (the page the scripted browser captured for this placeholder, '
                               'rendered in Chromium)').format(image['msg'] or 'Screenshot')
                if not dry:
                    call('api/log/{0}/images?description={1}'.format(module['id'], urllib.parse.quote(description)),
                         ('data:image/jpeg;base64,' + base64.b64encode(jpeg).decode()).encode(), 'text/plain')
                uploaded += 1
                print('{0} {1} {2}: {3} KB'.format(module['id'], module['name'], name, len(jpeg) // 1024))
        browser.close()
    # One image per kind of module, so the run log shows what was uploaded.
    with open(os.path.join(out, 'samples.json'), 'w', encoding='utf-8') as f:
        json.dump(samples, f, indent=2)
    print('{0} images {1}, {2} modules already had an uploaded image'.format(
        uploaded, 'rendered (dry run)' if dry else 'uploaded', skipped))


if __name__ == '__main__':
    main()
