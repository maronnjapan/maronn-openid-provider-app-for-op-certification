#!/usr/bin/env python3
"""Download the screenshots of the modules a conformance run left for review.

Reads the runner's log of one run of the OIDF conformance workflow, picks the
modules whose result is REVIEW (and, with why they were skipped, SKIPPED), and saves, for each, what fills its image
placeholders on the suite (the image entries of /api/log/{id}): an uploaded image, or the
page source the suite's scripted browser recorded. The output folder holds
those files and index.json / index.md, and the log gets the visible text of
each recorded page next to what the module asked to be shown, so the
screenshots can be checked against what each module expects.

Environment: CONFORMANCE_SERVER (ends with /), CONFORMANCE_TOKEN.
Usage: review-screenshots.py <runner log> <output dir>
"""
import base64
import html
import json
import os
import re
import sys
import urllib.request

ANSI = re.compile(r'\x1b\[[0-9;]*m')
LINE = re.compile(r'Test \[(\d+):(\d+)\] ([\w-]+)((?:\[[^\]]*\])*) (\w{10,20}) FINISHED - result (REVIEW|SKIPPED)')


def api(path):
    request = urllib.request.Request(
        os.environ['CONFORMANCE_SERVER'] + path,
        headers={'Authorization': 'Bearer ' + os.environ['CONFORMANCE_TOKEN'], 'Accept': 'application/json'})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def visible_text(page):
    page = re.sub(r'(?is)<(script|style)[^>]*>.*?</\1>', ' ', page)
    page = re.sub(r'(?is)<img\b[^>]*\bsrc=["\']([^"\']*)["\'][^>]*>', r' [image: \1] ', page)
    page = re.sub(r'(?is)<a\b[^>]*\bhref=["\']([^"\']*)["\'][^>]*>', r' [link: \1] ', page)
    page = re.sub(r'(?s)<[^>]+>', ' ', page)
    return re.sub(r'\s+', ' ', html.unescape(page)).strip()


def review_modules(log):
    seen = {}
    for line in ANSI.sub('', log).splitlines():
        match = LINE.search(line)
        if match:
            plan, index, name, variant, module_id, result = match.groups()
            seen[module_id] = {'plan': int(plan), 'index': int(index), 'name': name, 'variant': variant or '',
                               'id': module_id, 'result': result}
    return sorted(seen.values(), key=lambda m: (m['plan'], m['index']))


def main():
    log_path, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    modules = review_modules(open(log_path, encoding='utf-8', errors='replace').read())
    summaries = {m['testName']: m.get('summary', '') for m in api('api/runner/available')}
    lines = ['# Screenshots of the modules left for review', '']
    for module in modules:
        module['summary'] = summaries.get(module['name'], '')
        module['images'] = []
        # /api/log/{id}/images leaves out a placeholder the scripted browser filled (it unsets
        # "upload" and adds "page_source"), so read the whole log and keep every image entry.
        log = api('api/log/{0}'.format(module['id']))
        entries = [e for e in log if 'img' in e or 'upload' in e or 'page_source' in e]
        # A skipped module says why in its log; keep those lines next to the module.
        module['skip_reasons'] = [e.get('msg') for e in log
                                  if module['result'] == 'SKIPPED' and e.get('result') in ('SKIPPED', 'INFO')
                                  and 'skip' in str(e.get('msg', '')).lower()]
        for n, entry in enumerate(entries, 1):
            image = {'msg': entry.get('msg'), 'placeholder': entry.get('upload'), 'file': None,
                     'matched': entry.get('matched_regexp'), 'text': None}
            stem = '{0:02d}-{1:02d}-{2}-{3}'.format(module['plan'], module['index'], module['name'], n)
            data = entry.get('img')
            if data:
                image['file'] = stem + '.png'
                with open(os.path.join(out, image['file']), 'wb') as f:
                    f.write(base64.b64decode(data.split(',', 1)[1]))
            elif entry.get('page_source'):
                image['file'] = stem + '.html'
                with open(os.path.join(out, image['file']), 'w', encoding='utf-8') as f:
                    f.write(entry['page_source'])
                image['text'] = visible_text(entry['page_source'])[:400]
            module['images'].append(image)
        lines.append('## [{plan}:{index}] {name}{variant} ({id}) {result}'.format(**module))
        lines.append('')
        lines.append(module['summary'])
        lines.append('')
        for reason in module['skip_reasons']:
            lines.append('- skipped: {0}'.format(reason))
        for image in module['images']:
            lines.append('- {0}: {1}'.format(image['file'] or 'NO IMAGE', image['msg']))
            if image['text'] is not None:
                lines.append('  - matched: {0}'.format(image['matched']))
                lines.append('  - page: {0}'.format(image['text']))
        lines.append('')
    with open(os.path.join(out, 'index.json'), 'w', encoding='utf-8') as f:
        json.dump(modules, f, ensure_ascii=False, indent=2)
    with open(os.path.join(out, 'index.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    print('\n'.join(lines))
    review = [m for m in modules if m['result'] == 'REVIEW']
    missing = sum(1 for m in review for i in m['images'] if not i['file']) + sum(1 for m in review if not m['images'])
    print('{0} modules for review, {1} images, {2} placeholders without an image, {3} skipped modules'.format(
        len(review), sum(len(m['images']) for m in review), missing, len(modules) - len(review)))


if __name__ == '__main__':
    main()
