#!/usr/bin/env python3
"""Download the screenshots of the modules a conformance run left for review.

Reads the runner's log of one run of the OIDF conformance workflow, picks the
modules whose result is REVIEW, and saves, for each, its images from the
suite's /api/log/{id}/images, together with what the module asked to be shown.
The output folder holds one PNG per image and index.json / index.md, so the
screenshots can be checked against what each module expects.

Environment: CONFORMANCE_SERVER (ends with /), CONFORMANCE_TOKEN.
Usage: review-screenshots.py <runner log> <output dir>
"""
import base64
import json
import os
import re
import sys
import urllib.request

ANSI = re.compile(r'\x1b\[[0-9;]*m')
LINE = re.compile(r'Test \[(\d+):(\d+)\] ([\w-]+)((?:\[[^\]]*\])*) (\w{10,20}) FINISHED - result REVIEW')


def api(path):
    request = urllib.request.Request(
        os.environ['CONFORMANCE_SERVER'] + path,
        headers={'Authorization': 'Bearer ' + os.environ['CONFORMANCE_TOKEN'], 'Accept': 'application/json'})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def review_modules(log):
    seen = {}
    for line in ANSI.sub('', log).splitlines():
        match = LINE.search(line)
        if match:
            plan, index, name, variant, module_id = match.groups()
            seen[module_id] = {'plan': int(plan), 'index': int(index), 'name': name, 'variant': variant or '', 'id': module_id}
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
        for n, entry in enumerate(api('api/log/{0}/images'.format(module['id'])), 1):
            image = {'msg': entry.get('msg'), 'placeholder': entry.get('upload'), 'file': None}
            data = entry.get('img')
            if data:
                file = '{0:02d}-{1:02d}-{2}-{3}.png'.format(module['plan'], module['index'], module['name'], n)
                with open(os.path.join(out, file), 'wb') as f:
                    f.write(base64.b64decode(data.split(',', 1)[1]))
                image['file'] = file
            module['images'].append(image)
        lines.append('## [{plan}:{index}] {name}{variant} ({id})'.format(**module))
        lines.append('')
        lines.append(module['summary'])
        lines.append('')
        for image in module['images']:
            lines.append('- {0}: {1}'.format(image['file'] or 'NO IMAGE', image['msg']))
        lines.append('')
    with open(os.path.join(out, 'index.json'), 'w', encoding='utf-8') as f:
        json.dump(modules, f, ensure_ascii=False, indent=2)
    with open(os.path.join(out, 'index.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    missing = sum(1 for m in modules for i in m['images'] if not i['file']) + sum(1 for m in modules if not m['images'])
    print('{0} modules for review, {1} images, {2} placeholders without an image'.format(
        len(modules), sum(len(m['images']) for m in modules), missing))


if __name__ == '__main__':
    main()
