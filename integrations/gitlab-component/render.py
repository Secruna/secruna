# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Render release YAML offline, after the release job verifies image provenance."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).parent
VERSION = r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?'
DIGEST = r'sha256:[0-9a-f]{64}'


def main():
    try:
        if len(sys.argv) not in (2, 3) or not re.fullmatch(VERSION, sys.argv[1]):
            raise ValueError()
        mapping = Path(sys.argv[2]) if len(sys.argv) == 3 else ROOT / 'digests.json'
        if mapping.stat().st_size > 65536:
            raise ValueError()
        pins = json.loads(mapping.read_text())
        if not isinstance(pins, dict) or not pins or len(pins) > 100:
            raise ValueError()
        for version, digest in pins.items():
            if not re.fullmatch(VERSION, version) or not isinstance(digest, str) or not re.fullmatch(DIGEST, digest):
                raise ValueError()
        if sys.argv[1] not in pins:
            raise ValueError()
        template = (ROOT / 'templates/scan.yml').read_text()
        images = '\n'.join('.secruna-image-' + v + ':\n  image: ghcr.io/secruna/secruna-ci@' + pins[v]
                           for v in sorted(pins))
        rendered = template.replace('@@VERSION@@', sys.argv[1])
        rendered = rendered.replace("['@@VERSIONS@@']", json.dumps(sorted(pins)))
        rendered = rendered.replace('# @@IMAGE_JOBS@@', images)
        if '@@' in rendered:
            raise ValueError()
    except (OSError, ValueError, TypeError):
        print('component render: valid mapped version and release digests required', file=sys.stderr)
        return 2
    sys.stdout.write(rendered)
    return 0


if __name__ == '__main__':
    sys.exit(main())
