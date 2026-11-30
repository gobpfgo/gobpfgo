#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-only
"""Check every internal link of the built site.

Usage: check-links.py [--base /gobpfgo/] [--site https://gobpfgo.github.io] DIST

Reads every HTML file under DIST, the output of `npm run build`, and checks
each href, src and srcset that points inside the site: a path under the base,
a relative path, a fragment, or an absolute URL on the site's own origin. A
link is broken when the file it names does not exist in DIST, or when it has
a fragment and the target page has no element with that id or name. Links to
other origins, and mailto:, tel:, data: and javascript: links, are skipped.

Prints each broken link with the page it is on, then a summary, and exits 1
when any link is broken, 2 on a usage error and 0 otherwise.
"""

import argparse
import os
import sys
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

LINK_ATTRS = {"href", "src"}
SKIP_SCHEMES = {"mailto", "tel", "data", "javascript"}


class PageParser(HTMLParser):
    """Collects a page's links and the ids and names its anchors can target."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value is None:
                continue
            if name == "id" or (name == "name" and tag == "a"):
                self.ids.add(value)
            elif name in LINK_ATTRS:
                self.links.append(value.strip())
            elif name == "srcset":
                for candidate in value.split(","):
                    url = candidate.strip().split(" ")[0]
                    if url:
                        self.links.append(url)

    handle_startendtag = handle_starttag


def page_url(dist, path, base):
    """Returns the URL path a file in dist is served at."""
    rel = os.path.relpath(path, dist).replace(os.sep, "/")
    if rel == "index.html":
        rel = ""
    elif rel.endswith("/index.html"):
        rel = rel[: -len("index.html")]
    return base + rel


def resolve(dist, url_path, base):
    """Returns the file in dist that serves url_path, or None."""
    if not url_path.startswith(base):
        return None
    rel = unquote(url_path[len(base):])
    if ".." in rel.split("/"):
        return None
    target = os.path.join(dist, rel)
    if rel == "" or rel.endswith("/"):
        target = os.path.join(target, "index.html")
    if os.path.isfile(target):
        return target
    # A path without a trailing slash, served as a directory's index or as
    # an .html file.
    for candidate in (os.path.join(target, "index.html"), target + ".html"):
        if os.path.isfile(candidate):
            return candidate
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dist", help="the built site, such as dist")
    parser.add_argument("--base", default="/gobpfgo/", help="the URL path the site is served under")
    parser.add_argument("--site", default="https://gobpfgo.github.io", help="the site's origin")
    args = parser.parse_args()

    dist = args.dist
    base = "/" + args.base.strip("/") + "/" if args.base.strip("/") else "/"
    site = urlsplit(args.site)
    if not os.path.isdir(dist):
        print(f"check-links: {dist} is not a directory; run npm run build first", file=sys.stderr)
        return 2

    pages = {}
    for root, _, files in os.walk(dist):
        for name in files:
            if name.endswith(".html"):
                path = os.path.join(root, name)
                parsed = PageParser()
                with open(path, encoding="utf-8") as f:
                    parsed.feed(f.read())
                pages[os.path.normpath(path)] = parsed
    if not pages:
        print(f"check-links: no HTML files in {dist}", file=sys.stderr)
        return 2

    broken = []
    checked = 0
    for path in sorted(pages):
        here = page_url(dist, path, base)
        for link in pages[path].links:
            if not link:
                continue
            parts = urlsplit(link)
            if parts.scheme in SKIP_SCHEMES:
                continue
            if parts.scheme or parts.netloc:
                if (parts.scheme, parts.netloc) != (site.scheme, site.netloc):
                    continue
            checked += 1
            target_url = urlsplit(urljoin(here, link))
            if target_url.path == here or not target_url.path:
                target = path
            else:
                target = resolve(dist, target_url.path, base)
            if target is None:
                broken.append((path, link, "no such page or file"))
                continue
            fragment = unquote(target_url.fragment)
            if not fragment:
                continue
            target = os.path.normpath(target)
            if target not in pages:
                broken.append((path, link, "fragment on a file that is not HTML"))
            elif fragment not in pages[target].ids:
                broken.append((path, link, f"no id {fragment!r} on {page_url(dist, target, base)}"))

    for path, link, reason in broken:
        print(f"{os.path.relpath(path, dist)}: {link}: {reason}")
    print(f"check-links: {len(pages)} pages, {checked} internal links, {len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
