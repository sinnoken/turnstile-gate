"""Regenerate the heading font subset from the <h1> text in gate.html.

Usage (needs network access to Google Fonts): python web/fonts/subset.py
"""
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

FAMILY = "Chiron GoRound TC:wght@800"
FONTS = Path(__file__).resolve().parent
# Google Fonts only serves woff2 to browsers it recognizes
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def subset(text):
    query = urllib.parse.urlencode({"family": FAMILY, "text": text})
    css = get("https://fonts.googleapis.com/css2?" + query).decode("utf-8")
    urls = re.findall(r"url\((https://[^)]+)\) format\('woff2'\)", css)
    if len(urls) != 1:
        raise SystemExit(f"expected one woff2 file, got {len(urls)}")
    font = get(urls[0])
    if font[:4] != b"wOF2":
        raise SystemExit("the download is not a woff2 file")
    return font


def has_glyph(char):
    # unicode-range echoes the request even for missing characters; only a
    # subset consisting of nothing but missing characters fails, with 400
    try:
        subset(char)
    except urllib.error.HTTPError as err:
        if err.code == 400:
            return False
        raise
    return True


def main():
    source = (FONTS.parent / "gate.html").read_text(encoding="utf-8")
    heading = re.search(r"<h1>([^<]+)</h1>", source)
    if not heading:
        raise SystemExit("no <h1> found in gate.html")
    text = heading[1]

    chars = sorted(set(text) - {" "})
    with ThreadPoolExecutor(4) as pool:
        missing = [c for c, ok in zip(chars, pool.map(has_glyph, chars)) if not ok]
    if missing:
        raise SystemExit("the font lacks: " + " ".join(f"U+{ord(c):04X}" for c in missing))
    font = subset(text)

    (FONTS / "gate-heading.woff2").write_bytes(font)
    # TestHeadingFontMatchesPage compares this with the page
    (FONTS / "gate-heading.txt").write_bytes((text + "\n").encode("utf-8"))
    print(f"gate-heading.woff2: {len(font)} bytes, {len(chars)} characters")


if __name__ == "__main__":
    main()
