"""The README, its translations and the assets they show stay consistent.

Translations drift silently: a renamed heading breaks every link to it, a
command fixed in English stays wrong elsewhere. These tests turn that drift
into a failing build.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "assets"
RAW = "https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/"

LANGUAGES = {
    "README.md": "English",
    "README.pt-BR.md": "Português",
    "README.es.md": "Español",
    "README.fr.md": "Français",
    "README.de.md": "Deutsch",
    "README.zh-CN.md": "简体中文",
    "README.ja.md": "日本語",
    "README.ko.md": "한국어",
}
TRANSLATIONS = [name for name in LANGUAGES if name != "README.md"]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def without_code(text: str) -> str:
    return re.sub(r"```.*?```", "", text, flags=re.S)


def headings(text: str) -> list[str]:
    return re.findall(r"^#{2,3} (.+)$", without_code(text), flags=re.M)


def slug(heading: str) -> str:
    """GitHub's anchor for a heading."""
    heading = re.sub(r"`|\*\*|\*", "", heading)
    return re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")


def code_blocks(text: str) -> list[str]:
    """Fenced blocks with shell/YAML comments removed: only comments may be translated."""
    blocks = re.findall(r"```[^\n]*\n(.*?)```", text, flags=re.S)
    return ["\n".join(re.sub(r"(^|\s)#.*$", "", line).rstrip() for line in block.splitlines()) for block in blocks]


def header(text: str) -> str:
    """The logo and badges, which every language shows identically."""
    logo = text.split("<!-- languages:start -->")[0]
    badges = text.split("<!-- languages:end -->")[1].split('<p align="center">\n  <a href="#')[0]
    return logo + badges


@pytest.mark.parametrize("name", list(LANGUAGES))
def test_language_bar_links_every_other_translation(name):
    text = read(name)
    bar = text.split("<!-- languages:start -->")[1].split("<!-- languages:end -->")[0]
    for other, label in LANGUAGES.items():
        if other == name:
            assert f"<b>{label}</b>" in bar
            assert f'href="{other}"' not in bar
        else:
            assert f'<a href="{other}">{label}</a>' in bar, f"{name} does not link {other}"


@pytest.mark.parametrize("name", list(LANGUAGES))
def test_every_in_page_link_has_a_heading(name):
    text = read(name)
    anchors = {slug(h) for h in headings(text)}
    links = re.findall(r"""(?:\]\(|href=")#([^)"]+)""", without_code(text))
    assert links
    missing = sorted(set(links) - anchors)
    assert not missing, f"{name}: links to missing headings {missing}"


@pytest.mark.parametrize("name", list(LANGUAGES))
def test_every_relative_link_and_image_exists(name):
    text = without_code(read(name))
    targets = re.findall(r"""(?:\]\(|href="|src="|srcset=")([^)"#\s]+)""", text)
    local = [t.removeprefix(RAW) for t in targets if t.startswith(RAW) or not re.match(r"[a-z]+:", t)]
    assert local
    missing = [t for t in local if not (ROOT / t).exists()]
    assert not missing, f"{name}: broken links {missing}"


@pytest.mark.parametrize("name", TRANSLATIONS)
def test_translation_keeps_the_structure_of_the_english_readme(name):
    english, text = read("README.md"), read(name)
    assert len(headings(text)) == len(headings(english))
    assert [h.count("#") for h in re.findall(r"^#{2,3} ", without_code(text), flags=re.M)] == [
        h.count("#") for h in re.findall(r"^#{2,3} ", without_code(english), flags=re.M)
    ]
    assert header(text) == header(english), "logo and badges must match the English README"


@pytest.mark.parametrize("name", TRANSLATIONS)
def test_translation_keeps_every_command_and_output_verbatim(name):
    english, text = code_blocks(read("README.md")), code_blocks(read(name))
    assert len(text) == len(english)
    for i, (want, got) in enumerate(zip(english, text, strict=True)):
        assert got == want, f"{name}: code block {i + 1} differs from the English README"


@pytest.mark.parametrize("name", TRANSLATIONS)
def test_translation_says_english_is_authoritative(name):
    before_rule = read(name).split("\n---\n")[0]
    assert "](README.md)" in before_rule.splitlines()[-1] or 'href="README.md"' in before_rule.splitlines()[-1]


@pytest.mark.parametrize("svg", ["logo-dark.svg", "logo-light.svg", "icon.svg"])
def test_logo_svgs_are_well_formed(svg):
    root = ET.parse(ASSETS / svg).getroot()
    assert root.tag == "{http://www.w3.org/2000/svg}svg"
    assert root.get("viewBox")


def test_demo_recording_is_present_and_animated():
    gif = (ASSETS / "demo.gif").read_bytes()
    assert gif[:6] in (b"GIF87a", b"GIF89a")
    assert gif.count(b"\x21\xf9\x04") > 50, "expected an animation, not a still image"
    assert (ASSETS / "demo.gif").stat().st_size < 5 * 1024 * 1024, "keep the GIF small enough to load fast"
    assert (ASSETS / "demo.mp4").read_bytes()[4:8] == b"ftyp"


def test_intro_video_is_present_and_shown_in_every_language():
    webp = (ASSETS / "intro.webp").read_bytes()
    assert webp[:4] == b"RIFF" and webp[8:12] == b"WEBP"
    assert webp.count(b"ANMF") > 50, "expected an animation, not a still image"
    assert len(webp) < 5 * 1024 * 1024, "keep the preview small enough to load fast"
    assert (ASSETS / "intro.mp4").read_bytes()[4:8] == b"ftyp"
    for name in LANGUAGES:
        text = read(name)
        assert RAW + "docs/assets/intro.webp" in text, name
        # GitHub does not play an MP4 kept in a repository: its page offers a download. jsDelivr serves it as video.
        assert "https://cdn.jsdelivr.net/gh/pedroFurlaniQA/modeloath@main/docs/assets/intro.mp4" in text, name
