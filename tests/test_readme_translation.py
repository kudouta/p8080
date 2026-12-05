"""README.md と英語版 README.en.md がそろっていることの検査。

2026-10-07、英語圏の読者の入口として README だけを英訳した（guide は日本語のまま。
pz80 d91d1b6 と同じ形）。2 つのファイルを手で同期するので、片方だけを直す取りこぼしが
起きやすい。

文面の訳が古くなったことは機械では分からないので、**形がそろっていること**を見る。

* マーカー（`public:add` / `public:cut` / `check:run` など）の並び
* コード例（言語とコメントを除いた中身）
* リンク先の並び（言語を切り替えるリンクは除く）
* 見出しの数
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JA = ROOT / "README.md"
EN = ROOT / "README.en.md"

_RE_MARKER = re.compile(r"<!-- (public:add|public:cut|public:/cut|check:\w+)")
_RE_BLOCK = re.compile(r"^```(\w*)[ \t]*\r?\n(.*?)^```", re.S | re.M)
_RE_LINK = re.compile(r"\]\(([^)\s]+)\)")
_RE_HEADING = re.compile(r"^#{1,6} ", re.M)


def _read(path):
    """README を読む。

    Args:
        path (Path): 読むファイル。

    Returns:
        str: 本文（改行は LF にそろえる）。
    """
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _code(body, lang):
    """コード例からコメントと空行を除いた行を返す（コメントは訳すので比べない）。

    Args:
        body (str): コードブロックの中身。
        lang (str): コードブロックの言語（`bash` / `python` など）。

    Returns:
        list[str]: 比べる行。`bash` と `python` は `#` 以降、`asm` は `;` 以降を落とす。
    """
    mark = ";" if lang == "asm" else "#"
    out = []
    for line in body.splitlines():
        code = (
            line.split(mark, 1)[0].rstrip()
            if lang in ("bash", "python", "asm")
            else line
        )
        if code.strip():
            out.append(code)
    return out


def _links(text):
    """リンク先を出てくる順に返す。言語を切り替えるリンク（README 同士）は除く。

    Args:
        text (str): README の本文。

    Returns:
        list[str]: リンク先。
    """
    return [t for t in _RE_LINK.findall(text) if t not in ("README.md", "README.en.md")]


def test_markers_are_in_the_same_order():
    """公開用の印と実行の印が同じ並び（公開側の内容と検査されるコード例がそろう）"""
    assert _RE_MARKER.findall(_read(EN)) == _RE_MARKER.findall(_read(JA))


def test_code_examples_are_the_same():
    """コード例は言語と中身（コメントを除く）が同じ"""
    ja = [(lang, _code(body, lang)) for lang, body in _RE_BLOCK.findall(_read(JA))]
    en = [(lang, _code(body, lang)) for lang, body in _RE_BLOCK.findall(_read(EN))]
    assert en == ja


def test_links_point_to_the_same_places():
    """リンク先が同じ並び（guide へのリンクの付け忘れ・付け違いを見る）"""
    assert _links(_read(EN)) == _links(_read(JA))


def test_headings_are_the_same_in_number():
    """見出しの数が同じ（節の足し忘れを見る）"""
    assert len(_RE_HEADING.findall(_read(EN))) == len(_RE_HEADING.findall(_read(JA)))


def test_each_links_to_the_other():
    """どちらも、もう一方の言語へのリンクを先頭に持つ"""
    assert _read(JA).startswith("[English](README.en.md)")
    assert _read(EN).startswith("English | [日本語](README.md)")
