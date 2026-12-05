"""構造体レイアウトを Python 側で定義する書き方の回帰テスト。

`tests/fixtures/struct_layout.py` の `Struct` が生成した `EQU` を
`assemble_chunks()` に渡し、期待どおりのアドレスへ解決されることを確かめる。
pz80 の構造体レイアウトの手法を 8080 に当てたもの。

**トークナイザの 2 つの挙動に依存している**ので、ここで固定しておく。

* `SYMBOL.member` の `.` が識別子の一部として残ること
* `SYMBOL[2].member` の `[` `]` が区切り文字でないこと
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures"))
from struct_layout import BYTE, POINT, TASK, WORD, Struct  # noqa: E402

from p8080 import Asm, to_bytes  # noqa: E402


@pytest.fixture
def layout_chunk():
    """レイアウト定義のチャンク。

    Returns:
        tuple[str, list[str]]: `("layout.def", EQU 行)`。`assemble_chunks()` に渡す形。
    """
    return ("layout.def", TASK.equ())


def assemble(layout_chunk, source):
    """レイアウト定義と本体を連結してアセンブルする。

    Args:
        layout_chunk (tuple[str, list[str]]): `layout_chunk` フィクスチャの値。
        source (str): 本体のソース。

    Returns:
        list[dict]: アセンブル結果。
    """
    return Asm().assemble_chunks([layout_chunk, ("main.asm", source.splitlines())])


def test_sizeof_accounts_for_nested_struct():
    """入れ子を展開したサイズになる"""
    assert POINT.sizeof == 4
    assert TASK.sizeof == 4 + 2 + 1 + 1


def test_offsets_of_nested_members():
    """ドット区切りのパスで入れ子のオフセットが引ける"""
    assert TASK.ofs("pos") == 0
    assert TASK.ofs("pos.x") == 0
    assert TASK.ofs("pos.y") == 2
    assert TASK.ofs("handler") == 4
    assert TASK.ofs("state") == 7


def test_member_address_resolves(layout_chunk):
    """SYMBOL.member がメンバの絶対アドレスに解決される"""
    result = assemble(layout_chunk, "    ORG 0x8000\n    LXI H,TASK.handler")
    assert to_bytes(result) == bytes([0x21, 0x04, 0xC0])  # 0xC004


def test_indexed_member_address_resolves(layout_chunk):
    """SYMBOL[i].member が i 番目の要素のメンバに解決される。

    `[` `]` が区切り文字でないため 1 トークンとして扱われることに依存する。
    """
    result = assemble(layout_chunk, "    ORG 0x8000\n    LHLD TASK[2].handler")
    expected = 0xC000 + 2 * TASK.sizeof + TASK.ofs("handler")
    assert expected == 0xC014
    # 0x2A（LHLD）。pz80 では以前ここに [0xED, 0x6B, ...] と書いてあり、
    # アセンブラが冗長な 4 バイト形式を選んでいたのを**期待値として固定していた**。
    assert to_bytes(result) == bytes([0x2A, expected & 0xFF, expected >> 8])


def test_offset_symbol_usable_as_member_offset(layout_chunk):
    """SYMBOL.member.ofs を、HL が指す要素からメンバへの足し込みに使える

    pz80 は `(IX+d)` の変位として試していた。8080 に変位付きのアドレス指定は無く、
    要素の先頭を HL に置いて `LXI D,ofs` / `DAD D` で足すのが 8080 の書き方。
    """
    result = assemble(
        layout_chunk,
        "    ORG 0x8000\n    LXI H,TASK[1]\n    LXI D,TASK.pos.y.ofs\n    DAD D\n    MOV L,M",
    )
    assert to_bytes(result) == bytes(
        [0x21, 0x08, 0xC0, 0x11, 0x02, 0x00, 0x19, 0x6E]  # TASK[1]=0xC008, +2
    )


def test_sizeof_symbol_usable_in_expression(layout_chunk):
    """SYMBOL.sizeof を式の中で使える"""
    result = assemble(layout_chunk, "    ORG 0x8000\n    LXI D,TASK + TASK.sizeof * 3")
    expected = 0xC000 + TASK.sizeof * 3
    assert to_bytes(result) == bytes([0x11, expected & 0xFF, expected >> 8])


def test_unindexed_name_is_alias_of_element_zero(layout_chunk):
    """添字なしの SYMBOL は 0 番目の別名"""
    a = assemble(layout_chunk, "    ORG 0x8000\n    LXI H,TASK.pos.y")
    b = assemble(layout_chunk, "    ORG 0x8000\n    LXI H,TASK[0].pos.y")
    assert to_bytes(a) == to_bytes(b)


def test_rom_instance_bytes(layout_chunk):
    """data() が ROM 内インスタンスを構造体の並び順どおりに出す"""
    rom = TASK.data(
        {"pos": {"x": 0x0110, "y": 0x0220}, "handler": 0x8100, "timer": 3, "state": 1}
    )
    result = Asm().assemble_chunks([layout_chunk, ("table.dat", ["    ORG 0"] + rom)])
    assert to_bytes(result) == bytes([0x10, 0x01, 0x20, 0x02, 0x00, 0x81, 0x03, 0x01])
    assert len(to_bytes(result)) == TASK.sizeof


def test_offsets_only_when_base_is_none():
    """base を渡さなければオフセットだけを生成する"""
    lines = Struct("S", [("a", BYTE), ("b", WORD)]).equ()
    assert lines == ["S.sizeof: EQU 3", "S.a.ofs: EQU 0", "S.b.ofs: EQU 1"]


def test_generated_symbols_land_in_labelmap(layout_chunk):
    """生成した EQU がシンボル表に入る（利用者が確認できる）"""
    asm = Asm()
    asm.assemble_chunks([layout_chunk, ("main.asm", ["    NOP"])])
    symbols = {m["symbol"]: m["value"] for m in asm.labelmap}

    # EQU は大文字へ正規化される
    assert symbols["TASK.SIZEOF"] == TASK.sizeof
    assert symbols["TASK[3].STATE"] == 0xC000 + 3 * TASK.sizeof + TASK.ofs("state")
    assert all(isinstance(v, int) for v in symbols.values())
