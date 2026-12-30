"""ラベル名の文字種に関する不変条件。

`labels = {0x0A40: "Msg.Title.01"}` が壊れていた件（接尾辞が `\\w+` で
ドットが切れ、定義と参照が食い違って再アセンブルできなくなった）を受けて追加した。

**問題は、名前に使える文字が壊れたことより、それを検査するテストが無かったことにある。**
当時の `label_names` のテストは `MSG_TABLE` / `NMI` / `DRAW_SPRITE` のように
すべて `\\w` に入る文字だけの名前で書かれていて、使える文字の境目を 1 つも試して
いなかった。仕組みは試していたが、文字の種類は試していなかった。

そこで個別の例を足すのではなく、**文字クラスそのものを順に調べる**形にしてある。
`_RE_LABEL_NAME` を広げれば検査の対象も自動で広がるので、同じ見落としが起きない。

ラベル名の綴りを扱う所は 4 か所に分かれている。このファイルは、それらが食い違わないことを
検査する。

| 場所 | パターン | 役割 |
| --- | --- | --- |
| `_preprocess._RE_LABEL_START` | `^[A-Za-z@]+` | 先頭文字（アセンブラ） |
| `_tokenizer.DELIMITERS` | 区切り文字 | 1 トークンに収まるか |
| `disasm._RE_LABEL_NAME` | `[\\w.]+` | `labels` に書ける名前 |
| `disasm._re_label` / `walk._RE_LABEL` / `_auto_entry.ADDR16` | `L_xxxx(@…)?` | アドレスの読み戻し |
"""

import string

import pytest

from p8080 import to_bytes
from p8080._auto_entry import RE_CALL
from p8080._tokenizer import DELIMITERS, tokenize
from p8080.asm import Asm
from p8080.disasm import _RE_LABEL_NAME, Disasm, disassemble
from p8080.walk import _RE_LABEL

# 空白以外の印字可能 ASCII。ラベル名に現れうる文字の全集合として使う。
PRINTABLE = [c for c in string.printable if c not in string.whitespace]

# `;` は区切り文字集合には入っていないが、コメント開始なので同じく名前に使えない。
UNUSABLE = DELIMITERS + ";"


def _is_allowed(ch):
    """その文字が `labels` の名前に使えるか（検証器の判断）。

    Args:
        ch (str): 調べる 1 文字。

    Returns:
        bool: `A{ch}Z` が名前として通れば True。
    """
    return _RE_LABEL_NAME.match(f"A{ch}Z") is not None


ALLOWED = [c for c in PRINTABLE if _is_allowed(c)]
REJECTED = [c for c in PRINTABLE if not _is_allowed(c)]


def test_the_partition_is_not_degenerate():
    """両側に中身があること（走査が空振りしていないことの確認）"""
    assert len(ALLOWED) >= 60
    assert len(REJECTED) >= 20
    assert len(ALLOWED) + len(REJECTED) == len(PRINTABLE)


def test_the_required_characters_are_never_dropped():
    """狭めてはいけない文字を、ここに直接書いて保証する

    **この検査だけは、文字クラスから導いた一覧に頼れない。** `ALLOWED` / `REJECTED` は
    `_RE_LABEL_NAME` から導いているので、文字クラスを狭めると一覧も一緒に狭まり、
    外れた文字が「使えなくて当然の文字」として検査を通ってしまう。文字クラスから導いた
    一覧では、「広すぎる」は分かっても「狭すぎる」は分からない。

    実際、`[\\w.]+` を `\\w+` に戻す変更を試しに加えたとき、一覧を使うテストは
    すべて成功したままだった。必ず使える文字をここに直接書いて、はじめて失敗する。

    `.` が必須なのは `Msg.Title.01` のような名前を実際に書くからで、
    構造体レイアウトの `TASK.pos` もこの文字に依存している。
    """
    for ch in string.ascii_letters + string.digits + "_.":
        assert _is_allowed(ch), f"{ch!r} は名前に使えなければならない"


@pytest.mark.parametrize("ch", ALLOWED, ids=lambda c: f"{ord(c):02X}")
def test_allowed_name_char_survives_the_round_trip(ch):
    """名前に使える文字は、逆アセンブル出力が再アセンブルできること

    ドットが切れていた不具合は、このテストが失敗して分かる。定義側と参照側の綴りが食い違うと
    `Undefined symbol` になる。
    """
    # 0x0000: C3 04 00 -> jmp 0x0004 / 0x0004: hlt
    data = b"\xc3\x04\x00\x00\x76"
    lines = disassemble(data, label_names={0x0004: f"A{ch}Z"})
    assert to_bytes(Asm().assemble_lines(lines)) == data


@pytest.mark.parametrize("ch", ALLOWED, ids=lambda c: f"{ord(c):02X}")
def test_allowed_name_char_stays_one_token(ch):
    """名前に使える文字は、ラベル全体が 1 トークンに収まること

    再アセンブルできることの前提。ここが崩れると往復検査より手前で壊れる。
    """
    assert len(tokenize(f"L_0004@A{ch}Z")) == 1


@pytest.mark.parametrize("ch", REJECTED, ids=lambda c: f"{ord(c):02X}")
def test_rejected_name_char_raises_at_the_entrance(ch):
    """使えない文字は入口で弾くこと

    通すと出力は一見正しいのに再アセンブルできない状態になり、気づきにくい。
    """
    with pytest.raises(ValueError, match="Invalid label name"):
        Disasm().label_names = {0x0000: f"A{ch}Z"}


@pytest.mark.parametrize("ch", UNUSABLE, ids=lambda c: f"{ord(c):02X}")
def test_tokenizer_delimiters_are_never_allowed(ch):
    """トークナイザの区切り文字は名前に使えないこと

    `disasm._RE_LABEL_NAME` と `_tokenizer.DELIMITERS` を結びつける。
    片方だけ変えると、このテストが失敗する。
    """
    assert not _is_allowed(ch)


@pytest.mark.parametrize("name", [None, 123, b"BYTES", ["LIST"]])
def test_non_string_names_are_rejected(name):
    """文字列でない名前も入口で弾くこと"""
    with pytest.raises(ValueError, match="Invalid label name"):
        Disasm().label_names = {0x0000: name}


def test_empty_name_is_rejected():
    """空文字は弾くこと（`L_0004@` という宙ぶらりんな綴りを作らない）"""
    with pytest.raises(ValueError, match="Invalid label name"):
        Disasm().label_names = {0x0000: ""}


def test_every_address_parser_reads_the_same_label():
    """名前付きラベルから 3 本の正規表現が同じアドレスを取り出せること

    ドットの不具合では `walk` だけが無傷で、`disasm` と `_auto_entry` が
    取りこぼしていた。3 本がそろっていることを、このテストで検査する。
    """
    text = "CALL L_0A40@Msg.Title.01"

    m = Disasm()._re_label.search(text)
    assert m is not None
    # 定義側はこの group(1) から作られる。接尾辞ごと拾えていないと
    # 参照側と食い違い、再アセンブルできなくなる。
    assert m.group(1) == "L_0A40@Msg.Title.01"
    assert int(m.group(2), 16) == 0x0A40

    assert _RE_LABEL.findall(text) == ["0A40"]

    m = RE_CALL.match(text)
    assert m is not None and m.group(2) == "0A40"


def test_address_parsers_still_read_the_plain_form():
    """名前を付けない従来の綴りも 3 本とも読めること（後方互換）"""
    text = "CALL L_0A40"

    m = Disasm()._re_label.search(text)
    assert m.group(1) == "L_0A40"
    assert _RE_LABEL.findall(text) == ["0A40"]
    assert RE_CALL.match(text).group(2) == "0A40"


def test_assembler_accepts_more_than_labels_allows():
    """アセンブラのラベル文字種は `labels` の許容より広い

    `labels` 側を意図的に狭くしている（`L_xxxx@名前` として安全に往復できる
    範囲に絞る）ことの記録。アセンブラ側を狭めたわけではない。
    """
    # `[` `]` はアセンブラでは通る（構造体の配列記法 PLAYER[2].hp が通る理由）
    Asm().assemble_lines(["ORG 0", "TBL[2]: nop"])
    # しかし labels の名前としては受け付けない
    assert not _is_allowed("[")
