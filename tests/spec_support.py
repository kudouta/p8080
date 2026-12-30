"""命令表を一次仕様と突き合わせるテストの共通部分。

SUT（被検証物。ここでは p8080 の命令表 `i8080_opcodes.yaml`）が、一次仕様（Intel の
8080 Microcomputer Systems User's Manual）と一致するかを検査する。

テストは、次の 2 つを `diff()` に渡す。

- 仕様モデル: 一次仕様だけから、YAML を見ずに作成した dict
- SUT から取り出した dict

`diff()` に渡すときは、どちらも `{opcode (int): 正準表記 (str)}` の形にする（仕様モデルが
命令長などを一緒に持つときは、正準表記だけを取り出す）。正準表記は、オペランドまで含めた
小文字の命令の文字列である（例: `'mov b, m'`）。ニーモニックは、その先頭の命令名
（`mov`）だけを指す。

SUT の YAML のエントリを正準表記に変える関数（`normalize_tokens()` と `normalize_entry()`）を
Adapter と呼ぶ。このファイルは、`diff()` と Adapter を受け持つ。

命令は、Intel のマニュアルに載っているかどうかで、2 つに分けて呼ぶ。

- 公式命令: Intel のマニュアルに載っている命令
- 非公式命令（undocumented）: マニュアルには載っていないが、実際の CPU で動く命令。
  p8080 の命令表には入れていない

検査項目には、非公開の設計書での番号（I1・I2・I4）を添えている。I1 は網羅性（仕様モデルの
命令がすべて SUT にある）、I2 は健全性（SUT の命令はすべて仕様モデルにある）、I4 は正準表記の
一致である。

I3（符号化の一致）には、別の検査を置いていない。仕様モデルは Manual のビット列から、SUT は
YAML の `code` から opcode を得て、それをキーに突き合わせる。そのため、符号化が違えば、
I1・I2・I4 のどれかで食い違いとして現れる。I5（非公式命令の印の一致）は、Z80 版の pz80 で
非公式命令のエントリに付ける印（`undoc`）を確かめる項目である。p8080 の命令表には非公式命令が
無く、印も無いので当てはまらない。

8080 の命令の表記には、括弧で囲むオペランド（Z80 の `(hl)`）、変位付きの表記（Z80 の
`(IX+d)`）、相対分岐の変位を表す `e` が無い。そのため、Adapter は Z80 版の pz80 のものより
簡単になっている。
"""

from pathlib import Path

import yaml

YAML_PATH = Path(__file__).parent.parent / "src" / "p8080" / "i8080_opcodes.yaml"


def load_entries():
    """SUT（i8080_opcodes.yaml）の全エントリを読み込む。

    Returns:
        list[dict]: YAML の全エントリ。1 エントリが 1 命令で、`code`（opcode のバイト列）、
            `asm`（命令の表記をトークンに分けた列）、`bytes`（命令長）などを持つ。
    """
    with open(YAML_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f)


def normalize_tokens(tokens):
    """YAML の `asm`（命令の表記のトークン列）を正準表記の文字列にする（Adapter）。

    例: ['mov','b',',','m'] -> 'mov b, m'
        ['lxi','h',',','nn'] -> 'lxi h, nn'
    カンマの後の空白の違いをそろえ、文字列として比較できるようにする。

    Args:
        tokens (list): トークン列。

    Returns:
        str: 正準表記の文字列。
    """
    s = ""
    for t in tokens:
        if t == ",":
            s += ", "
        else:
            if s and not s.endswith(" "):
                s += " "
            s += t
    return s


def normalize_entry(entry):
    """1 エントリを正準表記にする（Adapter）。プレースホルダーを記号に置き換える。

        0x{1}{0} -> nn（16 ビットの即値かアドレス。Intel の data16 / addr）
        0x{0}    -> n （8 ビットの即値かポート番号。Intel の data / port）

    Args:
        entry (dict): 命令表の 1 エントリ。
            例: {"code": [0x3E], "bytes": 2, "asm": ["mvi", "a", ",", "0x{0}"]}

    Returns:
        str: 例: 'mvi a, n'
    """
    toks = []
    for t in entry["asm"]:
        if t == "0x{1}{0}":
            toks.append("nn")
        elif t == "0x{0}":
            toks.append("n")
        else:
            toks.append(t)
    return normalize_tokens(toks)


def diff(spec, sut):
    """仕様モデルと SUT を突き合わせる（どちらも {opcode (int): 正準表記 (str)}）。

    Args:
        spec (dict[int, str]): 仕様モデル。
        sut (dict[int, str]): SUT（YAML）から取り出した dict。

    Returns:
        tuple[list, list, list]: (missing, extra, mismatch)。
            missing  : 仕様モデルにあり、SUT に無い opcode のリスト（I1 網羅性）
            extra    : SUT にあり、仕様モデルに無い opcode のリスト（I2 健全性）
            mismatch : 両方にあるが正準表記が違うもののリスト。各要素は
                       (opcode, 仕様モデルの正準表記, SUT の正準表記)（I4 正準表記の一致）
    """
    missing = sorted(set(spec) - set(sut))
    extra = sorted(set(sut) - set(spec))
    mismatch = sorted(
        (op, spec[op], sut[op]) for op in set(spec) & set(sut) if spec[op] != sut[op]
    )
    return missing, extra, mismatch
