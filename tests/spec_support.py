"""仕様準拠検証の共通ヘルパ（汎用チェッカー ＋ Adapter 正規化）。

pz80 の tests/spec_support.py（独立検証のうち「汎用・再利用可能」な層）を
移植したもの。各テストは、一次仕様から **独立に著述** した spec(dict) と、
SUT から抽出した sut(dict)（どちらも {opcode:int -> 正準ニーモニック:str}）を diff() に
渡すだけでよい。CPU/プロジェクト固有なのは「spec の内容」と「SUT 抽出（Adapter）」のみ。

8080 には括弧を使うアドレス指定・変位（`(ix+d)`）・相対分岐（`e`）が無いので、
正規化はその分だけ簡単になっている。
"""

from pathlib import Path

import yaml

YAML_PATH = Path(__file__).parent.parent / "src" / "p8080" / "i8080_opcodes.yaml"


def load_entries():
    """被検証物（i8080_opcodes.yaml）の全エントリを読み込む。

    Returns:
        list[dict]: YAML の全エントリ（命令ごとの `code` / `asm` / `bytes` など）。
    """
    with open(YAML_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f)


def normalize_tokens(tokens):
    """p8080 の asm トークン列を慣用アセンブリ文字列へ正規化する（Adapter）。

    例: ['mov','b',',','m'] -> 'mov b, m'
        ['lxi','h',',','nn'] -> 'lxi h, nn'
    表層構文（カンマ後の空白）を吸収し、意味的な比較を可能にする。

    Args:
        tokens (list): トークン列。

    Returns:
        str: 正規化した文字列。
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
    """エントリ単位の正規化（Adapter）。プレースホルダを記号へ写す。

        0x{1}{0} -> nn（16bit 即値/アドレス。Intel の data16 / addr）
        0x{0}    -> n （8bit 即値/ポート番号。Intel の data / port）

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
    """spec と sut を突き合わせる（どちらも {opcode:int -> mnemonic:str}）。

    Args:
        spec (dict[int, str]): 仕様から作ったオペコードとニーモニックの対応。
        sut (dict[int, str]): 被検証物から作った同じ形の対応。

    Returns:
        tuple[list, list, list]: (missing, extra, mismatch)。
            missing  : 仕様にあり SUT に無い opcode のリスト（I1 網羅性）
            extra    : SUT にあり仕様に無い opcode のリスト（I2 健全性）
            mismatch : 両方に在るが表記が違う (op, spec, sut) のリスト（I4 表記）
    """
    missing = sorted(set(spec) - set(sut))
    extra = sorted(set(sut) - set(spec))
    mismatch = sorted(
        (op, spec[op], sut[op]) for op in set(spec) & set(sut) if spec[op] != sut[op]
    )
    return missing, extra, mismatch
