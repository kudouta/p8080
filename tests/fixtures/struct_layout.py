#!/usr/bin/env python3

"""テスト用フィクスチャ: 構造体レイアウトを Python 側で定義する例。

p8080 は `INCLUDE` や `MACRO` を実装せず、その種の生成は Python 側で書く方針を
取っている。この `Struct` はその方針に沿って **RAM レイアウトを Python で定義し、
`EQU` 行として `assemble_chunks()` に渡す**書き方の実例。

pz80 の構造体レイアウトの手法を 8080 に当てたもの。ここに置いているのは
文書内のコードは実行されず腐るためで、**テストから叩いて回帰にする**のが目的。

特にトークナイザの挙動 2 つに依存している。

* `SYMBOL.member` の `.` が識別子の一部として残ること
* `SYMBOL[2].member` の `[` `]` が区切り文字でないこと

どちらも `_tokenizer.SINGLE_CHAR_TOKENS` に含まれないことで成り立っており、
意図的な設計というより**副作用として得られている**。区切り文字を増やすときに
壊れうるので、ここで固定する。
"""

BYTE, WORD = 1, 2


class Struct:
    """構造体レイアウト。`EQU` 行の生成と Python 側からの参照を両方担う。

    メンバのサイズには `BYTE` / `WORD` のほか `Struct` 自身を書けるため、
    入れ子にできる。

    Args:
        name (str): 構造体名。生成するシンボルの接頭辞になる。
        members (list): `[(メンバ名, サイズ or Struct), ...]`。定義順に並べる。
        base (int, optional): 先頭アドレス。`None` ならオフセットのみを生成する。
        count (int): 配列の要素数。

    Attributes:
        sizeof (int): 構造体 1 個分のバイト数（入れ子を展開した合計）。
    """

    def __init__(self, name, members, base=None, count=1):
        """Struct を初期化し、メンバのオフセットと大きさを求めます。"""
        self.name = name
        self.members = members
        self.base = base
        self.count = count

        self.offsets = {}
        offset = 0
        for member, size in members:
            self.offsets[member] = offset
            offset += size.sizeof if isinstance(size, Struct) else size
        self.sizeof = offset

    def ofs(self, path):
        """メンバのオフセットを返します。

        Args:
            path (str): `"hp"` や `"pos.y"` のようなドット区切りのパス。

        Returns:
            int: 構造体先頭からのバイトオフセット。
        """
        head, _, rest = path.partition(".")
        offset = self.offsets[head]
        if rest:
            offset += dict(self.members)[head].ofs(rest)
        return offset

    def paths(self, prefix=""):
        """入れ子を展開したメンバパスを定義順に列挙します。

        Args:
            prefix (str): 再帰用の接頭辞。呼び出し側では指定しない。

        Yields:
            str: `"pos.x"` のようなパス。
        """
        for member, size in self.members:
            path = f"{prefix}.{member}" if prefix else member
            if isinstance(size, Struct):
                yield from size.paths(path)
            else:
                yield path

    def equ(self):
        """レイアウトを `EQU` 行のリストとして返します。

        生成するシンボルは 3 種類。

            NAME.sizeof         構造体 1 個分のバイト数
            NAME.<path>.ofs     先頭からのオフセット
            NAME[i].<path>      i 番目の要素のメンバの絶対アドレス

        添字なしの `NAME` / `NAME.<path>` は 0 番目の別名として併せて出す。
        要素が 1 個のときに `NAME[0]` と書かせないため。

        Returns:
            list[str]: `EQU` 行のリスト。`base` が `None` ならオフセットのみ。
        """
        lines = [f"{self.name}.sizeof: EQU {self.sizeof}"]
        for path in self.paths():
            lines.append(f"{self.name}.{path}.ofs: EQU {self.ofs(path)}")

        if self.base is None:
            return lines

        for index in range(self.count):
            addr = self.base + index * self.sizeof
            # 0 番目だけは添字なしの別名も出す
            prefixes = [f"{self.name}[{index}]"]
            if index == 0:
                prefixes.append(self.name)
            for prefix in prefixes:
                lines.append(f"{prefix}: EQU 0x{addr:04X}")
                for path in self.paths():
                    lines.append(f"{prefix}.{path}: EQU 0x{addr + self.ofs(path):04X}")
        return lines

    def data(self, values):
        """ROM 内に構造体インスタンスを配置する `DB` / `DW` 行を返します。

        Args:
            values (dict): メンバ名 -> 値。入れ子は辞書を入れ子にする。

        Returns:
            list[str]: `DB` / `DW` 行のリスト。
        """
        lines = []
        for member, size in self.members:
            value = values[member]
            if isinstance(size, Struct):
                lines += size.data(value)
            else:
                lines.append(f"    {'DB' if size == BYTE else 'DW'} {value}")
        return lines


# --- このフィクスチャで使うレイアウト -------------------------------------
#
# 「タスク制御ブロックの配列」を題材にする。値も名前もすべて自作。

POINT = Struct("POINT", [("x", WORD), ("y", WORD)])

TASK = Struct(
    "TASK",
    [
        ("pos", POINT),  # 入れ子（4 バイト）
        ("handler", WORD),  # 再開先アドレス
        ("timer", BYTE),
        ("state", BYTE),
    ],
    base=0xC000,
    count=4,
)
