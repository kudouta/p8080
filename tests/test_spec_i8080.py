"""命令表を一次仕様と突き合わせる: Intel 8080 の全 opcode（0x00〜0xFF）。

SUT（p8080 の命令表）と仕様モデルの定義は、`spec_support.py` の冒頭にある。

**独立性について**: SPEC_ROWS は Intel 8080 Microcomputer Systems User's Manual
（1975-09、以下 Manual）p.4-15 "Summary of Processor Instructions" の表（以下 Manual の
表）を **1 行ずつ書き写した** もので、YAML を見ずに、一次仕様だけから作成している。
命令表の YAML は、作ったときにスクリプトで生成した。そのスクリプトは、レジスタや
条件のビットの割り当てをループで展開していた。SPEC_ROWS は、Manual の表の行を
ビット列のまま持つ。条件の割り当て（JNZ が 11000010 など）も行ごとに書き写してあるので、
生成したときの割り当てに誤りがあれば、このテストの比較で食い違いとして現れる。

Manual の表の NOTES: DDD / SSS は 000 B, 001 C, 010 D, 011 E, 100 H, 101 L,
110 Memory, 111 A。110 の M は、HL が指すメモリを表すオペランド。RST の AAA は
番号（0〜7）。

命令長は Manual の表に無いので、各命令の説明（Manual 4 章）のオペランドから決める。
data（8 ビット）か port を持つ命令は 2 バイト、data16 か addr を持つ命令は 3 バイト。

`flow`（制御の流れ）と `access`（16 ビットオペランドの扱い。読み・書き・即値）の期待値も、
Manual の表の Description 欄（説明欄）の言葉から書く（"Jump unconditional" /
"Store A direct" など）。
"""

import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from spec_support import diff, load_entries, normalize_entry  # noqa: E402

# DDD / SSS（NOTES の定義）。110 は M（HL が指すメモリ）
REGISTER_BITS = {
    "000": "b",
    "001": "c",
    "010": "d",
    "011": "e",
    "100": "h",
    "101": "l",
    "110": "m",
    "111": "a",
}

# (正準表記の書式, ビット列, 命令長, flow, access)
#
# 書式の {d} / {s} は DDD / SSS のレジスタ名または m、{a} は RST の番号。
# n は 8 ビット即値・ポート番号、nn は 16 ビット即値・アドレス。
# flow / access は Description 欄から:
#   "Jump unconditional" -> jump、"Jump on ..." -> jump-cc、
#   "Call unconditional" -> call、"Call on ..." -> call-cc、
#   "Return" -> return、"Return on ..." -> return-cc、
#   "H & L to program counter" -> jump-indirect、"Restart" -> rst、
#   "Load ... direct" -> r、"Store ... direct" -> w、"Load immediate ..." -> imm
SPEC_ROWS = [
    # --- Manual の表の左半分（表は左右 2 段に組んである） -----------------------------
    ("mov {d}, {s}", "01DDDSSS", 1, None, None),  # MOV r1,r2 / MOV M,r / MOV r,M
    ("hlt", "01110110", 1, None, None),
    ("mvi {d}, n", "00DDD110", 2, None, None),  # MVI r / MVI M
    ("inr {d}", "00DDD100", 1, None, None),  # INR r / INR M
    ("dcr {d}", "00DDD101", 1, None, None),  # DCR r / DCR M
    ("add {s}", "10000SSS", 1, None, None),
    ("adc {s}", "10001SSS", 1, None, None),
    ("sub {s}", "10010SSS", 1, None, None),
    ("sbb {s}", "10011SSS", 1, None, None),
    ("ana {s}", "10100SSS", 1, None, None),
    ("xra {s}", "10101SSS", 1, None, None),
    ("ora {s}", "10110SSS", 1, None, None),
    ("cmp {s}", "10111SSS", 1, None, None),
    ("adi n", "11000110", 2, None, None),
    ("aci n", "11001110", 2, None, None),
    ("sui n", "11010110", 2, None, None),
    ("sbi n", "11011110", 2, None, None),
    ("ani n", "11100110", 2, None, None),
    ("xri n", "11101110", 2, None, None),
    ("ori n", "11110110", 2, None, None),
    ("cpi n", "11111110", 2, None, None),
    ("rlc", "00000111", 1, None, None),
    ("rrc", "00001111", 1, None, None),
    ("ral", "00010111", 1, None, None),
    ("rar", "00011111", 1, None, None),
    ("jmp nn", "11000011", 3, "jump", None),
    ("jc nn", "11011010", 3, "jump-cc", None),
    ("jnc nn", "11010010", 3, "jump-cc", None),
    ("jz nn", "11001010", 3, "jump-cc", None),
    ("jnz nn", "11000010", 3, "jump-cc", None),
    ("jp nn", "11110010", 3, "jump-cc", None),
    ("jm nn", "11111010", 3, "jump-cc", None),
    ("jpe nn", "11101010", 3, "jump-cc", None),
    ("jpo nn", "11100010", 3, "jump-cc", None),
    ("call nn", "11001101", 3, "call", None),
    ("cc nn", "11011100", 3, "call-cc", None),
    ("cnc nn", "11010100", 3, "call-cc", None),
    ("cz nn", "11001100", 3, "call-cc", None),
    ("cnz nn", "11000100", 3, "call-cc", None),
    ("cp nn", "11110100", 3, "call-cc", None),
    ("cm nn", "11111100", 3, "call-cc", None),
    ("cpe nn", "11101100", 3, "call-cc", None),
    ("cpo nn", "11100100", 3, "call-cc", None),
    ("ret", "11001001", 1, "return", None),
    ("rc", "11011000", 1, "return-cc", None),
    ("rnc", "11010000", 1, "return-cc", None),
    # --- Manual の表の右半分 ----------------------------------------------------------
    ("rz", "11001000", 1, "return-cc", None),
    ("rnz", "11000000", 1, "return-cc", None),
    ("rp", "11110000", 1, "return-cc", None),
    ("rm", "11111000", 1, "return-cc", None),
    ("rpe", "11101000", 1, "return-cc", None),
    ("rpo", "11100000", 1, "return-cc", None),
    ("rst {a}", "11AAA111", 1, "rst", None),
    ("in n", "11011011", 2, None, None),
    ("out n", "11010011", 2, None, None),
    ("lxi b, nn", "00000001", 3, None, "imm"),
    ("lxi d, nn", "00010001", 3, None, "imm"),
    ("lxi h, nn", "00100001", 3, None, "imm"),
    ("lxi sp, nn", "00110001", 3, None, "imm"),
    ("push b", "11000101", 1, None, None),
    ("push d", "11010101", 1, None, None),
    ("push h", "11100101", 1, None, None),
    ("push psw", "11110101", 1, None, None),
    ("pop b", "11000001", 1, None, None),
    ("pop d", "11010001", 1, None, None),
    ("pop h", "11100001", 1, None, None),
    ("pop psw", "11110001", 1, None, None),
    ("sta nn", "00110010", 3, None, "w"),
    ("lda nn", "00111010", 3, None, "r"),
    ("xchg", "11101011", 1, None, None),
    ("xthl", "11100011", 1, None, None),
    ("sphl", "11111001", 1, None, None),
    ("pchl", "11101001", 1, "jump-indirect", None),
    ("dad b", "00001001", 1, None, None),
    ("dad d", "00011001", 1, None, None),
    ("dad h", "00101001", 1, None, None),
    ("dad sp", "00111001", 1, None, None),
    ("stax b", "00000010", 1, None, None),
    ("stax d", "00010010", 1, None, None),
    ("ldax b", "00001010", 1, None, None),
    ("ldax d", "00011010", 1, None, None),
    ("inx b", "00000011", 1, None, None),
    ("inx d", "00010011", 1, None, None),
    ("inx h", "00100011", 1, None, None),
    ("inx sp", "00110011", 1, None, None),
    ("dcx b", "00001011", 1, None, None),
    ("dcx d", "00011011", 1, None, None),
    ("dcx h", "00101011", 1, None, None),
    ("dcx sp", "00111011", 1, None, None),
    ("cma", "00101111", 1, None, None),
    ("stc", "00110111", 1, None, None),
    ("cmc", "00111111", 1, None, None),
    ("daa", "00100111", 1, None, None),
    ("shld nn", "00100010", 3, None, "w"),
    ("lhld nn", "00101010", 3, None, "r"),
    ("ei", "11111011", 1, None, None),
    ("di", "11110011", 1, None, None),
    ("nop", "00000000", 1, None, None),
]

# Manual の表に行の無い opcode。8080 では対応する公式命令と同じ動作をする非公式命令で、
# 8085 では同じ opcode が別の命令として解釈される。p8080 の命令表には入れていない。
UNDOCUMENTED = {0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0xCB, 0xD9, 0xDD, 0xED, 0xFD}


def expand_row(pattern, bits):
    """Manual の表の 1 行を {opcode: 正準表記} に展開する。

    DDD / SSS はレジスタ名または M へ、AAA は RST の番号へ置き換える。MOV M,M は
    Manual の表に無い（その opcode は HLT）ので出さない。

    Args:
        pattern (str): 正準表記の書式。例: "mov {d}, {s}"
        bits (str): Manual の表のビット列。例: "01DDDSSS"

    Returns:
        dict: 例: {0x40: "mov b, b", 0x41: "mov b, c", ...}
    """
    out = {}
    fields = {"D": "DDD", "S": "SSS", "A": "AAA"}
    used = [k for k, f in fields.items() if f in bits]
    three_bits = ("000", "001", "010", "011", "100", "101", "110", "111")
    # 行に含まれるフィールド（DDD / SSS / AAA）の値の、すべての組み合わせを列挙する。
    # 例: "01DDDSSS" なら DDD と SSS の 8 × 8 = 64 通り。
    for choice in itertools.product(three_bits, repeat=len(used)):
        values = dict(zip(used, choice, strict=True))
        b = bits
        for key, v in values.items():
            b = b.replace(fields[key], v)
        code = int(b, 2)
        names = {
            "d": REGISTER_BITS.get(values.get("D")),
            "s": REGISTER_BITS.get(values.get("S")),
            "a": str(int(values["A"], 2)) if "A" in values else None,
        }
        if names["d"] == "m" and names["s"] == "m":
            continue  # MOV M,M は無い（01110110 は HLT）
        out[code] = pattern.format(**names)
    return out


def spec_model():
    """Manual の表の全行を展開して、仕様モデル {opcode: (正準表記, 命令長, flow, access)} を作る。

    YAML は見ない。`diff()` には、このうち正準表記だけを取り出した dict を渡す。

    Returns:
        dict[int, tuple]: opcode ごとの (正準表記, 命令長, flow, access)。

    Raises:
        AssertionError: 2 つの行が同じ opcode を出した場合（書き写しの誤り）。
    """
    spec = {}
    for pattern, bits, length, flow, access in SPEC_ROWS:
        for code, mnemonic in expand_row(pattern, bits).items():
            assert code not in spec, (hex(code), mnemonic, spec.get(code))
            spec[code] = (mnemonic, length, flow, access)
    return spec


def sut_model():
    """SUT（i8080_opcodes.yaml）から {opcode: (正準表記, 命令長, flow, access)} を取り出す。

    Returns:
        dict[int, tuple]: opcode ごとの (正準表記, 命令長, flow, access)。
    """
    sut = {}
    for e in load_entries():
        sut[e["code"][0]] = (
            normalize_entry(e),
            e["bytes"],
            e.get("flow"),
            e.get("access"),
        )
    return sut


class TestSpecI8080(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """仕様モデルと SUT の dict を作り、正準表記を `diff()` で突き合わせた結果
        （missing・extra・mismatch の 3 つのリスト）を用意します。"""
        cls.spec = spec_model()
        cls.sut = sut_model()
        mnemonic_spec = {op: v[0] for op, v in cls.spec.items()}
        mnemonic_sut = {op: v[0] for op, v in cls.sut.items()}
        cls.missing, cls.extra, cls.mismatch = diff(mnemonic_spec, mnemonic_sut)

    def test_spec_covers_every_opcode_but_the_undocumented(self):
        """仕様モデルそのものの検査: 仕様モデルには 244 個の opcode が入り、残る 12 個は
        非公式命令で、仕様モデルには入らない。"""
        self.assertEqual(len(self.spec), 244)
        self.assertEqual(set(range(256)) - set(self.spec), UNDOCUMENTED)

    def test_completeness(self):
        """I1 網羅性: 仕様モデルの opcode がすべて SUT にある。"""
        self.assertEqual(
            self.missing, [], f"SUT に欠落: {[hex(o) for o in self.missing]}"
        )

    def test_soundness(self):
        """I2 健全性: SUT の opcode はすべて仕様モデルにある（非公式命令の 12 個を入れていない）。"""
        self.assertEqual(
            self.extra, [], f"仕様モデルに無い余剰: {[hex(o) for o in self.extra]}"
        )

    def test_mnemonic_matches(self):
        """I4 正準表記の一致: 両方にある opcode の正準表記が一致する。"""
        self.assertEqual(
            self.mismatch,
            [],
            "\n".join(
                f"  0x{op:02X}  仕様モデル='{sp}'  SUT='{su}'"
                for op, sp, su in self.mismatch
            ),
        )

    def _field_mismatches(self, index):
        """仕様モデルと SUT で、tuple の index 番目の値が違う opcode を返す。

        Args:
            index (int): tuple の何番目を比べるか（0 始まり。0 = 正準表記、1 = 命令長、
                2 = flow、3 = access）。

        Returns:
            list[str]: 違う opcode ごとの説明の行。
        """
        return [
            f"  0x{op:02X} {self.spec[op][0]!r}: 仕様モデル={self.spec[op][index]!r} SUT={self.sut[op][index]!r}"
            for op in sorted(set(self.spec) & set(self.sut))
            if self.spec[op][index] != self.sut[op][index]
        ]

    def test_length_matches(self):
        """命令長（YAML の `bytes`）が一致する。"""
        bad = self._field_mismatches(1)
        self.assertEqual(bad, [], "\n".join(bad))

    def test_flow_matches(self):
        """flow（制御の流れ）が一致する。

        逆アセンブラが入口から命令をたどってコードとデータを分ける処理（walk）は、
        この値で、次にどの命令へ進むかを決める。
        """
        bad = self._field_mismatches(2)
        self.assertEqual(bad, [], "\n".join(bad))

    def test_access_matches(self):
        """access（16 ビットオペランドの扱い。読み・書き・即値）が一致する。

        逆アセンブラがアドレスに名前を付けるとき（`equ_names`）は、この値で、読み・書き・
        即値のどの名前を使うかを決める。
        """
        bad = self._field_mismatches(3)
        self.assertEqual(bad, [], "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
