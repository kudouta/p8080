"""仕様準拠検証: Intel 8080 の全命令（0x00-0xFF）。

pz80 の仕様準拠検証（命令表を一次仕様と突き合わせる独立検証）を 8080 に当てたもの。

**独立性の担保**: SPEC_ROWS は Intel 8080 Microcomputer Systems User's Manual
（1975-09）p.4-15 "Summary of Processor Instructions" の表を **1 行ずつ書き写した**
もので、YAML（被検証物）を参照していない。命令表の YAML を作ったときの生成器は
DDD/SSS・RP・CCC の規則をループで展開していたが、こちらは表の行をビット列のまま
持つ。条件コードの割り当て（JNZ が 11000010 など）も行ごとに書き写してあるので、
生成器の規則の誤りはここで食い違いとして現れる。

表の NOTES: DDD / SSS は 000 B, 001 C, 010 D, 011 E, 100 H, 101 L, 110 Memory, 111 A。
RST の AAA は番号（0〜7）。

命令長は表に無いので、各命令の説明（User's Manual 4 章）のオペランドから決める。
data（8 ビット）/ port は 2 バイト、data16 / addr は 3 バイト。

`flow`（制御の流れ）と `access`（16 ビットオペランドの向き）の期待値も、表の
Description 欄の言葉から書く（"Jump unconditional" / "Store A direct" など）。
"""

import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from spec_support import diff, load_entries, normalize_entry  # noqa: E402

# DDD / SSS（NOTES の定義）。110 はメモリ（Intel 表記では M）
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

# (ニーモニックの書式, ビット列, 命令長, flow, access)
#
# 書式の {d} / {s} は DDD / SSS のレジスタ、{a} は RST の番号。
# n は 8 ビット即値・ポート番号、nn は 16 ビット即値・アドレス。
# flow / access は Description 欄から:
#   "Jump unconditional" -> jump、"Jump on ..." -> jump-cc、
#   "Call unconditional" -> call、"Call on ..." -> call-cc、
#   "Return" -> return、"Return on ..." -> return-cc、
#   "H & L to program counter" -> jump-indirect、"Restart" -> rst、
#   "Load ... direct" -> r、"Store ... direct" -> w、"Load immediate ..." -> imm
SPEC_ROWS = [
    # --- 左の列 ----------------------------------------------------------------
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
    # --- 右の列 ----------------------------------------------------------------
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

# 表に行の無いオペコード。公式命令の別名で、8085 では別の命令になる。
# p8080 は収録しない。
UNDEFINED = {0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0xCB, 0xD9, 0xDD, 0xED, 0xFD}


def expand_row(pattern, bits):
    """表の 1 行を {オペコード: ニーモニック} に展開する。

    DDD / SSS はレジスタ、AAA は RST の番号へ置き換える。MOV M,M は表に無い
    （その位置は HLT）ので出さない。

    Args:
        pattern (str): ニーモニックの書式。例: "mov {d}, {s}"
        bits (str): 表のビット列。例: "01DDDSSS"

    Returns:
        dict: 例: {0x40: "mov b, b", 0x41: "mov b, c", ...}
    """
    out = {}
    fields = {"D": "DDD", "S": "SSS", "A": "AAA"}
    used = [k for k, f in fields.items() if f in bits]
    three_bits = ("000", "001", "010", "011", "100", "101", "110", "111")
    # 行に含まれるフィールド（DDD / SSS / AAA）の値の組み合わせを総当たりする。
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
    """表の全行を展開して {opcode: (ニーモニック, 命令長, flow, access)} を作る（YAML 非参照）。

    Returns:
        dict[int, tuple]: オペコードごとの (ニーモニック, 命令長, flow, access)。

    Raises:
        AssertionError: 2 つの行が同じオペコードを出した場合（書き写しの誤り）。
    """
    spec = {}
    for pattern, bits, length, flow, access in SPEC_ROWS:
        for code, mnemonic in expand_row(pattern, bits).items():
            assert code not in spec, (hex(code), mnemonic, spec.get(code))
            spec[code] = (mnemonic, length, flow, access)
    return spec


def sut_model():
    """SUT（i8080_opcodes.yaml）を {opcode: (ニーモニック, 命令長, flow, access)} で抽出する。

    Returns:
        dict[int, tuple]: オペコードごとの (ニーモニック, 命令長, flow, access)。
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
        """仕様と SUT のモデルを作り、ニーモニックを突き合わせた結果を用意します。"""
        cls.spec = spec_model()
        cls.sut = sut_model()
        mnemonic_spec = {op: v[0] for op, v in cls.spec.items()}
        mnemonic_sut = {op: v[0] for op, v in cls.sut.items()}
        cls.missing, cls.extra, cls.mismatch = diff(mnemonic_spec, mnemonic_sut)

    def test_spec_covers_every_slot_but_the_undefined(self):
        """仕様の書き写しそのものの検査: 表の行で 244 枠が埋まり、残りは未定義の 12 枠"""
        self.assertEqual(len(self.spec), 244)
        self.assertEqual(set(range(256)) - set(self.spec), UNDEFINED)

    def test_completeness(self):
        """I1: 仕様の全 opcode が SUT に存在する。"""
        self.assertEqual(
            self.missing, [], f"SUT に欠落: {[hex(o) for o in self.missing]}"
        )

    def test_soundness(self):
        """I2: SUT に仕様外の余剰 opcode が無い（未定義の 12 枠を収録していない）。"""
        self.assertEqual(
            self.extra, [], f"仕様に無い余剰: {[hex(o) for o in self.extra]}"
        )

    def test_mnemonic_matches(self):
        """I4: 対応 opcode の正準ニーモニックが一致する。"""
        self.assertEqual(
            self.mismatch,
            [],
            "\n".join(
                f"  0x{op:02X}  仕様='{sp}'  実際='{su}'"
                for op, sp, su in self.mismatch
            ),
        )

    def _field_mismatches(self, index):
        """仕様と SUT で index 番目の値が違う opcode を返す。

        Args:
            index (int): モデルの値の何番目を比べるか（1 = 命令長、2 = flow、3 = access）。

        Returns:
            list[str]: 違うオペコードごとの説明の行。
        """
        return [
            f"  0x{op:02X} {self.spec[op][0]!r}: 仕様={self.spec[op][index]!r} 実際={self.sut[op][index]!r}"
            for op in sorted(set(self.spec) & set(self.sut))
            if self.spec[op][index] != self.sut[op][index]
        ]

    def test_length_matches(self):
        """命令長（bytes）が一致する。"""
        bad = self._field_mismatches(1)
        self.assertEqual(bad, [], "\n".join(bad))

    def test_flow_matches(self):
        """flow（制御の流れ）が一致する。walk の分類はこれで決まる。"""
        bad = self._field_mismatches(2)
        self.assertEqual(bad, [], "\n".join(bad))

    def test_access_matches(self):
        """access（16 ビットオペランドの向き）が一致する。disasm の equ 名の選択はこれで決まる。"""
        bad = self._field_mismatches(3)
        self.assertEqual(bad, [], "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
