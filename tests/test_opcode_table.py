"""
命令表（i8080_opcodes.yaml）の全エントリからバイト列を作り、p8080 の逆アセンブラで
逆アセンブルできるか検証する。バイト列は、エントリの `code`（opcode）の後ろに、`asm` の
プレースホルダーに入れるテスト値を足して作り、`op2asm()` に渡す。

8080 の命令は最長 3 バイトで、プレースホルダーは 8 ビットの `0x{0}` と 16 ビットの
`0x{1}{0}` の 2 つだけである。
"""

import unittest
from pathlib import Path

import yaml

from p8080.disasm import Disasm
from p8080.i8080 import I8080

YAML_PATH = Path(__file__).parent.parent / "src" / "p8080" / "i8080_opcodes.yaml"

TEST_BYTE = 0x42  # {0} に入れるテスト値
TEST_WORD = 0x1234  # {1}{0} に入れるテスト値（下位バイト 0x34、上位バイト 0x12）

# 命令表に入れない 8080 の非公式命令の opcode。
# 8080 では公式命令と同じ動作をするだけで、8085 では同じ opcode が別の命令になる。
UNDOCUMENTED = (0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0xCB, 0xD9, 0xDD, 0xED, 0xFD)


def build_test_bytes(entry):
    """YAML のエントリから、テスト用のバイト列を作る。

    Args:
        entry (dict): YAML の 1 エントリ。
            例: {"code": [0x21], "bytes": 3, "asm": ["lxi", "h", ",", "0x{1}{0}"], ...}

    Returns:
        list[int]: opcode の後ろに、プレースホルダーのビット数に合わせて `TEST_BYTE`
            （8 ビット）か `TEST_WORD`（16 ビット）を足したもの。例: [0x21, 0x34, 0x12]
    """
    code = list(entry["code"])
    asm_str = " ".join(str(t) for t in entry["asm"])

    if "0x{1}{0}" in asm_str:
        return code + [TEST_WORD & 0xFF, (TEST_WORD >> 8) & 0xFF]

    if "0x{0}" in asm_str:
        return code + [TEST_BYTE]

    return code


class TestOpcodeTableDisasm(unittest.TestCase):
    """i8080_opcodes.yaml の全エントリについて、逆アセンブルできること、ニーモニックが
    エントリの `asm` と一致すること、再アセンブルすると元のバイト列に戻ることを検証する。
    """

    @classmethod
    def setUpClass(cls):
        """YAML を読み、`code` を持つエントリと逆アセンブラを用意する。"""
        with open(YAML_PATH, encoding="utf-8") as f:
            cls.entries = yaml.safe_load(f)
        cls.disasm = Disasm()
        cls.valid = [e for e in cls.entries if e.get("code")]

    def test_generated_table_matches_the_yaml(self):
        """YAML から生成した `i8080.py` の表（`_codetbl`）が、YAML と一致する。

        YAML を直したあと `tools/generate_codetbl.py` を実行し忘れると、このテストが失敗する。
        """
        self.assertEqual(I8080().codetbl, self.entries)

    def test_all_entries_recognized(self):
        """全エントリで op2asm() が None 以外を返す（命令として認識される）。"""
        failures = []

        for entry in self.valid:
            test_bytes = build_test_bytes(entry)
            result = self.disasm.op2asm(0, test_bytes)

            if result is None:
                failures.append(
                    f"  {' '.join(str(t) for t in entry['asm'])}"
                    f"  code={entry['code']}"
                    f"  bytes={[hex(b) for b in test_bytes]}"
                )

        if failures:
            self.fail(
                f"{len(failures)} エントリが逆アセンブルに失敗:\n"
                + "\n".join(failures[:20])
                + ("\n  ..." if len(failures) > 20 else "")
            )

    def test_all_entries_mnemonic_matches(self):
        """全エントリのニーモニック（asm の先頭のトークン）が YAML と一致する。"""
        failures = []

        for entry in self.valid:
            test_bytes = build_test_bytes(entry)
            result = self.disasm.op2asm(0, test_bytes)

            if result is None:
                continue  # test_all_entries_recognized で検出している

            expected = entry["asm"][0].upper()
            actual = result.split()[0].upper()

            if expected != actual:
                failures.append(
                    f"  {' '.join(str(t) for t in entry['asm'])}"
                    f"  期待={expected}  実際={actual}"
                )

        if failures:
            self.fail(
                f"{len(failures)} エントリでニーモニック不一致:\n"
                + "\n".join(failures[:20])
                + ("\n  ..." if len(failures) > 20 else "")
            )

    def test_all_entries_round_trip_to_the_same_bytes(self):
        """全エントリを、逆アセンブルして再アセンブルすると、元のバイト列に戻る。

        **手で選んだ例では足りない**。Z80 版の pz80 では、`ld (nn), hl` に命令表で 2 つの
        符号化（`0x22` と `ED 63`）があった。アセンブラは、命令の表記から符号化を引く
        索引（表記がキーで、符号化が値）を使う。その索引では後から登録した ED 側が
        選ばれていたため、逆アセンブルした結果を再アセンブルすると 1 バイト長くなっていた。
        この不具合は、この向き（バイト列 → 文字列 → バイト列）でなければ検出できない。

        8080 の命令表には、1 つの命令に 2 つの符号化があるものは無い。それでも、
        再アセンブルすると元と違うバイト列になる誤り（索引の取り違えや、オペランドの
        バイト順の誤りなど）を検出するために、全エントリで確かめる。

        逆アセンブラは、飛び先にラベル `L_xxxx` を付ける。飛び先が与えたバイト列の
        範囲外にあると、そのラベルを定義する行が無いので、`EQU` 疑似命令の定義が
        自動で付く。そのため、3 バイトのバイト列の外を指す `JMP` でも再アセンブルできる。
        """
        from p8080 import to_bytes
        from p8080.asm import Asm
        from p8080.disasm import disassemble

        failures = []
        for entry in self.valid:
            data = bytes(build_test_bytes(entry))
            lines = disassemble(data)
            try:
                got = to_bytes(Asm().assemble_lines(lines))
            except Exception as e:  # noqa: BLE001 — 失敗理由をまとめて報告する
                failures.append(f"  {data.hex(' ')}  組み直せない: {e}")
                continue
            if got != data:
                body = [ln.strip() for ln in lines if not ln.startswith("org")]
                failures.append(f"  {data.hex(' ')}  -> {body} -> {got.hex(' ')}")

        if failures:
            self.fail(
                f"{len(failures)} / {len(self.valid)} エントリで往復が一致しない:\n"
                + "\n".join(failures[:20])
                + ("\n  ..." if len(failures) > 20 else "")
            )

    def test_undocumented_opcodes_are_data(self):
        """命令表に無い 12 個の opcode（非公式命令）は、命令としてではなく `db` 疑似命令として出力される。"""
        from p8080.disasm import disassemble

        for code in UNDOCUMENTED:
            with self.subTest(code=f"0x{code:02X}"):
                lines = [
                    s.strip()
                    for s in disassemble(bytes([code]))
                    if s.startswith("    ")
                ]
                self.assertEqual(lines, [f"db 0x{code:02X} ; Invalid Opcode"])


if __name__ == "__main__":
    unittest.main()
