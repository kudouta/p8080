"""
i8080_opcodes.yaml に基づいて p8080 逆アセンブラを系統的に検証するテスト。
外部ツール不要。YAML の code フィールドのバイト列が op2asm() で正しく逆アセンブルできることを確認する。

pz80 の test_opcode_table.py を移植したもの。8080 の命令は最長 3 バイトで、
DDCB/FDCB（`ext`）や数値 2 つの命令（`0x{1}`）が無いので、テスト用バイト列の
組み立てはその 2 つを除いた。
"""

import unittest
from pathlib import Path

import yaml

from p8080.disasm import Disasm
from p8080.i8080 import I8080

YAML_PATH = Path(__file__).parent.parent / "src" / "p8080" / "i8080_opcodes.yaml"

TEST_BYTE = 0x42  # {0} に代入するテスト値
TEST_WORD = 0x1234  # {1}{0} に代入するテスト値（low=0x34, high=0x12）

# 表に載せない 8080 の未定義オペコード。
# 公式命令の別名にすぎず、8085 では同じ枠が別の命令になる。
UNDEFINED = (0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0xCB, 0xD9, 0xDD, 0xED, 0xFD)


def build_test_bytes(entry):
    """YAML エントリからテスト用バイト列を構築する。

    Args:
        entry (dict): YAML の 1 エントリ。
            例: {"code": [0x21], "bytes": 3, "asm": ["lxi", "h", ",", "0x{1}{0}"], ...}

    Returns:
        list[int]: 例: [0x21, 0x34, 0x12]
    """
    code = list(entry["code"])
    asm_str = " ".join(str(t) for t in entry["asm"])

    if "0x{1}{0}" in asm_str:
        return code + [TEST_WORD & 0xFF, (TEST_WORD >> 8) & 0xFF]

    if "0x{0}" in asm_str:
        return code + [TEST_BYTE]

    return code


class TestOpcodeTableDisasm(unittest.TestCase):
    """i8080_opcodes.yaml の全エントリが正しく逆アセンブルできることを検証する"""

    @classmethod
    def setUpClass(cls):
        """命令表の YAML を読み、`code` のあるエントリと逆アセンブラを用意します。"""
        with open(YAML_PATH, encoding="utf-8") as f:
            cls.entries = yaml.safe_load(f)
        cls.disasm = Disasm()
        cls.valid = [e for e in cls.entries if e.get("code")]

    def test_generated_table_matches_the_yaml(self):
        """`i8080.py` の `_codetbl` が YAML と一致する。

        YAML を直したあと `tools/generate_codetbl.py` を回し忘れると、ここで落ちる。
        """
        self.assertEqual(I8080().codetbl, self.entries)

    def test_all_entries_recognized(self):
        """全エントリが op2asm() で None 以外を返す（命令として認識される）"""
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
        """全エントリのニーモニック（先頭トークン）が YAML と一致する"""
        failures = []

        for entry in self.valid:
            test_bytes = build_test_bytes(entry)
            result = self.disasm.op2asm(0, test_bytes)

            if result is None:
                continue  # test_all_entries_recognized で捕捉済み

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
        """全エントリが 逆アセンブル → 再アセンブル でバイト単位に戻る。

        **手で選んだ例では足りない**。pz80 では `ld (nn), hl` が表に 2 つの符号化
        （`0x22` と `ED 63`）を持ち、アセンブラの索引が後勝ちで ED 側を選んで
        いたため、逆アセンブル結果を組み直すと 1 バイト伸びていた。この向き
        （バイト → 文字列 → バイト）でしか見えない。8080 の表に冗長な符号化は
        無いが、同じ種類の誤りを見張るために全件で回す。

        行の無いアドレスを指す `L_xxxx` 参照には `EQU` が自動で付くので（3 バイトの
        イメージから `JMP` の飛び先が外へ出ても）組み直せる。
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

    def test_undefined_opcodes_are_data(self):
        """表に無い 12 バイトは命令にならず、`db` として出る。"""
        from p8080.disasm import disassemble

        for code in UNDEFINED:
            with self.subTest(code=f"0x{code:02X}"):
                lines = [
                    s.strip()
                    for s in disassemble(bytes([code]))
                    if s.startswith("    ")
                ]
                self.assertEqual(lines, [f"db 0x{code:02X} ; Invalid Opcode"])


if __name__ == "__main__":
    unittest.main()
