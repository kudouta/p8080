import os
import tempfile
import unittest

from p8080 import asm, disasm


class TestDisasm(unittest.TestCase):
    def setUp(self):
        """アセンブラと逆アセンブラを用意する。"""
        self.asm = asm.Asm()
        self.disasm = disasm.Disasm()

    def _assemble_and_disassemble(self, source, start_addr=0):
        """アセンブリソースをアセンブルし、そのバイト列を逆アセンブルした結果を返すヘルパー。

        Args:
            source (str): 8080 のアセンブリソース。一時ファイルに書いて `Asm.exec()` に渡す。
            start_addr (int): 逆アセンブルを始めるアドレス。

        Returns:
            list[dict]: `Disasm.exec()` の戻り値。アセンブル結果が空なら空のリスト。
        """
        # 1. アセンブルする
        with tempfile.NamedTemporaryFile(
            mode="w+", delete=False, encoding="utf-8", suffix=".asm"
        ) as tmp:
            tmp.write(source)
            tmp_path = tmp.name

        try:
            asm_result = self.asm.exec(tmp_path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        # 2. メモリのイメージを作る
        # アセンブル結果のアドレスに合わせて置くため、64 KB のリストを用意する
        memory = [0] * 0x10000
        max_addr = 0

        # アセンブル結果をメモリに置く
        for line in asm_result:
            if "opcode" in line and line["opcode"]:
                addr = line["base"] + line["offset"]
                code = line["opcode"]
                for i, byte in enumerate(code):
                    if addr + i < 0x10000:
                        memory[addr + i] = byte

                current_end = addr + len(code)
                if current_end > max_addr:
                    max_addr = current_end

        if max_addr == 0:
            return []

        size = max_addr - start_addr

        # 3. 逆アセンブルする
        # `Disasm.exec()` は渡したデータを start_addr から置くため、
        # メモリ全体ではなく、start_addr からのデータを切り出して渡す
        binary_chunk = memory[start_addr : start_addr + size]
        disasm_result = self.disasm.exec(start_addr, binary_chunk, size)

        return disasm_result

    def test_basic_instructions(self):
        """NOP・MVI A, 0x55・HLT を逆アセンブルできる。"""
        source = """
            ORG 0x1000
            NOP
            MVI A, 0x55
            HLT
        """
        result = self._assemble_and_disassemble(source, 0x1000)

        # 結果を確かめる（逆アセンブルした文字列に含まれているか）
        # 逆アセンブラは、命令表の定義どおりオペランドを小文字で出力し、数値は 0xXX の形で書く
        asm_lines = [r["asm"] for r in result if "asm" in r]

        self.assertTrue(any("NOP" in line for line in asm_lines))
        # 命令表の定義: ["mvi", "a", ",", "0x{0}"] -> "MVI a, 0x55"
        self.assertTrue(any("MVI a, 0x55" in line for line in asm_lines))
        self.assertTrue(any("HLT" in line for line in asm_lines))

    def test_jump_label(self):
        """ジャンプの飛び先がラベル（L_xxxx）で表される。

        8080 のジャンプは 16 ビットの絶対アドレスをオペランドに取るので、`JMP` で試す
        （Z80 版の pz80 は相対ジャンプの `JR` で試している）。
        """
        source = """
            ORG 0x5000
            JMP TARGET
            NOP
TARGET:     MVI B, 0x10
        """
        # 0x5000: JMP 0x5004、3 バイト
        # 0x5003: NOP
        # 0x5004: MVI B, 0x10

        result = self._assemble_and_disassemble(source, 0x5000)

        # JMP の飛び先が "JMP L_5004" のようにラベルで表されているか確かめる
        jmp_line = next((r for r in result if "JMP" in r.get("asm", "")), None)
        self.assertIsNotNone(jmp_line)
        self.assertIn("L_5004", jmp_line["asm"])

    def test_three_byte_instruction(self):
        """16 ビットの即値を持つ 3 バイトの命令を逆アセンブルできる。

        8080 の命令は最長 3 バイト（Z80 版の pz80 は 4 バイトの IX の命令で試している）。
        """
        source = """
            ORG 0x3000
            LXI H, 0x1234
        """
        result = self._assemble_and_disassemble(source, 0x3000)

        lxi_line = next((r for r in result if "LXI" in r.get("asm", "")), None)
        self.assertIsNotNone(lxi_line)
        self.assertEqual(lxi_line["opcode"], [0x21, 0x34, 0x12])
        # 命令表の定義: ["lxi", "h", ",", "0x{1}{0}"]
        # 逆アセンブラがカンマの後に空白を入れる -> "LXI h, 0x1234"
        self.assertEqual(lxi_line["asm"], "LXI h, 0x1234")


if __name__ == "__main__":
    unittest.main()
