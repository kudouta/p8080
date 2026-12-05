import os
import tempfile
import unittest

from p8080 import asm, disasm


class TestDisasm(unittest.TestCase):
    def setUp(self):
        """アセンブラと逆アセンブラを用意します。"""
        self.asm = asm.Asm()
        self.disasm = disasm.Disasm()

    def _assemble_and_disassemble(self, source, start_addr=0):
        """ソースをアセンブルし、その結果を逆アセンブルした行のリストを返すヘルパー。

        Args:
            source (str): 8080 のアセンブリソース。
            start_addr (int): 逆アセンブルを始めるアドレス。

        Returns:
            list[dict]: `Disasm.exec()` の結果。何も組み立てなければ空のリスト。
        """
        # 1. アセンブル実行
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

        # 2. バイナリイメージ(メモリ)の構築
        # disasm.exec は 64KB のリストを要求するため
        memory = [0] * 0x10000
        max_addr = 0

        # アセンブル結果からメモリに配置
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

        # 3. 逆アセンブル実行
        # disasm.exec は images[0] を start_addr に配置するため、
        # memory全体ではなく、start_addr からのデータを切り出して渡す必要がある
        binary_chunk = memory[start_addr : start_addr + size]
        disasm_result = self.disasm.exec(start_addr, binary_chunk, size)

        return disasm_result

    def test_basic_instructions(self):
        """基本命令の逆アセンブルテスト"""
        source = """
            ORG 0x1000
            NOP
            MVI A, 0x55
            HLT
        """
        result = self._assemble_and_disassemble(source, 0x1000)

        # 結果の検証 (asm文字列が含まれているか)
        # disasm.py はオペランドを小文字(i8080.py定義)で出力し、数値は 0xXX 形式
        asm_lines = [r["asm"] for r in result if "asm" in r]

        self.assertTrue(any("NOP" in line for line in asm_lines))
        # i8080.py定義: ["mvi", "a", ",", "0x{0}"] -> "MVI a, 0x55"
        self.assertTrue(any("MVI a, 0x55" in line for line in asm_lines))
        self.assertTrue(any("HLT" in line for line in asm_lines))

    def test_jump_label(self):
        """分岐とラベル解決のテスト

        pz80 は相対ジャンプ（`JR`）で試していた。8080 の分岐は 16 ビットの絶対アドレス
        なので `JMP` で試す。
        """
        source = """
            ORG 0x5000
            JMP TARGET
            NOP
TARGET:     MVI B, 0x10
        """
        # 0x5000: JMP 0x5004, 3バイト
        # 0x5003: NOP
        # 0x5004: MVI B, 0x10

        result = self._assemble_and_disassemble(source, 0x5000)

        # JMP命令が "JMP L_5004" のように解決されているか確認
        jmp_line = next((r for r in result if "JMP" in r.get("asm", "")), None)
        self.assertIsNotNone(jmp_line)
        self.assertIn("L_5004", jmp_line["asm"])

    def test_three_byte_instruction(self):
        """3 バイト命令（16 ビット即値）のテスト

        pz80 は IX 命令（4 バイト）で試していた。8080 の最長は 3 バイト。
        """
        source = """
            ORG 0x3000
            LXI H, 0x1234
        """
        result = self._assemble_and_disassemble(source, 0x3000)

        lxi_line = next((r for r in result if "LXI" in r.get("asm", "")), None)
        self.assertIsNotNone(lxi_line)
        self.assertEqual(lxi_line["opcode"], [0x21, 0x34, 0x12])
        # i8080.py定義: ["lxi", "h", ",", "0x{1}{0}"]
        # disasm.py: replace(",", ", ") -> "LXI h, 0x1234"
        self.assertEqual(lxi_line["asm"], "LXI h, 0x1234")


if __name__ == "__main__":
    unittest.main()
