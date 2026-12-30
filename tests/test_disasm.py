from unittest.mock import patch

import pytest

from p8080.disasm import Disasm, disassemble


@pytest.fixture
def disasm_exec(disassembler):
    """逆アセンブル実行を簡略化するヘルパーフィクスチャ

    Args:
        disassembler (Disasm): conftest の `disassembler` フィクスチャ。

    Returns:
        callable: `_exec(binary, start_addr=0x0000)`。`Disasm.exec()` の結果を返す。
    """

    def _exec(binary, start_addr=0x0000):
        """binary を start_addr に置いて逆アセンブルします。

        Args:
            binary (list[int] | bytes): 逆アセンブルするバイト列。
            start_addr (int): 先頭のアドレス。

        Returns:
            list[dict]: `Disasm.exec()` の結果。
        """
        return disassembler.exec(start_addr, binary, len(binary))

    return _exec


def test_disasm_nop(disasm_exec):
    """1 バイトの NOP を逆アセンブルできる。"""
    result = disasm_exec([0x00])

    # result[0] は ORG
    assert result[1]["opcode"] == [0x00]
    assert "nop" in result[1]["asm"].lower()


def test_disasm_mvi_b_n(disasm_exec):
    """8 ビットの即値を持つ 2 バイトの命令を逆アセンブルできる。"""
    result = disasm_exec([0x06, 0x10])

    assert result[1]["opcode"] == [0x06, 0x10]
    assert "mvi b, 0x10" == result[1]["asm"].lower()


def test_disasm_lxi_b_nn(disasm_exec):
    """16 ビットの即値を持つ 3 バイトの命令を逆アセンブルできる。"""
    result = disasm_exec([0x01, 0x34, 0x12])

    assert result[1]["opcode"] == [0x01, 0x34, 0x12]
    assert "lxi b, 0x1234" == result[1]["asm"].lower()


def test_disasm_z80_prefix_is_not_a_prefix(disasm_exec):
    """Z80 のプレフィックス DD は、8080 の命令表に無い（非公式命令）。次のバイトから読み直す

    8080 の命令は最長 3 バイトで、DD は命令表に無い（Z80 版の pz80 は、`DD 21 34 12` を
    4 バイトの命令 `LD IX, 0x1234` として試している）。
    """
    result = disasm_exec([0xDD, 0x21, 0x34, 0x12])

    assert result[1]["opcode"] == [0xDD]
    assert "db 0xDD ; Invalid Opcode" == result[1]["asm"]
    assert result[2]["opcode"] == [0x21, 0x34, 0x12]
    assert "lxi h, 0x1234" == result[2]["asm"].lower()


def test_disasm_invalid_opcode(disasm_exec):
    """命令表に無い opcode は `db` 疑似命令として出力し、次のバイトから読み直す。"""
    # ED FF（ED は 8080 の命令表に無い）
    result = disasm_exec([0xED, 0xFF])

    # 1バイト目 ED がエラーとして処理される
    assert "db 0xED ; Invalid Opcode" in result[1]["asm"]
    assert result[1]["opcode"] == [0xED]

    # 2バイト目 FF (rst 7) が次の命令として処理される
    assert result[2]["opcode"] == [0xFF]
    assert "rst 7" in result[2]["asm"].lower()


def test_disasm_handle_3bytes_error_path(disassembler, disasm_exec):
    """_handle_3bytesがNoneを返すケースのテスト"""
    # 3バイト長だが、typeもjmpも指定されていない定義を注入
    broken_key = (0x00, 0x00, 0x00)
    broken_value = {"code": [0x00, 0x00, 0x00], "bytes": 3, "asm": ["broken"]}

    binary = [0x00, 0x00, 0x00]

    with patch.dict(disassembler.cpu._op_map, {broken_key: broken_value}):
        # op2asmは定義を見つけるが、_handle_3bytesはNoneを返す
        # execは3バイトでのマッチに失敗し、1バイト(nop)として処理するはず
        result = disasm_exec(binary)

        # 最初の命令がnop (00) であること
        assert result[1]["opcode"] == [0x00]
        assert "nop" in result[1]["asm"].lower()


def test_disasm_jmp_absolute(disasm_exec):
    """JMP の飛び先がラベルで表される。

    8080 のジャンプは 16 ビットの絶対アドレスをオペランドに取る（Z80 版の pz80 は、
    相対ジャンプの `JR` で試している）。
    """
    # jmp 0x0100（自分自身へのジャンプ） -> C3 00 01
    result = disasm_exec([0xC3, 0x00, 0x01], start_addr=0x0100)
    assert result[1]["opcode"] == [0xC3, 0x00, 0x01]
    assert "jmp l_0100" == result[1]["asm"].lower()


@pytest.mark.parametrize(
    ("data", "want"),
    [
        # Z80 の rlc b（CB 00）: CB は命令表に無い、00 は NOP
        ([0xCB, 0x00], ["db 0xCB ; Invalid Opcode", "NOP"]),
        # Z80 の ldir（ED B0）: ED は命令表に無い、B0 は ORA B
        ([0xED, 0xB0], ["db 0xED ; Invalid Opcode", "ORA b"]),
        # Z80 の set 0,(ix+10)（DD CB 0A C6）: DD と CB は命令表に無い、0A は LDAX B、
        # C6（ADI n）はオペランドが足りないので db
        (
            [0xDD, 0xCB, 0x0A, 0xC6],
            [
                "db 0xDD ; Invalid Opcode",
                "db 0xCB ; Invalid Opcode",
                "LDAX b",
                "db 0xC6 ; Invalid Opcode",
            ],
        ),
    ],
)
def test_disasm_z80_prefixed_instructions_are_data(disasm_exec, data, want):
    """Z80 のプレフィックス付き命令（CB / ED / DDCB）は 8080 では命令にならない

    8080 では CB / DD / ED / FD は命令表に無い opcode（非公式命令）なので、1 バイトずつ
    `db` 疑似命令として出力し、次のバイトから読み直す（Z80 版の pz80 は、それぞれを命令と
    して試している）。
    """
    result = disasm_exec(data)
    assert [row["asm"] for row in result[1:]] == want


def test_disasm_longest_match(disasm_exec):
    """最長一致で読む。3 バイトの命令を 1 バイトずつに分けて読まない

    `21 70 30` は LXI H, 0x3070。2 バイト目の 70 を MOV M,B として読み始めないことを
    確かめる（Z80 版の pz80 は Z80 の ED 70 で試している）。
    """
    result = disasm_exec([0x21, 0x70, 0x30])

    # 結果は ORG と LXI の 2 行になる
    assert len(result) == 2
    assert result[1]["opcode"] == [0x21, 0x70, 0x30]
    assert "lxi h, 0x3070" == result[1]["asm"].lower()


def test_disasm_truncated_instruction(disasm_exec):
    """途中で切れた命令は `db` 疑似命令になり、続くバイトは命令として読み直す。"""
    # 01 34 は LXI B, nn (3バイト) の途中で切れている。
    # 01 は命令として読めないので db 0x01 となり、
    # 次の 34 (inr m) が正しく逆アセンブルされることを確認する。
    result = disasm_exec([0x01, 0x34])

    # 結果は ORG, db, inr m の3行になるはず
    assert len(result) == 3
    assert "db 0x01 ; Invalid Opcode" in result[1]["asm"]
    assert result[1]["opcode"] == [0x01]

    assert result[2]["opcode"] == [0x34]
    assert "inr m" == result[2]["asm"].lower()


def test_disassemble_function_basic():
    """disassemble関数の基本的なテスト"""
    data = b"\x3e\x10"  # mvi a, 0x10
    lines = disassemble(data)
    assert any("mvi a, 0x10" in line.lower() for line in lines)


def test_disassemble_function_label_resolution():
    """disassemble関数のラベル解決テスト"""
    # 0x1000: C3 00 10  -> jmp 0x1000 (自分自身へのジャンプ)
    data = b"\xc3\x00\x10"
    lines = disassemble(data, start_address=0x1000)

    # ラベル定義 "L_1000:" が含まれているか
    assert any("l_1000:" in line.lower() for line in lines)
    # 命令でラベルが使用されているか "jmp l_1000"
    assert any("jmp l_1000" in line.lower() for line in lines)


def test_disassemble_function_data_regions():
    """disassemble関数の data_regions パラメータのテスト"""
    # 0x0000: mvi a, 0x10 (2バイト)
    # 0x0002: 0xAA, 0xBB (データ領域)
    data = b"\x3e\x10\xaa\xbb"
    lines = disassemble(data, data_regions=[[0x0002, 0x0003]])

    # 命令部分は通常通り逆アセンブル
    assert any("mvi a, 0x10" in line.lower() for line in lines)
    # データ領域は db として出力
    assert any("db 0xAA" in line for line in lines)
    assert any("db 0xBB" in line for line in lines)


def test_disassemble_data_regions_not_m1_decoded():
    """データ領域のバイトは M1 復号されず生バイトで db 出力される"""
    data = b"\x3e\x10\xaa\xbb"
    lines = disassemble(
        data, data_regions=[[0x0002, 0x0003]], m1_handler=lambda a, b: b ^ 0xFF
    )
    assert any("db 0xAA" in line for line in lines)
    assert any("db 0xBB" in line for line in lines)
    assert not any("db 0x55" in line for line in lines)
    assert not any("db 0x44" in line for line in lines)


def test_disassemble_function_data_regions_none():
    """data_regions=None の場合は通常通り逆アセンブル"""
    data = b"\x3e\x10"
    lines = disassemble(data, data_regions=None)
    assert any("mvi a, 0x10" in line.lower() for line in lines)


def test_disassemble_function_label_addresses():
    """label_addresses で参照のないアドレスにラベルを強制付与"""
    # 0x0000: nop, 0x0001: nop（どこからも参照されない）
    data = b"\x00\x00"
    lines = disassemble(data, label_addresses=[0x0001])
    # 0x0001 にラベル L_0001: が付与される
    assert any("l_0001:" in line.lower() for line in lines)


def test_disassemble_function_label_addresses_entry_point():
    """label_addresses で参照のないエントリ（割り込みの RST ベクタ）にラベルが付く"""
    # 0x0038 から開始、コード中に 0x0038 への参照はない
    data = b"\x00\x76"  # nop, hlt
    lines = disassemble(data, start_address=0x0038, label_addresses=[0x0038])
    assert any("l_0038:" in line.lower() for line in lines)


# --- label_names（ラベルに名前を添える） ---
#
# アドレスは名前に残す（`L_0038@RST7`）。walk と _auto_entry がラベル名からアドレスを
# 読み戻しているため、アドレスを残さない形にはできない。


def test_label_names_applies_to_definition_and_reference():
    """名前は定義側と参照側の両方に、同じ綴りで出る"""
    # 0x1000: C3 00 10 -> jmp 0x1000（自分自身へのジャンプ）
    lines = disassemble(
        b"\xc3\x00\x10", start_address=0x1000, label_names={0x1000: "SELF"}
    )
    assert any(line.strip() == "L_1000@SELF:" for line in lines)
    assert any("jmp l_1000@self" in line.lower() for line in lines)


def test_label_names_applies_to_absolute_jump():
    """3バイト分岐（jmp）にも名前が付く"""
    # 0x0000: C3 00 00 -> jmp 0x0000
    lines = disassemble(b"\xc3\x00\x00", label_names={0x0000: "RESET"})
    assert any(line.strip() == "L_0000@RESET:" for line in lines)
    assert any("jmp l_0000@reset" in line.lower() for line in lines)


def test_label_names_forces_a_label_without_any_reference():
    """名前を付けたアドレスは、参照が無くてもラベルが付く

    `LXI D, 0x0003` のようにジャンプ以外から指されるデータの先頭が対象。
    """
    # 0x0000: 11 03 00 -> lxi d, 0x0003（ラベル参照にはならない）
    lines = disassemble(b"\x11\x03\x00\xaa", label_names={0x0003: "MSG"})
    assert any(line.strip() == "L_0003@MSG:" for line in lines)


def test_label_names_accepts_symbolic_keys():
    """キーには RST7 のようなベクタ名も書ける（8080 に NMI は無い）"""
    lines = disassemble(b"\x00\x76", start_address=0x0038, label_names={"RST7": "Isr"})
    assert any(line.strip() == "L_0038@Isr:" for line in lines)


def test_label_names_absent_keeps_the_plain_form():
    """名前を指定しなければ従来どおり L_xxxx のまま（後方互換）"""
    lines = disassemble(b"\xc3\x00\x10", start_address=0x1000)
    assert any(line.strip() == "L_1000:" for line in lines)
    assert not any("@" in line for line in lines)


def test_label_names_output_is_reassemblable():
    """名前付きラベルの出力はそのまま再アセンブルできる"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    data = b"\xc3\x00\x00\x00\x76"
    lines = disassemble(data, label_names={0x0000: "RESET", 0x0004: "STOP"})
    result = Asm().assemble_lines(lines)
    assert to_bytes(result) == data


def test_label_names_allow_dots():
    """名前にドットを書ける

    `.` は p8080 のラベルとして合法（構造体レイアウトの `TASK.pos` が依存）。
    以前は接尾辞が `\\w+` だったため `Msg.Title.01` がドットで切れ、定義が
    `L_0004@Msg:` になって参照と食い違い、再アセンブルできなかった。
    """
    from p8080 import to_bytes
    from p8080.asm import Asm

    # 0x0000: C3 04 00 -> jmp 0x0004
    data = b"\xc3\x04\x00\x00\x76"
    lines = disassemble(data, label_names={0x0004: "Msg.Title.01"})
    assert any(line.strip() == "L_0004@Msg.Title.01:" for line in lines)
    assert any("jmp l_0004@msg.title.01" in line.lower() for line in lines)
    assert to_bytes(Asm().assemble_lines(lines)) == data


def test_label_names_with_dots_in_word_operand():
    """16 ビットオペランドの置き換えでもドットが切れない"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    # 0x0000: 11 10 00 -> lxi d, 0x0010
    data = b"\x11\x10\x00" + b"\x76" * 14
    lines = disassemble(data, label_names={0x0010: "Tbl.V2.A"})
    assert any("lxi d, l_0010@tbl.v2.a" in line.lower() for line in lines)
    assert to_bytes(Asm().assemble_lines(lines)) == data


@pytest.mark.parametrize("name", ["A,B", "A(B)", "A B", "A+B", "", "A;B", 123, None])
def test_label_names_reject_unusable_names(name):
    """1 トークンに収まらない名前はエラーにする

    通してしまうと出力は一見正しく見えるのに再アセンブルできない状態になり、
    気づくのが遅れる。
    """
    with pytest.raises(ValueError, match="Invalid label name"):
        disassemble(b"\x00", label_names={0x0000: name})


def test_label_names_setter_resolves_symbolic_keys():
    """セッターがキーを int へ解決する"""
    d = Disasm()
    d.label_names = {"RST7": "VBLANK", "0x0010": "WORK", 0x20: "PLAIN"}
    assert d.label_names == {0x0038: "VBLANK", 0x0010: "WORK", 0x0020: "PLAIN"}


# --- equ（逆アセンブル範囲外の定数に名前を付ける） ---
#
# labels は「その行にラベルを貼る」機構なので、貼る行が無い RAM / I/O には
# 使えない。equ は EQU 定義を先頭に出し、参照側は裸の名前にする。


def test_labels_outside_the_image_are_rejected():
    """範囲外のアドレスに labels を付けたらエラー

    以前は黙って `LXI H, L_8000@ScratchRam` を出していたが、定義行を置く場所が
    無いため再アセンブルできなかった。
    """
    with pytest.raises(ValueError, match="use equ for RAM / I/O"):
        disassemble(b"\x21\x00\x80", label_names={0x8000: "ScratchRam"})


def test_equ_emits_a_definition_and_a_bare_name():
    """equ は先頭に EQU 行を出し、参照側は裸の名前になる"""
    # 0x0000: 21 00 80 -> lxi h, 0x8000
    lines = disassemble(b"\x21\x00\x80", equ_names={0x8000: "ScratchRam"})
    assert lines[0] == "ScratchRam: EQU 0x8000"
    assert any("lxi h, scratchram" in line.lower() for line in lines)
    # L_xxxx@ は付かない
    assert not any("l_8000" in line.lower() for line in lines)


def test_equ_round_trips():
    """equ を使った出力はそのまま再アセンブルできる"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    data = b"\x21\x00\x80\x3a\x00\xd0\x32\x00\xd0"
    lines = disassemble(
        data, equ_names={0x8000: "ScratchRam", 0xD000: {"r": "Status", "w": "Control"}}
    )
    assert to_bytes(Asm().assemble_lines(lines)) == data


def test_equ_picks_the_name_by_direction():
    """read と write で別の名前を選ぶ"""
    # 3A 00 D0 -> lda 0xD000       読み
    # 32 00 D0 -> sta 0xD000       書き
    lines = disassemble(
        b"\x3a\x00\xd0\x32\x00\xd0",
        equ_names={0xD000: {"r": "Status", "w": "Control"}},
    )
    assert any("lda status" in line.lower() for line in lines)
    assert any("sta control" in line.lower() for line in lines)
    # 同じ値の EQU が 2 行出る（p8080 は名前で重複を見るので合法）
    assert "Status: EQU 0xD000" in lines
    assert "Control: EQU 0xD000" in lines


def test_equ_falls_back_to_the_other_direction():
    """片方しか名前が無ければもう一方でもその名前を使う"""
    # 3A 01 B8 -> lda 0xB801 は読みだが、書き名しか無い
    lines = disassemble(b"\x3a\x01\xb8", equ_names={0xB801: {"w": "SndVolume"}})
    assert any("lda sndvolume" in line.lower() for line in lines)
    assert lines.count("SndVolume: EQU 0xB801") == 1


def test_equ_immediate_prefers_the_read_name():
    """即値（LXI H, nn）は読み書きが決まらないので、imm が無ければ r を先に見る"""
    lines = disassemble(b"\x21\x00\xd0", equ_names={0xD000: {"r": "Rd", "w": "Wr"}})
    assert any("lxi h, rd" in line.lower() for line in lines)


# 21 00 D0 -> lxi h, 0xD000     即値
# 3A 00 D0 -> lda 0xD000        読み
# 32 00 D0 -> sta 0xD000        書き
_THREE_MODES = b"\x21\x00\xd0\x3a\x00\xd0\x32\x00\xd0"


def test_equ_immediate_uses_the_imm_name_when_given():
    """imm を書くと即値だけその名前になる（読み・書きは変わらない）

    アーケード基板では、読むと入力ポート・書くと出力ラッチというアドレスがある。
    `LXI H, nn` はその出力ラッチをまとめて初期化するループの先頭になりやすく、
    そこでは書き名が正しい。既定（r を先に見る）では外れるので指定できるようにした。
    """
    lines = disassemble(
        _THREE_MODES,
        equ_names={0xD000: {"r": "Status", "w": "Control", "imm": "Control"}},
    )
    lowered = [line.lower() for line in lines]
    assert any("lxi h, control" in line for line in lowered)
    assert any("lda status" in line for line in lowered)
    assert any("sta control" in line for line in lowered)
    # imm は w と同じ名前なので定義行は増えない
    assert lines.count("Control: EQU 0xD000") == 1
    assert lines.count("Status: EQU 0xD000") == 1


def test_equ_without_imm_is_unchanged():
    """imm を書かない設定では出力が変わらない（互換性）"""
    without = disassemble(
        _THREE_MODES, equ_names={0xD000: {"r": "Status", "w": "Control"}}
    )
    assert any("lxi h, status" in line.lower() for line in without)
    assert any("lda status" in line.lower() for line in without)
    assert any("sta control" in line.lower() for line in without)


def test_equ_imm_alone_covers_every_direction():
    """imm だけ書いた場合は 3 命令すべてで使われ、定義行は 1 行"""
    lines = disassemble(_THREE_MODES, equ_names={0xD000: {"imm": "X"}})
    lowered = [line.lower() for line in lines]
    assert any("lxi h, x" in line for line in lowered)
    assert any("lda x" in line for line in lowered)
    assert any("sta x" in line for line in lowered)
    assert lines.count("X: EQU 0xD000") == 1


def test_equ_three_distinct_names_round_trip():
    """r / w / imm が全部違うとき 3 行出て、再アセンブルでバイトが一致する"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    lines = disassemble(
        _THREE_MODES, equ_names={0xD000: {"r": "Rd", "w": "Wr", "imm": "Imm"}}
    )
    lowered = [line.lower() for line in lines]
    assert any("lxi h, imm" in line for line in lowered)
    assert any("lda rd" in line for line in lowered)
    assert any("sta wr" in line for line in lowered)
    for name in ("Rd", "Wr", "Imm"):
        assert lines.count(f"{name}: EQU 0xD000") == 1
    assert to_bytes(Asm().assemble_lines(lines)) == _THREE_MODES


def test_equ_takes_precedence_over_labels_for_operands():
    """同じアドレスに両方あるときオペランドは equ 側を使う"""
    data = b"\x21\x04\x00\x00\x76"
    lines = disassemble(
        data, label_names={0x0004: "AsLabel"}, equ_names={0x0004: "AsEqu"}
    )
    assert any("lxi h, asequ" in line.lower() for line in lines)


def test_word_mode_classifies_every_word_instruction():
    """命令表の word 命令すべてが読み・書き・即値のどれかに分類される

    分類を誤ると equ の読み名・書き名が入れ替わる。命令表のエントリをすべて調べて、
    分類を保証する。

    Z80 版の pz80 は `(nn)` の括弧の位置から推論する。Intel 表記には括弧が無いので、
    命令表の `access` を引く。期待する分類はニーモニックの意味から書く（`access` の値を
    そのまま写すと、命令表を命令表と比べることになり、検査にならない）。
    """
    from p8080.i8080 import I8080

    expected = {"lda": "r", "lhld": "r", "sta": "w", "shld": "w", "lxi": "imm"}
    counts = {"r": 0, "w": 0, "imm": 0}
    for entry in I8080()._codetbl:
        if entry.get("type") != "word" or entry.get("jmp"):
            continue
        mode = Disasm._word_mode(entry)
        counts[mode] += 1
        assert mode == expected[entry["asm"][0]], entry["asm"]
    # 8 命令: LDA / LHLD（読み）、STA / SHLD（書き）、LXI B / D / H / SP（即値）
    assert counts == {"r": 2, "w": 2, "imm": 4}


@pytest.mark.parametrize(
    "spec",
    [
        {"x": "Bad"},  # 未知のキー
        {},  # 空の指定
        {"r": "A,B"},  # 使えない文字
        {"r": 123},  # 文字列でない
        123,  # dict でも文字列でもない
    ],
)
def test_equ_rejects_bad_specs(spec):
    """equ の値の検証"""
    with pytest.raises(ValueError, match="Invalid (equ|label name)"):
        Disasm().equ_names = {0x8000: spec}


def test_equ_accepts_symbolic_keys():
    """キーはシンボル名でもよい"""
    d = Disasm()
    d.equ_names = {"RST7": "VectorRst7"}
    assert d.equ_names == {0x0038: {"r": "VectorRst7", "w": "VectorRst7"}}


# --- 16 ビット即値の置き換え ---
#
# 分岐以外の word オペランドはアドレスとは限らない（LXI B, 0x0100 はカウンタの
# 初期値かもしれない）。置き換えるのは label_names で名前を付けたアドレスだけ。


def test_word_operand_substituted_for_named_address():
    """名前を付けたアドレスを指す LXI rp, nn はラベルになる"""
    # 0x0000: 11 10 00 -> lxi d, 0x0010
    data = b"\x11\x10\x00" + b"\x76" * 14
    lines = disassemble(data, label_names={0x0010: "MSG_TABLE"})
    assert any("lxi d, l_0010@msg_table" in line.lower() for line in lines)


def test_word_operand_untouched_without_a_name():
    """名前を付けていないアドレスは数値のまま"""
    # 0x0000: 01 00 01 -> lxi b, 0x0100（0x0100 には名前を付けていない）
    data = b"\x01\x00\x01" + b"\x76" * 14
    lines = disassemble(data, label_names={0x0010: "MSG_TABLE"})
    assert any("lxi b, 0x0100" in line.lower() for line in lines)


# 0x0000: 01 20 00  lxi b, 0x0020   即値（定数のことがある）
# 0x0003: 3A 20 00  lda 0x0020      間接参照（確実にアドレス）
# 0x0006: C3 20 00  jmp 0x0020      分岐（確実にアドレス）
# 0x0020: C9        ret
_THREE_USES = bytes([0x01, 0x20, 0x00, 0x3A, 0x20, 0x00, 0xC3, 0x20, 0x00] + [0] * 23)
_THREE_USES += b"\xc9"


def test_label_imm_false_keeps_the_immediate_numeric():
    """`imm: False` のアドレスは即値の置き換えから外れる

    RST ベクタのような小さいアドレスに名前を付けると、同じ値の定数まで置き換わる。
    0x0020 は転送バイト数や構造体の間隔としてもよく使われる値である。
    """
    lines = disassemble(
        _THREE_USES, label_names={0x0020: {"name": "Rst20", "imm": False}}
    )
    lowered = [line.lower() for line in lines]
    assert any("lxi b, 0x0020" in line for line in lowered)
    # 間接参照と分岐はオペランドが確実にアドレスなので名前のまま
    assert any("lda l_0020@rst20" in line for line in lowered)
    assert any("jmp l_0020@rst20" in line for line in lowered)


def test_label_imm_default_replaces_everything():
    """文字列だけで指定した場合は今までどおり 3 つとも置き換わる"""
    lines = disassemble(_THREE_USES, label_names={0x0020: "Rst20"})
    lowered = [line.lower() for line in lines]
    assert any("lxi b, l_0020@rst20" in line for line in lowered)
    assert any("lda l_0020@rst20" in line for line in lowered)
    assert any("jmp l_0020@rst20" in line for line in lowered)


def test_label_imm_false_still_labels_the_definition():
    """`imm: False` でもそのアドレスの行にはラベルが付く"""
    lines = disassemble(
        _THREE_USES, label_names={0x0020: {"name": "Rst20", "imm": False}}
    )
    assert any(line.startswith("L_0020@Rst20:") for line in lines)


def test_label_imm_false_output_is_reassemblable():
    """`imm: False` の出力はそのまま再アセンブルできる"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    lines = disassemble(
        _THREE_USES, label_names={0x0020: {"name": "Rst20", "imm": False}}
    )
    assert to_bytes(Asm().assemble_lines(lines)) == _THREE_USES


@pytest.mark.parametrize(
    "spec",
    [
        {"name": "X", "bad": 1},  # 未知のキー
        {"imm": False},  # name が無い
        {"name": "X", "imm": "False"},  # imm が bool でない
        {"name": "A,B"},  # 使えない名前
    ],
)
def test_label_names_reject_bad_dict_specs(spec):
    """labels の辞書指定の検証"""
    with pytest.raises(ValueError, match="Invalid label"):
        Disasm().label_names = {0x0020: spec}


def test_raw_operand_targets_one_instruction():
    """`raw_operand` はその命令のオペランドだけ数値のまま出す

    同じ値が、ある場所ではアドレス・別の場所では定数、という混在を潰すためのもの。
    """
    d = Disasm()
    d.label_names = {0x0020: "Rst20"}
    d.raw_operand = [0x0000]  # 先頭の lxi b, 0x0020 だけ
    rows = d.exec(0, list(_THREE_USES), len(_THREE_USES))
    asm = [r.get("asm", "").lower() for r in rows]
    assert any("lxi b, 0x0020" in a for a in asm)
    # ほかの命令は置き換わったまま
    assert any("lda l_0020@rst20" in a for a in asm)
    assert any("jmp l_0020@rst20" in a for a in asm)


def test_raw_operand_also_suppresses_equ():
    """`raw_operand` は equ の名前にも効く"""
    # 3A 00 80 -> lda 0x8000。equ で名前を付けてあるが数値のまま出す
    d = Disasm()
    d.equ_names = {0x8000: "ScratchRam"}
    d.raw_operand = [0x0000]
    rows = d.exec(0, [0x3A, 0x00, 0x80], 3)
    assert any("lda 0x8000" in r.get("asm", "").lower() for r in rows)


# --- comments（出力へコメントを出す） ---
#
# labels も equ もアドレスに名前を付ける機構なので、`MVI A, 0x0A` の 0x0A のような
# 「アドレスではない値」には注釈できない。出力へ手で書き足しても作り直すと消える。

# 0x0000 3E 0A     MVI A, 0x0A
# 0x0002 CD 08 00  CALL 0x0008
# 0x0005 C9        RET
# 0x0006 02 40     データ（db 2 バイト）
# 0x0008 C9        RET
_CMT_ROM = bytes([0x3E, 0x0A, 0xCD, 0x08, 0x00, 0xC9, 0x02, 0x40, 0xC9])
_CMT_DATA = [[0x0006, 0x0007]]


def test_comment_string_goes_to_the_end_of_the_line():
    """文字列だけ書くと行末に出る"""
    lines = disassemble(_CMT_ROM, comments={0x0000: "BGM 0x0A"})
    assert any(line.strip() == "MVI a, 0x0A ; BGM 0x0A" for line in lines)


def test_comment_block_goes_before_the_label():
    """block はその行の前に出る。ラベルがあればラベル行より前

    「ここから何が始まるか」の見出しとして使うため。
    """
    lines = disassemble(
        _CMT_ROM,
        label_names={0x0008: "PlayMusic"},
        comments={0x0008: {"block": "BGM ドライバ\n毎フレーム割り込みから呼ぶ"}},
    )
    i = lines.index("; BGM ドライバ")
    assert lines[i + 1] == "; 毎フレーム割り込みから呼ぶ"
    assert lines[i + 2] == "L_0008@PlayMusic:"


def test_comment_line_and_block_together():
    """line と block は同時に書ける"""
    lines = disassemble(
        _CMT_ROM, comments={0x0000: {"line": "行末", "block": "前置き"}}
    )
    i = lines.index("; 前置き")
    assert lines[i + 1].strip() == "MVI a, 0x0A ; 行末"


def test_comment_keeps_the_char_annotation_on_data_lines():
    """データ行の `; [文字]` は落とさず並べる（文字列データで役に立つ）"""
    lines = disassemble(_CMT_ROM, data_regions=_CMT_DATA, comments={0x0006: "テンポ"})
    assert any(line.strip() == "db 0x02 ; [.] ; テンポ" for line in lines)


def test_comment_output_is_reassemblable():
    """コメント付きの出力はそのまま再アセンブルできる"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    lines = disassemble(
        _CMT_ROM,
        label_names={0x0008: "PlayMusic"},
        data_regions=_CMT_DATA,
        comments={
            0x0000: "BGM 0x0A",
            0x0006: {"line": "テンポ", "block": "MusicTbl"},
            0x0008: {"block": "BGM ドライバ"},
        },
    )
    assert to_bytes(Asm().assemble_lines(lines)) == _CMT_ROM


@pytest.mark.parametrize(
    ("addr", "want"),
    [
        (0x0001, "inside the instruction at 0x0000"),
        (0x0003, "inside the instruction at 0x0002"),
        (0x0004, "inside the instruction at 0x0002"),
    ],
)
def test_comment_inside_an_instruction_is_an_error(addr, want):
    """命令の途中を指したら止める。文面に直すべきアドレスを出す

    警告ではなく `ValueError`。`labels` の範囲外検査と同じ扱いにしてある。
    同じ種類の間違いなのに機構で扱いが変わると、どちらの規則だったかを毎回
    思い出す必要が出てくる。設定ファイルは作り直して試すので止まってもすぐ直せる。
    """
    with pytest.raises(ValueError, match=want):
        disassemble(_CMT_ROM, comments={addr: "x"})


def test_comment_outside_the_range_is_an_error():
    """逆アセンブル範囲の外を指したら止める"""
    with pytest.raises(ValueError, match="comment outside the disassembled range"):
        disassemble(_CMT_ROM, comments={0x8000: "x"})


@pytest.mark.parametrize(
    "spec",
    [
        {"note": "x"},  # 未知のキー
        {},  # 空の指定
        {"line": "a\nb"},  # 行末コメントに改行
        {"line": ""},  # 空文字列
        {"block": "   "},  # 空白だけ
        123,  # 文字列でも dict でもない
    ],
)
def test_comments_reject_bad_specs(spec):
    """comments の値の検証"""
    with pytest.raises(ValueError, match="Invalid comment"):
        Disasm().comments = {0x0000: spec}


def test_comments_accepts_symbolic_keys():
    """キーはシンボル名でもよい"""
    d = Disasm()
    d.comments = {"RST7": "vblank"}
    assert d.comments == {0x0038: {"line": "vblank"}}


# --- data の fmt / per_line（表を dw で、長いバイト列をまとめて出す） ---
#
# 全バイトが `db` だと、表の中のポインタにラベル名が付かない。
#
# 0x0000 CD 10 00  CALL 0x0010   ← 音符の途中を指す参照（ラベルは走査後に見つかる）
# 0x0003 C9        RET
# 0x0004 表: (テンポ, ポインタ, 未使用) × 2
#        02 0C 00 00 / 03 00 83 01
# 0x000C 音符 10 バイト 01..0A
_FMT_ROM = bytes(
    [0xCD, 0x10, 0x00, 0xC9]
    + [0x02, 0x0C, 0x00, 0x00, 0x03, 0x00, 0x83, 0x01]
    + list(range(1, 11))
)
_FMT_TABLE = {"range": [0x0004, 0x000B], "fmt": "b w b"}
_FMT_NOTES = {"range": [0x000C, 0x0015], "fmt": "b", "per_line": 4}


def _fmt_lines(**kw):
    """`_FMT_ROM` を逆アセンブルした行（前後の空白を落とす）

    Args:
        **kw: `disassemble()` に渡すキーワード引数。`data_regions` を省くと
            `_FMT_TABLE` と `_FMT_NOTES` の 2 範囲になる。

    Returns:
        list[str]: 出力の行。
    """
    kw.setdefault("data_regions", [_FMT_TABLE, _FMT_NOTES])
    return [line.strip() for line in disassemble(_FMT_ROM, **kw)]


def test_fmt_w_uses_the_label_name():
    """`w` の値が labels のアドレスなら名前になる。`b` は今までどおり文字注釈付き"""
    lines = _fmt_lines(label_names={0x000C: "Notes"})
    i = lines.index("db 0x02 ; [.]")
    assert lines[i + 1] == "dw L_000C@Notes"
    assert lines[i + 2] == "db 0x00 ; [.]"


def test_fmt_w_without_a_name_is_numeric():
    """名前の無い値は数値のまま。警告も出さない

    表の中には名前を付けていないアドレス（スタックのアドレスなど）が普通にある。
    """
    d = Disasm()
    d.datamap = [_FMT_TABLE]
    rows = d.exec(0, list(_FMT_ROM), len(_FMT_ROM))
    assert any(r.get("asm") == "dw 0x8300" for r in rows)
    assert d.warnings == []


def test_fmt_w_uses_the_equ_name_first():
    """`equ` の名前が `labels` より先。命令の 16 ビットオペランドと同じ順"""
    lines = _fmt_lines(
        label_names={0x000C: "Notes"}, equ_names={0x000C: {"imm": "NotesPtr"}}
    )
    assert "dw NotesPtr" in lines


def test_fmt_w_ignores_label_imm_false():
    """`labels` の `imm: False` は dw に効かない

    あれは `LXI rp, nn` の即値が定数かもしれない場合の指定。表の中の dw はアドレスそのもの。
    """
    lines = _fmt_lines(label_names={0x000C: {"name": "Notes", "imm": False}})
    assert "dw L_000C@Notes" in lines


def test_fmt_w_only():
    """`fmt: "w"` だけなら dw の並び"""
    lines = _fmt_lines(data_regions=[{"range": [0x0004, 0x000B], "fmt": "w"}])
    assert lines[lines.index("RET") + 1 :][:4] == [
        "dw 0x0C02",
        "dw 0x0000",
        "dw 0x0003",
        "dw 0x0183",
    ]


def test_fmt_remainder_is_db_with_a_warning():
    """割り切れない残りは db で出して警告する（止めない）"""
    d = Disasm()
    d.datamap = [{"range": [0x0004, 0x000C], "fmt": "b w b"}]  # 9 バイト
    rows = d.exec(0, list(_FMT_ROM), len(_FMT_ROM))
    last = next(r for r in rows if r.get("address") == 0x000C)
    assert last["asm"] == "db 0x01 ; [.]"
    assert d.warnings == [
        'data fmt "b w b" does not fit 0x0004-0x000C: 1 trailing byte emitted as db'
    ]


def test_fmt_remainder_is_db_even_where_a_w_would_fit():
    """残りの先頭が `w` の位置でも、型を当てずに db にする

    `w b`（3 バイト）で 5 バイトの範囲なら、残り 2 バイトは `w` 1 つに収まる。
    それでも当てないのは、表の終端の見積もりがずれている疑いがある箇所で
    途中まで型を当てると、ずれが出力から読み取れなくなるため。
    """
    d = Disasm()
    d.datamap = [{"range": [0x0004, 0x0008], "fmt": "w b"}]
    rows = d.exec(0, list(_FMT_ROM), len(_FMT_ROM))
    asm = [r["asm"] for r in rows if 0x0004 <= r.get("address", -1) <= 0x0008]
    assert asm == ["dw 0x0C02", "db 0x00 ; [.]", "db 0x00 ; [.]", "db 0x03 ; [.]"]
    assert "2 trailing bytes emitted as db" in d.warnings[0]


def test_fmt_warnings_are_reset_per_exec():
    """警告は exec ごとに作り直す。前の呼び出しの分が残らない"""
    d = Disasm()
    d.datamap = [{"range": [0x0004, 0x000C], "fmt": "b w b"}]
    d.exec(0, list(_FMT_ROM), len(_FMT_ROM))
    d.datamap = [_FMT_TABLE]
    d.exec(0, list(_FMT_ROM), len(_FMT_ROM))
    assert d.warnings == []


def test_fmt_w_cut_by_the_image_end_is_db_with_a_warning():
    """イメージの末尾で 2 バイト読めない `w` は db にして警告する"""
    d = Disasm()
    d.datamap = [{"range": [0x0014, 0x0015], "fmt": "w"}]
    rows = d.exec(0, list(_FMT_ROM[:0x15]), 0x15)  # 0x0014 で終わる
    assert rows[-1]["asm"] == "db 0x09 ; [.]"
    assert any("needs 2 bytes" in w for w in d.warnings)


def test_per_line_joins_db_without_the_char_annotation():
    """per_line でまとめる。まとめた行に `; [文字]` は出さない。端数は短い行になる"""
    lines = _fmt_lines(data_regions=[{"range": [0x0004, 0x000B], "per_line": 3}])
    i = lines.index("RET")
    assert lines[i + 1 : i + 4] == [
        "db 0x02, 0x0C, 0x00",
        "db 0x00, 0x03, 0x00",
        "db 0x83, 0x01",
    ]


def test_per_line_with_fmt_joins_only_db():
    """fmt と一緒に書ける。まとめるのは db だけで、dw は 1 行ずつ"""
    lines = _fmt_lines(
        data_regions=[_FMT_TABLE | {"per_line": 4}],
        label_names={0x000C: "Notes"},
    )
    i = lines.index("RET")
    assert lines[i + 1 : i + 6] == [
        "db 0x02",
        "dw L_000C@Notes",
        "db 0x00, 0x03",
        "dw 0x8300",
        "db 0x01",
    ]


def test_per_line_breaks_at_a_discovered_label():
    """参照から見つかったラベルで行を切る

    `CALL 0x0010` の参照は走査が終わるまで分からない。まとめを走査の中で
    やると、ラベルが 1 行の途中に埋もれて `EQU` に回ってしまう。
    """
    lines = _fmt_lines()
    i = lines.index("L_0010:")
    assert lines[i - 1] == "db 0x01, 0x02, 0x03, 0x04"
    assert lines[i + 1] == "db 0x05, 0x06, 0x07, 0x08"
    assert lines[i + 2] == "db 0x09, 0x0A"
    assert not any("EQU" in line for line in lines)


def test_per_line_breaks_at_a_comment():
    """コメントのアドレスで行を切り、そこから新しい行を始める"""
    lines = _fmt_lines(comments={0x000E: "ここで切る"})
    i = lines.index("db 0x01, 0x02")
    assert lines[i + 1] == "db 0x03, 0x04 ; ここで切る"


def test_comment_on_the_high_byte_of_dw_is_an_error():
    """dw の上位バイトを指したら止める。文面は「命令」ではなく dw と言う"""
    with pytest.raises(ValueError, match="inside the dw at 0x0005"):
        _fmt_lines(comments={0x0006: "x"})


def test_fmt_output_is_reassemblable():
    """fmt / per_line / コメント / ラベルを混ぜても再アセンブルで一致する"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    lines = disassemble(
        _FMT_ROM,
        data_regions=[_FMT_TABLE, _FMT_NOTES],
        label_names={0x000C: "Notes"},
        equ_names={0x8300: "Stack"},
        comments={0x0004: {"block": "MusicTbl"}, 0x0012: "sustain"},
    )
    assert "    dw Stack" in lines
    assert to_bytes(Asm().assemble_lines(lines)) == _FMT_ROM


def test_datamap_keeps_the_range_shape():
    """`datamap` は今までどおり `[[開始, 終了], ...]` を返す（範囲だけ見る呼び出し側向け）"""
    d = Disasm()
    d.datamap = [(0x0000, 0x0001), _FMT_TABLE]
    assert d.datamap == [[0x0000, 0x0001], [0x0004, 0x000B]]


@pytest.mark.parametrize(
    ("entry", "want"),
    [
        ({"range": [0, 1], "note": 1}, "Invalid data keys"),
        ({"fmt": "b"}, 'needs "range"'),
        ({"range": [0, 1], "fmt": "b x"}, "Invalid data fmt"),
        ({"range": [0, 1], "fmt": "bw"}, "Invalid data fmt"),  # 空白で区切る
        ({"range": [0, 1], "fmt": ""}, "Invalid data fmt"),
        ({"range": [0, 1], "fmt": 1}, "Invalid data fmt"),
        ({"range": [0, 1], "per_line": 0}, "Invalid data per_line"),
        ({"range": [0, 1], "per_line": True}, "Invalid data per_line"),
        ({"range": [0, 1], "per_line": "8"}, "Invalid data per_line"),
        ({"range": [0]}, "Invalid data range"),
        ([0, "1"], "Invalid data range"),
    ],
)
def test_datamap_rejects_bad_entries(entry, want):
    """data の要素の検証"""
    with pytest.raises(ValueError, match=want):
        Disasm().datamap = [entry]


# --- labels / equ の comment（説明を出力へ出す） ---
#
# ルーチンや RAM の説明を labels / equ の Python コメントに書くと出力に出ない。
# comments に同じアドレスをもう一度書くのは二度書きになるので、値の dict に持たせる。
#
# 0x0000 3E 01     MVI A, 0x01
# 0x0002 CD 06 00  CALL 0x0006
# 0x0005 C9        RET
# 0x0006 3A 00 C0  LDA 0xC000
# 0x0009 32 01 C0  STA 0xC001
# 0x000C C9        RET
_DOC_ROM = bytes(
    [0x3E, 0x01, 0xCD, 0x06, 0x00, 0xC9, 0x3A, 0x00, 0xC0, 0x32, 0x01, 0xC0, 0xC9]
)


def test_label_comment_goes_before_the_label():
    """labels の comment はラベル行の前に出る。改行ごとに 1 行、字下げは残す"""
    lines = disassemble(
        _DOC_ROM,
        label_names={0x0006: {"name": "PlaySound", "comment": "効果音\n  A=番号"}},
    )
    i = lines.index("L_0006@PlaySound:")
    assert lines[i - 2 : i] == ["; 効果音", ";   A=番号"]


def test_label_comment_follows_the_comments_block():
    """同じアドレスでは comments の block → labels の comment → ラベル行

    block を節の見出しに使っている設定があるため（依頼元の指定）。
    """
    lines = disassemble(
        _DOC_ROM,
        label_names={0x0006: {"name": "PlaySound", "comment": "説明"}},
        comments={0x0006: {"block": "見出し", "line": "行末"}},
    )
    i = lines.index("L_0006@PlaySound:")
    assert lines[i - 2 : i + 2] == [
        "; 見出し",
        "; 説明",
        "L_0006@PlaySound:",
        "    LDA 0xC000 ; 行末",
    ]


def test_label_comment_works_with_imm_and_symbolic_keys():
    """imm と一緒に書ける。キーはシンボル名でもよい"""
    d = Disasm()
    d.label_names = {
        "RST1": {"name": "Rst08", "imm": False, "comment": "説明"},
    }
    assert d.label_names == {0x0008: "Rst08"}
    assert d.label_no_imm == {0x0008}
    assert d.label_comments == {0x0008: "説明"}


def test_label_comment_on_an_instruction_middle_goes_before_the_equ_row():
    """命令の途中を指すラベルは EQU 行になる。説明はその EQU 行の前に出る"""
    lines = disassemble(
        _DOC_ROM, label_names={0x0001: {"name": "Mid", "comment": "途中"}}
    )
    i = lines.index("L_0001@Mid: EQU 0x0001")
    assert lines[i - 1] == "; 途中"


@pytest.mark.parametrize("comment", ["", "   ", 123, None])
def test_label_comment_rejects_empty_values(comment):
    """空・空白だけ・文字列でない comment はエラー（comments と同じ）"""
    with pytest.raises(ValueError, match="Invalid label comment"):
        Disasm().label_names = {0x0006: {"name": "X", "comment": comment}}


def test_equ_name_alone_equals_the_string_form():
    """{"name": X} は文字列の X と同じ出力になる"""
    as_name = disassemble(_DOC_ROM, equ_names={0xC000: {"name": "Port"}})
    as_str = disassemble(_DOC_ROM, equ_names={0xC000: "Port"})
    assert as_name == as_str


def test_equ_name_fills_the_directions_not_written():
    """name は r / w / imm のうち個別に指定しなかったものに使う名前。即値も埋めるので r を借りない"""
    d = Disasm()
    d.equ_names = {
        0xC000: {"name": "Port", "w": "Latch"},
        0xC001: {"name": "Flags", "r": "Status"},
    }
    assert d.equ_names[0xC000] == {"r": "Port", "w": "Latch", "imm": "Port"}
    assert d.equ_names[0xC001] == {"r": "Status", "w": "Flags", "imm": "Flags"}


def test_equ_comment_single_line_goes_to_the_end_of_the_first_row():
    """1 行の説明は最初の EQU 行の末尾だけに付く（読み → 書き → 即値の順）"""
    lines = disassemble(
        _DOC_ROM,
        equ_names={0xC000: {"r": "KeyIn", "w": "IntOn", "comment": "I/O ポート"}},
    )
    assert lines[:2] == ["KeyIn: EQU 0xC000 ; I/O ポート", "IntOn: EQU 0xC000"]


def test_equ_comment_multi_line_goes_before_the_first_row():
    """複数行の説明は最初の EQU 行の前に出る"""
    lines = disassemble(
        _DOC_ROM, equ_names={0xC001: {"name": "Flags", "comment": "bit0=A\nbit1=B"}}
    )
    assert lines[:3] == ["; bit0=A", "; bit1=B", "Flags: EQU 0xC001"]


def test_equ_name_containing_comment_is_not_a_comment():
    """名前に `comment` という文字列を含んでいても、説明とは扱わない"""
    d = Disasm()
    d.equ_names = {0xC000: "Xcomment"}
    assert d.equ_comments == {}
    assert disassemble(_DOC_ROM, equ_names={0xC000: "Xcomment"})[0] == (
        "Xcomment: EQU 0xC000"
    )


@pytest.mark.parametrize(
    ("spec", "want"),
    [
        ({"comment": "説明だけ"}, "needs a name"),
        ({"name": "X", "comment": ""}, "Invalid equ comment"),
        ({"name": "X", "comment": "  "}, "Invalid equ comment"),
        ({"name": "X", "note": "?"}, "Invalid equ keys"),
        ({"name": "A,B"}, "Invalid label name"),
    ],
)
def test_equ_comment_and_name_are_validated(spec, want):
    """name / comment の検証"""
    with pytest.raises(ValueError, match=want):
        Disasm().equ_names = {0xC000: spec}


def test_label_and_equ_comments_are_reassemblable():
    """説明を付けた出力はそのまま再アセンブルできる"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    lines = disassemble(
        _DOC_ROM,
        label_names={
            0x0006: {"name": "PlaySound", "comment": "効果音\n  A=番号"},
            0x0001: {"name": "Mid", "comment": "途中"},
        },
        comments={0x0006: {"block": "見出し"}},
        equ_names={
            0xC000: {"name": "Port", "w": "Latch", "comment": "I/O ポート"},
            0xC001: {"name": "Flags", "comment": "bit0=A\nbit1=B"},
        },
    )
    assert to_bytes(Asm().assemble_lines(lines)) == _DOC_ROM


def test_word_operand_substituted_in_indirect_form():
    """間接参照 LDA nn も置き換わる"""
    # 0x0000: 3A 10 00 -> lda 0x0010
    data = b"\x3a\x10\x00" + b"\x76" * 14
    lines = disassemble(data, label_names={0x0010: "PORT"})
    assert any("lda l_0010@port" in line.lower() for line in lines)


def test_word_operand_substituted_in_lhld_and_shld():
    """HL の直接読み書き（LHLD / SHLD）も置き換わる

    8080 の命令は最長 3 バイト（Z80 版の pz80 は、4 バイトの命令 LD IX, nn で試している）。
    """
    # 0x0000: 2A 10 00 -> lhld 0x0010 / 0x0003: 22 10 00 -> shld 0x0010
    data = b"\x2a\x10\x00\x22\x10\x00" + b"\x76" * 11
    lines = disassemble(data, label_names={0x0010: "WORK"})
    assert any("lhld l_0010@work" in line.lower() for line in lines)
    assert any("shld l_0010@work" in line.lower() for line in lines)


def test_word_operand_not_substituted_for_label_addresses():
    """label_addresses（entry 由来）は置き換え対象にしない

    名前が無いうえ、entry にありがちな 0x0000 まで巻き込むと
    `LXI H, 0` のような定数まで置き換わってしまう。
    """
    # 0x0000: 21 00 00 -> lxi h, 0x0000（HL のクリア）
    lines = disassemble(b"\x21\x00\x00", label_addresses=[0x0000])
    assert any("lxi h, 0x0000" in line.lower() for line in lines)
    # ラベル自体は付く
    assert any(line.strip() == "L_0000:" for line in lines)


def test_byte_operand_is_not_an_address():
    """8 ビット即値は、同じ値のアドレスに名前があっても置き換えない

    8080 に変位付きの命令は無い（Z80 版の pz80 は、`ld (ix+d), n` の d と n で試している）。
    """
    # 0x0000: 3E 05 -> mvi a, 0x05（0x0005 に名前を付けても 0x05 のまま）
    data = b"\x3e\x05" + b"\x76" * 4
    lines = disassemble(data, label_names={0x05: "X"})
    assert any("mvi a, 0x05" in line.lower() for line in lines)


def test_word_operand_substitution_is_reassemblable():
    """置き換えた出力はそのまま再アセンブルできる"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    # lxi d, 0x0010 / lda 0x0010 / lhld 0x0010 / hlt...
    data = b"\x11\x10\x00\x3a\x10\x00\x2a\x10\x00" + b"\x76" * 8
    lines = disassemble(data, label_names={0x0010: "MSG_TABLE"})
    assert to_bytes(Asm().assemble_lines(lines)) == data


def test_label_names_only_the_named_address_changes():
    """名前を付けていないアドレスの綴りは変わらない"""
    # 0x0000: C3 04 00 -> jmp 0x0004 / 0x0004: C3 00 00 -> jmp 0x0000
    data = b"\xc3\x04\x00\x00\xc3\x00\x00"
    lines = disassemble(data, label_names={0x0004: "NAMED"})
    assert any("jmp l_0004@named" in line.lower() for line in lines)
    assert any("jmp l_0000" in line.lower() for line in lines)
    assert not any("l_0000@" in line.lower() for line in lines)


def test_disassemble_function_label_addresses_none():
    """label_addresses=None の場合はラベル強制付与なし"""
    data = b"\x00\x00"
    lines = disassemble(data, label_addresses=None)
    assert not any("l_0001:" in line.lower() for line in lines)


def test_disassemble_function_label_addresses_symbol():
    """label_addresses にシンボル名 (RST7) を指定できる"""
    data = b"\x00\x76"  # nop, hlt
    lines = disassemble(data, start_address=0x0038, label_addresses=["RST7"])
    assert any("l_0038:" in line.lower() for line in lines)


def test_disassemble_function_label_addresses_mixed():
    """label_addresses で整数とシンボル名を混在指定できる"""
    data = b"\x00\x00"
    lines = disassemble(data, label_addresses=[0x0001, "RESET"])
    assert any("l_0001:" in line.lower() for line in lines)
    assert any("l_0000:" in line.lower() for line in lines)


def test_disassemble_function_strmap():
    """strmap でキャラクターコード表を変更できる"""
    custom = tuple("Z" for _ in range(256))
    data = b"\x41"
    lines = disassemble(data, data_regions=[[0x0000, 0x0000]], strmap=custom)
    assert any("[Z]" in line for line in lines)


def test_disassemble_function_strmap_none():
    """strmap=None の場合は標準テーブル（ASCII）を使用"""
    data = b"\x41"
    lines = disassemble(data, data_regions=[[0x0000, 0x0000]], strmap=None)
    assert any("[A]" in line for line in lines)


# ---------------------------------------------------------------------------
# M1ハンドラーのテスト
# ---------------------------------------------------------------------------


class TestM1Handler:
    """on_m1 デコレーターと M1サイクル復号のテスト"""

    def test_m1_handler_assignment(self):
        """m1_handler への直接代入でハンドラーが登録される"""
        d = Disasm()

        def decrypt(address, byte):
            """全ビットを反転して復号する M1 ハンドラ。

            Args:
                address (int): 命令の先頭アドレス（使わない）。
                byte (int): メモリから読んだバイト。

            Returns:
                int: 復号したバイト。
            """
            return byte ^ 0xFF

        d.m1_handler = decrypt
        assert d.m1_handler is decrypt

    def test_disassemble_with_m1_handler(self):
        """disassemble() の m1_handler 引数でM1復号できる"""

        def decrypt(address, byte):
            """全ビットを反転して復号する M1 ハンドラ。

            Args:
                address (int): 命令の先頭アドレス（使わない）。
                byte (int): メモリから読んだバイト。

            Returns:
                int: 復号したバイト。
            """
            return byte ^ 0xFF

        # 0xFF XOR 0xFF = 0x00 (NOP)
        lines = disassemble(b"\xff", m1_handler=decrypt)
        assert any("nop" in line.lower() for line in lines)

    def test_no_m1_handler_unchanged(self):
        """m1_handler 未設定時は通常通り逆アセンブル"""
        d = Disasm()
        result = d.exec(0x0000, [0x00, 0x76], 2)  # NOP, HLT
        assert result[1]["asm"].lower() == "nop"
        assert result[2]["asm"].lower() == "hlt"

    def test_m1_applied_to_opcode_byte(self):
        """M1 ハンドラは opcode のバイト（バイト 0）に適用される。"""
        d = Disasm()
        # 0x00 XOR 0xFF = 0xFF (RST 7)
        # 暗号化ROM: [0xFF] → M1復号後: [0x00] (NOP)
        d.m1_handler = lambda address, byte: byte ^ 0xFF

        result = d.exec(0x0000, [0xFF], 1)
        assert result[1]["asm"].lower() == "nop"

    def test_m1_applied_only_to_the_first_byte(self):
        """M1ハンドラーが呼ばれるのは命令の 1 バイト目のアドレスだけ

        8080 の M1 は状態語の D5 で「命令の 1 バイト目のフェッチ」を示す。
        プレフィックスが無いので 2・3 バイト目は常にオペランドの読み出し。
        Z80 版の pz80 は、プレフィックス（CB）の直後の 1 バイトにも適用されることを試している。
        """
        d = Disasm()
        calls = []

        def record(address, byte):
            """呼ばれたアドレスを記録し、バイトはそのまま返す M1 ハンドラ。

            Args:
                address (int): 命令の先頭アドレス。`calls` に足す。
                byte (int): メモリから読んだバイト。

            Returns:
                int: byte そのもの。
            """
            calls.append(address)
            return byte

        d.m1_handler = record
        # 0x0000: LXI H, 0x1234（3 バイト）
        d.exec(0x0000, [0x21, 0x34, 0x12], 3)
        assert set(calls) == {0x0000}

    def test_m1_not_applied_to_operand_byte(self):
        """オペランドバイト(即値)にはM1ハンドラーが適用されない"""
        d = Disasm()
        # MVI B, n (06 nn): バイト0(06)はM1、バイト1(nn)はオペランドでM1なし
        # XOR 0x01 で暗号化: enc(06)=07, nnはそのまま(0x42)
        d.m1_handler = lambda address, byte: byte ^ 0x01

        result = d.exec(0x0000, [0x07, 0x42], 2)
        assert result[1]["asm"].lower() == "mvi b, 0x42"
        assert result[1]["opcode"] == [0x06, 0x42]

    def test_m1_not_applied_to_the_address_bytes(self):
        """3 バイト命令のアドレス（バイト1,2）にはM1ハンドラーが適用されない

        Z80 版の pz80 は、DDCB の命令（M1 はバイト 0・1 だけ）で試している。
        """
        d = Disasm()
        # JMP 0x1234 -> C3 34 12
        # XOR 0x01 で暗号化: バイト0だけ変換、アドレスはそのまま
        # enc: C3^01=C2, 34(変換なし), 12(変換なし)
        d.m1_handler = lambda address, byte: byte ^ 0x01

        result = d.exec(0x0000, [0xC2, 0x34, 0x12], 3)
        # 飛び先がイメージの外なので先頭に `L_1234: EQU` 行が付く。命令の行を探す。
        row = next(r for r in result if r.get("opcode"))
        assert row["asm"].lower() == "jmp l_1234"
        assert row["opcode"] == [0xC3, 0x34, 0x12]

    def test_m1_address_dependent(self):
        """M1ハンドラーがアドレスを正しく受け取る"""
        d = Disasm()
        calls = []

        def record(address, byte):
            """呼ばれたアドレスを記録し、バイトはそのまま返す M1 ハンドラ。

            Args:
                address (int): 命令の先頭アドレス。`calls` に足す。
                byte (int): メモリから読んだバイト。

            Returns:
                int: byte そのもの。
            """
            calls.append(address)
            return byte

        d.m1_handler = record

        # NOP NOP: アドレス 0x0100, 0x0101
        d.exec(0x0100, [0x00, 0x00], 2)
        assert 0x0100 in calls
        assert 0x0101 in calls

    def test_convtable_decrypt(self):
        """アドレスインデックスのキーテーブル方式によるM1復号テスト"""
        # アドレスの下位3ビットでXORキーを選択する汎用テーブル方式
        key_table = [0x55, 0xAA, 0x0F, 0xF0, 0x33, 0xCC, 0x3C, 0xC3]

        def table_decrypt(address, byte):
            """アドレスの下位 3 ビットで選んだ鍵と XOR する M1 ハンドラ。

            Args:
                address (int): 命令の先頭アドレス。鍵を選ぶのに使う。
                byte (int): メモリから読んだバイト。

            Returns:
                int: 復号したバイト。
            """
            return byte ^ key_table[address & 7]

        # アドレス0x0000 でのNOP(0x00): 暗号化バイト = 0x00 ^ key_table[0] = 0x55
        encrypted_nop = 0x00 ^ key_table[0]  # 0x55
        d = Disasm()
        d.m1_handler = table_decrypt
        result = d.exec(0x0000, [encrypted_nop], 1)
        assert result[1]["asm"].lower() == "nop"


# --- bins の隙間 (valid_ranges) -------------------------------------------
#
# bins で複数ファイルを別々のアドレスに置くと、どのファイルも置かれていないアドレスが
# できる。イメージ上は 0x00 なので、指定しないと nop の列として出る。walk は
# 同じ隙間を最初から除外していたため、同じ config で両者の見え方が違っていた。

# 0x0000-0x0003 と 0x0008-0x000B に実体、0x0004-0x0007 が隙間
GAPPED = bytes([0xC3, 0x08, 0x00, 0x76, 0, 0, 0, 0, 0x3E, 0x30, 0xC9, 0x00])
GAPS = [[0x0000, 0x0003], [0x0008, 0x000B]]


def test_valid_ranges_drops_the_gap():
    """隙間のアドレスは行として出てこない"""
    d = Disasm()
    d.valid_ranges = GAPS
    addrs = {p["address"] for p in d.exec(0, list(GAPPED), len(GAPPED))}
    assert addrs == {0x0000, 0x0003, 0x0008, 0x000A, 0x000B}


def test_without_valid_ranges_the_gap_is_disassembled():
    """指定しなければ従来どおり隙間も nop として読む（既定は変えていない）"""
    lines = disassemble(GAPPED)
    assert sum(1 for line in lines if line.strip().lower() == "nop") == 5


def test_valid_ranges_emits_an_org_per_segment():
    """区間ごとに org を出し直す（出さないと後続が隙間の分だけ詰まる）"""
    lines = disassemble(GAPPED, valid_ranges=GAPS)
    assert [line for line in lines if line.startswith("org")] == [
        "org 0x0000",
        "org 0x0008",
    ]


def test_valid_ranges_round_trips():
    """隙間を除いた出力を組み直すと元のイメージに戻る

    org で飛ばした分はアセンブラが 0x00 で埋めるため、隙間の中身が 0x00 で
    ある限りバイト単位で一致する（bins の隙間はまさにその形）。
    """
    from p8080 import to_bytes
    from p8080.asm import Asm

    lines = disassemble(GAPPED, valid_ranges=GAPS)
    assert to_bytes(Asm().assemble_lines(lines)) == GAPPED


def test_valid_ranges_does_not_decode_across_a_gap():
    """区間の終端で命令の復号を止める

    隙間の手前に 3 バイト命令の頭が来ると、指定しなければ実在しないバイトを
    2 つ飲み込んだ命令ができてしまう。
    """
    # 0x0002 に C3（JMP nn）。実体は 0x0002 までで、0x0003-0x0004 は隙間。
    data = bytes([0x00, 0x00, 0xC3, 0x34, 0x12])
    d = Disasm()
    d.valid_ranges = [[0x0000, 0x0002]]
    rows = [p for p in d.exec(0, list(data), len(data)) if p.get("opcode")]
    assert rows[-1]["address"] == 0x0002
    assert rows[-1]["opcode"] == [0xC3]  # JMP にはならない
    assert "db 0xC3" in rows[-1]["asm"]


def test_valid_ranges_merges_overlapping_and_adjacent():
    """重なりと隣接はまとめる（続きのファイルの境目で org を切らない）"""
    d = Disasm()
    d.valid_ranges = [[0x0010, 0x001F], [0x0000, 0x0007], [0x0008, 0x000F]]
    assert d.valid_ranges == [[0x0000, 0x001F]]


def test_valid_ranges_none_restores_the_whole_image():
    """None に戻すと全域走査に戻る"""
    d = Disasm()
    d.valid_ranges = GAPS
    d.valid_ranges = None
    assert d.valid_ranges is None
    addrs = {p["address"] for p in d.exec(0, list(GAPPED), len(GAPPED))}
    assert addrs == {
        0x0000,
        0x0003,
        0x0004,
        0x0005,
        0x0006,
        0x0007,
        0x0008,
        0x000A,
        0x000B,
    }


@pytest.mark.parametrize(
    ("ranges", "message"),
    [
        ([[0x0100, 0x0000]], "start=0x0100 > end=0x0000"),
        ([[-1, 0x0010]], "outside the 8080 address space"),
        ([[0x0000, 0x10000]], "outside the 8080 address space"),
        ([[0x0000]], r"use \[start, end\]"),
        ([0x0000], r"use \[start, end\]"),
        ([], "use None to disassemble the whole image"),
    ],
)
def test_valid_ranges_rejects_bad_input(ranges, message):
    """範囲の指定ミスは設定した時点で落とす"""
    d = Disasm()
    with pytest.raises(ValueError, match=message):
        d.valid_ranges = ranges


def test_valid_ranges_with_no_overlap_is_rejected():
    """走査範囲と一切重ならない指定は空の出力になるので落とす"""
    d = Disasm()
    d.valid_ranges = [[0x8000, 0x8FFF]]
    with pytest.raises(ValueError, match="nothing to disassemble"):
        d.exec(0, list(GAPPED), len(GAPPED))


def test_labels_in_a_gap_are_rejected():
    """隙間のアドレスに labels を付けたらエラー

    範囲外と同じで、ラベルを貼る行が無い。エラーメッセージには実際に走査する
    区間が並ぶので、隙間に落ちたことが読み取れる。
    """
    d = Disasm()
    d.valid_ranges = GAPS
    d.label_names = {0x0005: "InTheGap"}
    with pytest.raises(ValueError, match="0x0000-0x0003, 0x0008-0x000B"):
        d.exec(0, list(GAPPED), len(GAPPED))


# --- アドレス空間の終わり (0xFFFF) まで届くイメージ -----------------------------


@pytest.mark.parametrize("start", [0x0000, 0xF000, 0xFFFF])
def test_image_reaching_the_last_address_round_trips(start):
    """0xFFFF まで届くイメージも逆アセンブルでき、組み直すと元に戻る

    以前は大きさの比較が 1 つずれていて、0xFFFF に届くと 1 行も出なかった。
    """
    from p8080 import to_bytes
    from p8080.asm import Asm

    # 最後の 1 バイトだけ HLT (0x76)、残りは NOP
    data = bytes(0x10000 - start - 1) + b"\x76"
    lines = disassemble(data, start_address=start)
    assert lines[-1].strip() == "HLT"
    assert to_bytes(Asm().assemble_lines(lines))[-len(data) :] == data


def test_instruction_cut_off_at_the_last_address_becomes_db():
    """0xFFFF で途切れた命令は、続きを読まずに db で出す"""
    # 0xFFFE: C3 00 -> JMP nn の 3 バイト目が無い
    lines = disassemble(b"\xc3\x00", start_address=0xFFFE)
    assert any("db 0xC3" in line for line in lines)


# --- 行の無いアドレスを指す参照 ------------------------------------------------
#
# `JMP L_8000` のように行の無いアドレスを指す参照は前からあった（RAM へ飛ぶもの、
# 命令の途中を指すもの、そして valid_ranges の隙間を指すもの）。参照だけ出て
# 定義が無いので Undefined symbol で再アセンブルできなかった。


def test_reference_outside_the_image_gets_an_equ():
    """イメージ外へ飛ぶ参照に EQU の定義が付く"""
    # C3 00 80 -> JMP 0x8000（イメージは 4 バイトしかない）
    lines = disassemble(b"\xc3\x00\x80\x76")
    assert "L_8000: EQU 0x8000" in lines
    assert any("JMP L_8000" in line for line in lines)


def test_reference_outside_the_image_round_trips():
    """その出力はそのまま再アセンブルできる（以前は Undefined symbol）"""
    from p8080 import to_bytes
    from p8080.asm import Asm

    data = b"\xc3\x00\x80\x76"
    assert to_bytes(Asm().assemble_lines(disassemble(data))) == data


def test_reference_into_a_gap_gets_an_equ():
    """隙間を指す参照にも EQU が付く"""
    # 0x0000: JMP 0x0005（0x0004-0x0007 は隙間）
    data = bytes([0xC3, 0x05, 0x00, 0x76, 0, 0, 0, 0, 0x3E, 0x30, 0xC9, 0x00])
    lines = disassemble(data, valid_ranges=GAPS)
    assert "L_0005: EQU 0x0005" in lines


def test_reference_to_an_instruction_middle_gets_an_equ():
    """命令の途中を指す参照にも EQU が付く

    linear sweep が決めた境界に乗らない分岐先。walk 側はこれを
    `sweep_from()` で読み直すが、逆アセンブラの出力は 1 通りしか持てない。
    """
    # 0x0000: JMP 0x0004 / 0x0003: C3 3E 30 (JMP 0x303E) が 0x0004 を飲み込む
    data = bytes([0xC3, 0x04, 0x00, 0xC3, 0x3E, 0x30, 0x76])
    lines = disassemble(data)
    assert "L_0004: EQU 0x0004" in lines


def test_equ_names_and_a_dangling_label_can_share_an_address():
    """equ で名前を付けたアドレスへ JMP しても両方の定義が出る

    値の同じ EQU を別名で定義できるので衝突しない（重複検査は名前に対して行う）。
    """
    from p8080 import to_bytes
    from p8080.asm import Asm

    data = b"\xc3\x00\x80\x76"
    lines = disassemble(data, equ_names={0x8000: "ScratchRam"})
    assert "ScratchRam: EQU 0x8000" in lines
    assert "L_8000: EQU 0x8000" in lines
    assert to_bytes(Asm().assemble_lines(lines)) == data
