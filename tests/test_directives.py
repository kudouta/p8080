from unittest.mock import Mock

import pytest

from p8080._directives import DirectiveHandler
from p8080.asm import Asm


@pytest.fixture
def handler():
    """DirectiveHandlerのインスタンスを提供するフィクスチャ

    Returns:
        DirectiveHandler: 新しい `Asm` に結び付けたハンドラ。
    """
    # DirectiveHandlerはAsmインスタンスを必要とするため、ここで生成します。
    # Pass 2のテストでは、Asmのメソッドをモックします。
    asm_instance = Asm()
    return DirectiveHandler(asm_instance)


# --- process_db_pass1 のテスト ---


def test_db_numeric(handler):
    """DB命令（数値）のテスト"""
    item = {"line": 1, "asm": ["db", "10", ",", "0x20", ",", "255"]}
    assert handler.process_db_pass1(item) == [10, 0x20, 255]


def test_db_string(handler):
    """DB命令（文字列）のテスト"""
    item = {"line": 1, "asm": ["db", '"Hello"']}
    assert handler.process_db_pass1(item) == [
        ord("H"),
        ord("e"),
        ord("l"),
        ord("l"),
        ord("o"),
    ]


def test_db_mixed(handler):
    """DB命令（数値と文字列の混合）のテスト"""
    item = {"line": 1, "asm": ["db", '"A"', ",", "10", ",", "'B'"]}
    assert handler.process_db_pass1(item) == [ord("A"), 10, ord("B")]


def test_db_out_of_range_error(handler):
    """DB命令（範囲外の数値）のエラーテスト"""
    item = {"line": 1, "asm": ["db", "256"]}
    with pytest.raises(ValueError, match="DB value out of byte range"):
        handler.process_db_pass1(item)


def test_db_invalid_operand_error(handler):
    """DB命令（不正なオペランド）のエラーテスト"""
    item = {"line": 1, "asm": ["db", "INVALID"]}
    with pytest.raises(ValueError, match="Invalid operand for DB"):
        handler.process_db_pass1(item)


def test_db_invalid_string_literal_error(handler):
    """DB命令（不正な文字列リテラル）のエラーテスト"""
    item = {"line": 1, "asm": ["db", "'invalid string"]}
    with pytest.raises(ValueError, match="Invalid string literal"):
        handler.process_db_pass1(item)


def test_db_expression_multiply(handler):
    """DB命令（乗算式）のテスト"""
    item = {"line": 1, "asm": ["db", "10", "*", "4"]}
    assert handler.process_db_pass1(item) == [40]


def test_db_expression_subtract(handler):
    """DB命令（減算式）のテスト"""
    item = {"line": 1, "asm": ["db", "0xFF", "-", "0xF0"]}
    assert handler.process_db_pass1(item) == [15]


def test_db_expression_mixed_operands(handler):
    """DB命令（式と数値・文字列の混合）のテスト"""
    item = {"line": 1, "asm": ["db", "10", "*", "4", ",", "0x01", ",", '"A"']}
    assert handler.process_db_pass1(item) == [40, 1, ord("A")]


def test_db_pass2_label_resolution(handler):
    """DB命令（Pass 2, ラベル解決）のテスト"""
    from unittest.mock import Mock

    handler.asm.encoder.evaluate_expression = Mock(return_value=(0x42, 1))

    p = {"line": 1, "asm": ["db", "MY_LABEL"], "opcode": [0x00]}
    address_map = {"MY_LABEL": 0x42}

    handler.process_db_pass2(p, address_map)

    call_args = handler.asm.encoder.evaluate_expression.call_args
    assert call_args.args[:4] == (p["asm"], 1, address_map, p["line"])
    assert p["opcode"] == [0x42]


def test_db_pass2_string_skipped(handler):
    """DB命令（Pass 2, 文字列はスキップ・次のラベルのオフセットが正しい）のテスト"""
    from unittest.mock import Mock

    handler.asm.encoder.evaluate_expression = Mock(return_value=(0x10, 1))

    p = {
        "line": 1,
        "asm": ["db", '"AB"', ",", "MY_LABEL"],
        "opcode": [ord("A"), ord("B"), 0x00],
    }
    address_map = {"MY_LABEL": 0x10}

    handler.process_db_pass2(p, address_map)

    # 文字列2バイト分スキップ後の opcode[2] が更新されていること
    assert p["opcode"] == [ord("A"), ord("B"), 0x10]


# --- process_dw_pass1 のテスト ---


def test_dw_numeric(handler):
    """DW命令（数値）のテスト"""
    item = {"line": 1, "asm": ["dw", "0x1234", ",", "10"]}
    # リトルエンディアンで格納される
    assert handler.process_dw_pass1(item) == [0x34, 0x12, 0x0A, 0x00]


def test_dw_char_literals(handler):
    """DW命令（文字リテラル）のテスト"""
    item = {"line": 1, "asm": ["dw", "'A'", ",", "'BC'"]}
    # 'A' -> 0x0041 -> 41 00
    # 'BC' -> 'B' * 256 + 'C' -> 43 42
    assert handler.process_dw_pass1(item) == [0x41, 0x00, 0x43, 0x42]


def test_dw_label(handler):
    """DW命令（ラベル）のテスト"""
    item = {"line": 1, "asm": ["dw", "MY_LABEL"]}
    # Pass 1では2バイトのプレースホルダーが生成される
    assert handler.process_dw_pass1(item) == [0x00, 0x00]


def test_dw_expression(handler):
    """DW命令（式）のテスト"""
    item = {"line": 1, "asm": ["dw", "MY_LABEL", "+", "1"]}
    # Pass 1では2バイトのプレースホルダーが生成される
    assert handler.process_dw_pass1(item) == [0x00, 0x00]


def test_dw_mixed(handler):
    """DW命令（混合オペランド）のテスト"""
    item = {"line": 1, "asm": ["dw", "0x1111", ",", "MY_LABEL", ",", "'C'"]}
    assert handler.process_dw_pass1(item) == [0x11, 0x11, 0x00, 0x00, 0x43, 0x00]


def test_dw_out_of_range_error(handler):
    """DW命令（範囲外の数値）のエラーテスト"""
    item = {"line": 1, "asm": ["dw", "65536"]}
    with pytest.raises(ValueError, match="DW value out of word range"):
        handler.process_dw_pass1(item)


def test_dw_long_string_literal_error(handler):
    """DW命令（3文字以上の文字列リテラル）のエラーテスト"""
    item = {"line": 1, "asm": ["dw", "'ABC'"]}
    with pytest.raises(
        ValueError, match="String literal in DW must be 1 or 2 characters"
    ):
        handler.process_dw_pass1(item)


# --- process_dw_pass2 のテスト ---


def test_dw_pass2_label_resolution(handler):
    """DW命令（Pass 2, ラベル解決）のテスト"""
    # Asmクラスのメソッドをモック化
    handler.asm.encoder.evaluate_expression = Mock(return_value=(0x1234, 1))

    p = {
        "line": 1,
        "asm": ["dw", "MY_LABEL"],
        "opcode": [0x00, 0x00],  # Pass 1で生成されたプレースホルダー
    }
    address_map = {"MY_LABEL": 0x1234}

    handler.process_dw_pass2(p, address_map)

    call_args = handler.asm.encoder.evaluate_expression.call_args
    assert call_args.args[:4] == (p["asm"], 1, address_map, p["line"])

    # オペコードが正しく更新されたか検証 (リトルエンディアン)
    assert p["opcode"] == [0x34, 0x12]


def test_dw_pass2_undefined_label_error(handler):
    """DW命令（Pass 2, 未定義ラベル）のエラーテスト"""
    handler.asm.encoder.evaluate_expression = Mock(return_value=(None, 0))

    p = {"line": 1, "asm": ["dw", "UNDEFINED"], "opcode": [0x00, 0x00]}
    address_map = {}

    with pytest.raises(ValueError, match="Undefined label or invalid expression"):
        handler.process_dw_pass2(p, address_map)


# --- process_ds_pass1 のテスト ---


def test_ds_basic(handler):
    """DS命令（基本）のテスト: 指定バイト数の0埋め"""
    item = {"line": 1, "asm": ["ds", "4"], "base": 0x100, "offset": 0}
    assert handler.process_ds_pass1(item) == [0, 0, 0, 0]


def test_ds_with_fill(handler):
    """DS命令（fill値指定）のテスト"""
    item = {"line": 1, "asm": ["ds", "3", ",", "0xFF"], "base": 0x100, "offset": 0}
    assert handler.process_ds_pass1(item) == [0xFF, 0xFF, 0xFF]


def test_ds_zero_count(handler):
    """DS命令（count=0）のテスト: 空リスト"""
    item = {"line": 1, "asm": ["ds", "0"], "base": 0x100, "offset": 0}
    assert handler.process_ds_pass1(item) == []


def test_ds_no_operand_error(handler):
    """DS命令（オペランドなし）のエラーテスト"""
    item = {"line": 1, "asm": ["ds"], "base": 0x100, "offset": 0}
    with pytest.raises(ValueError, match="DS requires at least one operand"):
        handler.process_ds_pass1(item)


def test_ds_fill_out_of_range_error(handler):
    """DS命令（fill値が範囲外）のエラーテスト"""
    item = {"line": 1, "asm": ["ds", "4", ",", "256"], "base": 0x100, "offset": 0}
    with pytest.raises(ValueError, match="DS fill value out of byte range"):
        handler.process_ds_pass1(item)
