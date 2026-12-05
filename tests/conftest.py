"""pytest の共通設定。

作業用のリポジトリでは、手元の `.p8080-test.env` から実 ROM の場所を読む。テストの
モジュールは import するときに環境変数を読むので、それより先に読み込まれるここで
環境変数を入れる。既に設定されている環境変数が優先する。ファイルが無ければ何もしない
（CI と ROM を持たない環境では、これまでどおり実 ROM のテストは skip）。

**このファイルは公開用のリポジトリにも写す。** 公開側には実 ROM のマニフェスト
（`rom_cases.py`）が無いので、それが同じ場所にあるときだけ実 ROM の設定を読み、無ければ
何も読まず、実行の冒頭にも何も出さない。公開版と作業版にファイルを分けないのは、
二重に持つと片方だけを直す取りこぼしが起きるため（2026-12-05、pz80 と同じ形）。
"""

import os
import sys
from pathlib import Path

import pytest

# srcディレクトリをパスに追加（パッケージ未インストール時の開発用）。公開側でも、
# 写した src が試されるように先頭に入れる
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
sys.path.insert(0, str(Path(__file__).parent))

from p8080.asm import Asm  # noqa: E402
from p8080.disasm import Disasm  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

if (Path(__file__).parent / "rom_cases.py").is_file():
    from rom_cases import ENV_FILE, ENV_VAR, load_env_file

    _FROM_FILE = load_env_file(ROOT / ENV_FILE, os.environ)

    def pytest_report_header(config):
        """実 ROM のテストがどこを読むか（どこから設定されたか）を、実行の冒頭に出す。

        Args:
            config (pytest.Config): pytest の設定（使わない）。

        Returns:
            list[str]: 冒頭に出す行。
        """
        value = os.environ.get(ENV_VAR)
        if value is None:
            return [f"{ENV_VAR}: (not set)"]
        where = ENV_FILE if ENV_VAR in _FROM_FILE else "environment"
        return [f"{ENV_VAR}: {value}  (from {where})"]


@pytest.fixture
def assembler():
    """新しいアセンブラを渡すフィクスチャ。

    Returns:
        Asm: 何もアセンブルしていない `Asm`。
    """
    return Asm()


@pytest.fixture
def disassembler():
    """新しい逆アセンブラを渡すフィクスチャ。

    Returns:
        Disasm: 設定をしていない `Disasm`。
    """
    return Disasm()
