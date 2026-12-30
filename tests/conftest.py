"""pytest の共通設定。リポジトリの直下にある `.p8080-test.env` から実 ROM の場所を読む。

テストモジュールは import するときに環境変数を読む。conftest.py はテストモジュールより
先に読み込まれるため、ここで環境変数を設定する。既に設定されている値は上書きしない。
`.p8080-test.env` が無ければ何もしない（CI や ROM を持たない環境では、実 ROM のテストは
スキップされる）。

**実 ROM のテストの設定（`rom_cases.py`）が無くても動く。** 公開リポジトリには
テストの一部だけを入れていて、実 ROM のテストとその設定は入っていない。公開リポジトリでは
設定ファイルを読まず、pytest の冒頭にも何も表示しない。conftest.py を 2 つの版に分けずに
済むよう、`rom_cases.py` の有無で処理を分ける。
"""

import os
import sys
from pathlib import Path

import pytest

# src ディレクトリを `sys.path` の先頭に追加する（パッケージをインストールしていない
# 開発環境用）。インストール済みの p8080 より、このリポジトリの src が優先して import される
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
sys.path.insert(0, str(Path(__file__).parent))

from p8080.asm import Asm  # noqa: E402
from p8080.disasm import Disasm  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

# 実 ROM のテストの設定。公開リポジトリには無い（冒頭の docstring を参照）
if (Path(__file__).parent / "rom_cases.py").is_file():
    from rom_cases import ENV_FILE, ENV_VAR, load_env_file

    _FROM_FILE = load_env_file(ROOT / ENV_FILE, os.environ)

    def pytest_report_header(config):
        """実 ROM のキャッシュの場所と、それを設定ファイルと環境変数のどちらから読んだかを、
        pytest の冒頭に表示する。

        Args:
            config (pytest.Config): pytest の設定（使わない）。

        Returns:
            list[str]: 表示する 1 行。例: `P8080_ROM_DIR: <場所>  (from .p8080-test.env)`。
                設定が無ければ `(not set)` と表示する。
        """
        value = os.environ.get(ENV_VAR)
        if value is None:
            return [f"{ENV_VAR}: (not set)"]
        where = ENV_FILE if ENV_VAR in _FROM_FILE else "environment"
        return [f"{ENV_VAR}: {value}  (from {where})"]


@pytest.fixture
def assembler():
    """新しい `Asm` を返すフィクスチャ。

    Returns:
        Asm: テストごとに新しく作ったアセンブラ。
    """
    return Asm()


@pytest.fixture
def disassembler():
    """新しい `Disasm` を返すフィクスチャ。

    Returns:
        Disasm: テストごとに新しく作った逆アセンブラ。
    """
    return Disasm()
