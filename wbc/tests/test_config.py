import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "postlink"))
from config import load_config


def test_loads_function_list(tmp_path):
    p = tmp_path / "w.yaml"
    p.write_text("targets:\n  functions: [Proc_6, Func_1]\n")
    assert load_config(str(p)).functions == ["Proc_6", "Func_1"]


def test_missing_targets_gives_empty_list(tmp_path):
    p = tmp_path / "w.yaml"
    p.write_text("wbc: {}\n")
    assert load_config(str(p)).functions == []
