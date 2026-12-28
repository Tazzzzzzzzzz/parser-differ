import json
import os
import subprocess
import sys

RAW = b"aaa\r.b.c\n\xff.b.c\nx.y.z\n"


def check(*args, stdin=b""):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8:strict"}
    done = subprocess.run([sys.executable, "-m", "parserdiffer", "check", *args], input=stdin,
                          capture_output=True, env=env)
    assert not done.stderr, done.stderr.decode()
    return [json.loads(line)["raw_id"] for line in done.stdout.splitlines()]


def test_a_pipe_reads_the_same_tokens_as_a_file(tmp_path):
    path = tmp_path / "tokens.txt"
    path.write_bytes(RAW)
    assert len(check(str(path))) == 3
    assert check(stdin=RAW) == check(str(path))
