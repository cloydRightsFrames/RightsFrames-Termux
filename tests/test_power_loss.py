"""Whatever the node has confirmed is there after a power loss, at whatever moment it comes.

The scenes in tests/power_loss_scenes.py are recorded once each, and played back for every state
that the disk can be in (tests/power_loss.py). In each of them the node starts again. The same
programs are also killed for real, which shows that the playback is right about what they leave.

RF_TEST_POWER_LOSS_STATES (default 150) is how many states of each scene are looked at, and
RF_TEST_POWER_LOSS_KILLS (default 4) how often each is killed; 0 is every state, and every call.
RF_TEST_POWER_LOSS_SEED (default 1) chooses them.
"""
from __future__ import annotations

import collections
import multiprocessing
import os
import random
import shutil
import sys
import tempfile
import traceback
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import power_loss  # noqa: E402
import power_loss_scenes as scenes  # noqa: E402

STATES = int(os.environ.get('RF_TEST_POWER_LOSS_STATES') or 150)
KILLS = int(os.environ.get('RF_TEST_POWER_LOSS_KILLS') or 4)
SEED = int(os.environ.get('RF_TEST_POWER_LOSS_SEED') or 1)
_FOUND: list = []  # what the processes of the pool look at: they are forked with it
_SCENE, _ROOT = '', ''


def _look(number: int) -> str:
    tree, said = _FOUND[number]
    where = Path(_ROOT)
    try:
        power_loss.lay_out(tree, where)
        scenes.SCENES[_SCENE].check(where, said)
        return ''
    except BaseException as exc:
        last = traceback.extract_tb(exc.__traceback__)
        ours = next((frame for frame in reversed(last) if 'power_loss_scenes' in frame.filename), last[-1])
        return f'{type(exc).__name__}: {str(exc)[:200]} (line {ours.lineno})'


def _before() -> None:
    scenes.SCENES[_SCENE].before(Path(_ROOT))


def look_at(name: str, work: Path, states: int, seed: int, processes: int | None = None) -> tuple[int, int, dict[str, list[int]]]:
    """How many states there are, how many were looked at, and what is wrong in which of them."""
    global _FOUND, _SCENE, _ROOT
    scene = scenes.SCENES[name]
    # One place for the work, the states and the checks: the node may keep whole paths in its files.
    _ROOT, _SCENE = str(work / 'scene'), name
    root = Path(_ROOT)
    root.mkdir()
    environment = {**os.environ, 'RF_SIGNATURE_SUITE': 'v5', **scene.environment}
    os.environ.update(scene.environment)
    fork = multiprocessing.get_context('fork')  # what a scene sets up stays in the process that does it
    try:
        with fork.Pool(1) as pool:
            pool.apply(_before)
        shutil.copytree(root, work / 'before', symlinks=True)
        done = power_loss.record(work / 'trace', sys.executable, scenes.__file__, name, root, env=environment)
        assert done.returncode == 0, done.stdout + done.stderr
        rng = random.Random(seed)
        found = list(power_loss.states(root, work / 'before', work / 'trace', rng))
        numbers = range(len(found)) if not states or states >= len(found) else sorted(rng.sample(range(len(found)), states))
        _FOUND = found
        wrong: dict[str, list[int]] = collections.defaultdict(list)
        # In memory if there is such a place: these checks need no disk.
        base = '/dev/shm' if os.access('/dev/shm', os.W_OK) else None  # nosec B108
        with tempfile.TemporaryDirectory(prefix='rf-power-loss-', dir=base) as place, fork.Pool(
                processes or os.cpu_count(), initializer=_own_place, initargs=(place,)) as pool:
            for number, said in zip(numbers, pool.imap(_look, numbers, chunksize=8), strict=True):
                if said:
                    wrong[said].append(number)
        return len(found), len(numbers), dict(wrong)
    finally:
        _FOUND = []
        for variable in scene.environment:
            os.environ.pop(variable, None)


def _own_place(place: str) -> None:
    """A folder for the states that this process looks at."""
    global _ROOT
    _ROOT = os.path.join(tempfile.mkdtemp(dir=place), 'scene')


def _kill(number: int) -> tuple[bool, str]:
    """Let the program be killed at one moment, for real. What it leaves must be what the model says,
    and the node goes on from there. Whether it was killed, and what is wrong."""
    root, before, trace = Path(_ROOT), Path(_ROOT).with_name('before'), Path(_ROOT).with_name('trace')
    call, count = _FOUND[number]
    try:
        for folder in (root, before):
            shutil.rmtree(folder, ignore_errors=True)
        root.mkdir()
        scenes.SCENES[_SCENE].before(root)
        shutil.copytree(root, before, symlinks=True)
        environment = {**os.environ, 'RF_SIGNATURE_SUITE': 'v5'}
        done = power_loss.record(trace, sys.executable, scenes.__file__, _SCENE, root, kill_at=(call, count), env=environment)
        if 'killed by SIGKILL' not in trace.read_text(encoding='ascii'):
            return False, ''  # this time it did not make so many of these calls
        if wrong := power_loss.left_by(root, before, trace):
            return True, f'the model is wrong about {", ".join(wrong[:5])} after a kill at {call} {count}'
        scenes.SCENES[_SCENE].check(root, done.stdout.splitlines())
        return True, ''
    except BaseException as exc:
        return True, f'{type(exc).__name__}: {str(exc)[:300]} after a kill at {call} {count}'


def kill_it(name: str, work: Path, kills: int, seed: int) -> tuple[int, list[str]]:
    """How often the program of this scene was killed, at random moments, and what was wrong then."""
    global _FOUND, _SCENE, _ROOT
    _SCENE, _ROOT = name, str(work / 'scene')
    Path(_ROOT).mkdir()
    environment, fork = {**os.environ, 'RF_SIGNATURE_SUITE': 'v5', **scenes.SCENES[name].environment}, multiprocessing.get_context('fork')
    os.environ.update(scenes.SCENES[name].environment)
    try:
        with fork.Pool(1) as pool:
            pool.apply(_before)
        assert power_loss.record(work / 'trace', sys.executable, scenes.__file__, name, _ROOT, env=environment).returncode == 0
        moments = power_loss.moments(work / 'trace')
        _FOUND = random.Random(seed).sample(moments, min(kills or len(moments), len(moments)))
        with fork.Pool(os.cpu_count(), initializer=_own_place, initargs=(str(work),)) as pool:
            done = pool.map(_kill, range(len(_FOUND)), chunksize=1)
        return sum(killed for killed, _ in done), [wrong for _, wrong in done if wrong]
    finally:
        _FOUND = []
        for variable in scenes.SCENES[name].environment:
            os.environ.pop(variable, None)


@pytest.fixture(autouse=True)
def strace() -> None:
    if shutil.which('strace') is None or sys.platform != 'linux':
        if os.environ.get('RF_REQUIRE_OUTSIDE') == '1':
            pytest.fail('strace is not installed')
        pytest.skip('needs strace')


@pytest.mark.parametrize('name', scenes.SCENES)
def test_a_program_that_is_killed_leaves_what_the_model_says(name, tmp_path):
    killed, wrong = kill_it(name, tmp_path, KILLS, SEED)
    assert killed > (KILLS or 40) // 2 and not wrong, f'killed {killed} times: ' + '\n'.join(wrong)


@pytest.mark.parametrize('name', scenes.SCENES)
def test_what_was_confirmed_survives_a_power_loss(name, tmp_path):
    there_are, looked_at, wrong = look_at(name, tmp_path, STATES, SEED)
    assert looked_at > 20 and not wrong, f'{name}: {there_are} states, {looked_at} looked at, wrong:\n' + '\n'.join(
        f'{len(numbers)} times: {what}' for what, numbers in wrong.items())
