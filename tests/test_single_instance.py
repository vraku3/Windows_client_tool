"""One copy per session: the first start takes the mutex, a second one does
not, and a restart that hands over waits for the old copy to let go."""
import pytest

from core import single_instance as si


@pytest.fixture(autouse=True)
def _no_real_handles(monkeypatch):
    monkeypatch.setattr(si, "_close", lambda handle: None)
    monkeypatch.setattr(si, "wait_for_exit", lambda pid, timeout_s=0: True)
    monkeypatch.setattr(si, "_held", None)


def _answers(*replies):
    seq = list(replies)
    asked = []

    def create(name):
        asked.append(name)
        return seq.pop(0) if len(seq) > 1 else seq[0]
    return create, asked


def test_the_first_copy_takes_the_mutex_and_keeps_it():
    create, asked = _answers((101, 0))
    assert si.acquire(create=create) is True
    assert asked == [si.MUTEX_NAME] and si._held == 101
    assert si.MUTEX_NAME.startswith("Local\\")        # per session, not machine-wide


@pytest.mark.parametrize("reply", [(102, si._ERROR_ALREADY_EXISTS),
                                   (None, si._ERROR_ACCESS_DENIED)])
def test_a_second_copy_is_refused_at_once(reply):
    """ACCESS_DENIED is an elevated copy's mutex seen from an unelevated start."""
    slept = []
    create, asked = _answers(reply)
    assert si.acquire(create=create, sleep=slept.append) is False
    assert len(asked) == 1 and slept == []


def test_a_handover_waits_until_the_old_copy_lets_go():
    create, asked = _answers((1, si._ERROR_ALREADY_EXISTS), (2, si._ERROR_ALREADY_EXISTS), (3, 0))
    assert si.acquire(4242, create=create, sleep=lambda s: None, timeout_s=5) is True
    assert len(asked) == 3 and si._held == 3


def test_a_handover_gives_up_after_its_timeout():
    create, _asked = _answers((1, si._ERROR_ALREADY_EXISTS))
    assert si.acquire(4242, create=create, sleep=lambda s: None, timeout_s=0) is False


def test_a_mutex_that_cannot_be_created_does_not_stop_the_app():
    create, _asked = _answers((None, 1450))           # ERROR_NO_SYSTEM_RESOURCES
    assert si.acquire(create=create) is True
