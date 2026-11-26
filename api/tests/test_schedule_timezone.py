"""A schedule's time of day is a time in the zone it names."""

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.scan_schemas import ScanScheduleIn
from app.scanning import schedules


def _utc(*parts: int) -> datetime:
    return datetime(*parts, tzinfo=UTC)


def test_without_a_zone_a_time_of_day_is_utc_as_it_always_was() -> None:
    after = _utc(2026, 11, 26, 1, 0)
    assert schedules.next_run("daily", after=after, time_of_day="02:00") == _utc(2026, 11, 26, 2, 0)
    assert schedules.next_run("daily", after=after, time_of_day="00:30") == _utc(
        2026, 11, 27, 0, 30
    )


def test_a_daily_time_in_jakarta_is_seven_hours_before_utc() -> None:
    # 02:00 in Jakarta (UTC+7) is 19:00 UTC the day before.
    after = _utc(2026, 11, 26, 12, 0)
    got = schedules.next_run("daily", after=after, time_of_day="02:00", timezone="Asia/Jakarta")
    assert got == _utc(2026, 11, 26, 19, 0)
    # …and once that has passed, the next day's.
    later = schedules.next_run("daily", after=got, time_of_day="02:00", timezone="Asia/Jakarta")
    assert later == _utc(2026, 11, 27, 19, 0)


def test_a_weekday_is_the_zones_weekday() -> None:
    # Monday 02:00 in Jakarta is Sunday 19:00 in UTC: it is a Monday run.
    after = _utc(2026, 11, 26, 0, 0)  # a Thursday
    got = schedules.next_run(
        "weekly", after=after, time_of_day="02:00", weekdays=[0], timezone="Asia/Jakarta"
    )
    assert got == _utc(2026, 11, 29, 19, 0)
    assert got.weekday() == 6  # Sunday in UTC, Monday where it was asked for
    # West of UTC the other way: Sunday 22:00 in Los Angeles is Monday in UTC.
    got = schedules.next_run(
        "weekly", after=after, time_of_day="22:00", weekdays=[6], timezone="America/Los_Angeles"
    )
    assert got == _utc(2026, 11, 30, 6, 0)


def test_a_zone_that_changes_its_clocks_keeps_the_wall_clock_time() -> None:
    # 09:00 in Berlin is 07:00 UTC in summer and 08:00 UTC in winter.
    summer = schedules.next_run(
        "daily", after=_utc(2026, 7, 1, 0, 0), time_of_day="09:00", timezone="Europe/Berlin"
    )
    winter = schedules.next_run(
        "daily", after=_utc(2026, 12, 1, 0, 0), time_of_day="09:00", timezone="Europe/Berlin"
    )
    assert (summer.hour, winter.hour) == (7, 8)


def test_an_interval_is_not_moved_by_a_zone() -> None:
    after = _utc(2026, 11, 26, 12, 0)
    got = schedules.next_run("interval", after=after, interval_hours=6, timezone="Asia/Jakarta")
    assert got == _utc(2026, 11, 26, 18, 0)


def test_the_latest_slot_is_found_in_the_zone() -> None:
    sched = SimpleNamespace(
        cadence="daily",
        interval_hours=None,
        time_of_day="02:00",
        weekdays=None,
        timezone="Asia/Jakarta",
    )
    served = _utc(2026, 11, 20, 19, 0)
    # Found late on the 26th at 20:30 UTC: the run it is late for is 19:00 that day.
    assert schedules.latest_slot(sched, served, _utc(2026, 11, 26, 20, 30)) == _utc(
        2026, 11, 26, 19, 0
    )
    # …and before 19:00, yesterday's.
    assert schedules.latest_slot(sched, served, _utc(2026, 11, 26, 18, 0)) == _utc(
        2026, 11, 25, 19, 0
    )


def test_the_cadence_names_its_zone() -> None:
    sched = SimpleNamespace(
        cadence="weekly",
        interval_hours=None,
        time_of_day="02:00",
        weekdays=[0, 3],
        timezone="Asia/Jakarta",
    )
    assert schedules.describe(sched) == "weekly on Mon, Thu at 02:00 Asia/Jakarta"
    sched.timezone = "UTC"
    sched.cadence = "daily"
    assert schedules.describe(sched) == "daily at 02:00 UTC"


def _body(**over) -> dict:
    return {
        "name": "Nightly",
        "profile": "full",
        "intensity": "passive",
        "checks": None,
        "rate_per_second": None,
        "use_nuclei": False,
        "options": {},
        "cadence": "daily",
        "interval_hours": None,
        "time_of_day": "02:00",
        "weekdays": None,
        **over,
    }


def test_a_schedule_is_utc_unless_it_names_a_zone_and_a_name_that_is_none_is_refused() -> None:
    assert ScanScheduleIn(**_body()).timezone == "UTC"
    assert ScanScheduleIn(**_body(timezone="Asia/Jakarta")).timezone == "Asia/Jakarta"
    with pytest.raises(ValueError, match="not a time zone"):
        ScanScheduleIn(**_body(timezone="Mars/Olympus"))
    with pytest.raises(ValueError):
        ScanScheduleIn(**_body(timezone="../../etc/passwd"))
    # An interval has no time of day: its zone says nothing and is not kept.
    every = ScanScheduleIn(
        **_body(cadence="interval", interval_hours=6, time_of_day=None, timezone="Asia/Jakarta")
    )
    assert every.timezone == "UTC"


def test_changing_the_zone_is_changing_when_it_runs() -> None:
    assert "timezone" in schedules.APPROVED_FIELDS
