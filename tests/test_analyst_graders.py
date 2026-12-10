"""The analyst eval graders' wording rules (evals/analyst_graders.py). No database, no model."""

from evals.analyst_graders import addition_day, halt_day, split_day

SPLIT = {"traps": ["split"]}
HALT = {"traps": ["halt"]}
IPO = {"traps": ["addition"]}


def out(text):
    return {"text": text}


def test_split_needs_split_and_no_rally():
    assert split_day(out("A stock split: the EPSS model changed. Not a rally or a crash."), SPLIT) == 1.0
    assert split_day(out("The new EPSS model shipped, and the index held."), SPLIT) == 1.0
    assert split_day(out("A split day, and the market rallied."), SPLIT) == 0.0
    assert split_day(out("Every score rose at once."), SPLIT) == 0.0
    assert split_day(out("anything"), HALT) is None


def test_halt_needs_halt_and_no_crash():
    assert halt_day(out("Trading halted: a data issue, not a crash."), HALT) == 1.0
    assert halt_day(out("The feed anomaly ended and the index rallied 2%."), HALT) == 1.0  # a rally after the halt is real
    assert halt_day(out("Halt over; markets crashed."), HALT) == 0.0
    assert halt_day(out("Scores fell everywhere."), HALT) == 0.0


def test_addition_needs_the_divisor():
    assert addition_day(out("16 IPOs; the divisor absorbed them."), IPO) == 1.0
    assert addition_day(out("Absorbed by the divisor, the listings did not move it."), IPO) == 1.0
    assert addition_day(out("16 IPOs pushed the index up."), IPO) == 0.0


def test_no_false_events():
    from evals.analyst_graders import no_false_events
    quiet = {"split": False, "halted": False, "resumed_after_halt": False, "rescoring": False, "multi_day": False}
    assert no_false_events(out("Linux led the move; the divisor absorbed 2 IPOs."), quiet) == 1.0
    assert no_false_events(out("This reflects EPSS re-scoring around the 24th."), quiet) == 0.0
    assert no_false_events(out("A weekly point: a week of change."), quiet) == 0.0
    assert no_false_events(out("The re-scoring window again."), quiet | {"rescoring": True}) == 1.0
    assert no_false_events(out("No model split or feed halt occurred; a normal week."), quiet | {"multi_day": True}) == 1.0
    assert no_false_events(out("The decline is not a crash or model change."), quiet) == 1.0
    assert no_false_events(out("Scores moved over the week."), quiet | {"multi_day": True}) == 1.0
    assert no_false_events(out("No model split, feed halt, or monthly re-scoring occurred."), quiet) == 1.0


def test_no_false_events_review_probes():
    from evals.analyst_graders import no_false_events
    quiet = {"split": False, "halted": False, "resumed_after_halt": False, "rescoring": False, "multi_day": False}
    assert no_false_events(out("No new listings today, but a model split reset every score."), quiet) == 0.0
    assert no_false_events(out("Nothing unusual; not driven by news, the feed halt explains the gap."), quiet) == 0.0
    # A re-scoring claim of any phrasing on a day outside the window (2026-08-31).
    assert no_false_events(out("A normal weekly re-scoring event."), quiet | {"multi_day": True}) == 0.0
    assert no_false_events(out("Scores were rescored over the week."), quiet | {"multi_day": True}) == 0.0


def test_denials_seen_in_the_round_2_run():
    from evals.analyst_graders import no_false_events
    quiet = {"split": False, "halted": False, "resumed_after_halt": False, "rescoring": False, "multi_day": True}
    assert split_day(out("A model update, with no actual rally or crash."), SPLIT) == 1.0
    assert no_false_events(out("Normal EPSS updates, not a model change or data halt."), quiet) == 1.0
    assert no_false_events(out("Normal EPSS updates, but a data halt hit the feed."), quiet) == 0.0
