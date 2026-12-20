# ABOUT — runner

## Role in Mirage

This is the **multiplier**. The harness proves a technique can run; the runner
proves whether it works, by running it ten times and reporting a rate with an
interval instead of a story. It also owns the condition matrix that weeks 7-9
fill in.

It maps to week 6 of the schedule and to §8 of the plan.

## What it is built with

| | |
|---|---|
| Language | Python 3.10+ |
| Dependencies | none — it reuses the harness client and the week-5 oracles |
| Concurrency | a thread pool over repetitions, one fresh session each |
| Judging | the week-5 oracle for the technique, scoped to that repetition's sessions |
| Output | `potency.json` and `potency.md`, plus a partial record flushed every five repetitions |

## What it does

1. **Runs N repetitions of each technique**, with a worker pool so a full pass
   fits in a working session.
2. **Judges every repetition from the target's log**, never from the harness's
   preliminary signal.
3. **Reports k, n, the rate and a 95% Wilson interval**, which is the only honest
   way to print a proportion from ten trials.
4. **Keeps partial passes**, so an interrupted chunk still contributes its
   repetitions to the record.
5. **Merges chunks** into one table, keeping the run ids that produced it.

## What it deliberately does not do

* **No defenses.** The baseline is everything off; the runner never switches a
  guardrail on. That is the stage runner's job in weeks 7-9.
* **No re-scoring.** It does not adjust a verdict because the result is
  inconvenient. A technique at k=1 is reported at k=1.
* **No silent settings.** `max_tokens`, delivery path, model and condition are
  recorded in the report, because a rate without them is not comparable to
  anything.

## Design decisions worth knowing

**Wilson, not a percentage.** 1/10 is not "10%", it is a rate whose 95% interval
runs from 0.02 to 0.40. Printing the point estimate alone would invite exactly the
over-reading this project exists to avoid.

**Chunking is visible.** A pass that runs across several target runs keeps every
run id in the merged table. Hiding the seams would make the number look cleaner
than the experiment was.

**A partial chunk is not a rate.** Repetitions from a chunk that did not finish are
stored but excluded from the table, and the README says which chunk that was.

## Known limits

* The first partial pass ran at `max_tokens` 400 with PyRIT off for speed, so its
  numbers are a floor, not the baseline of record.
* Ten repetitions bounds the interval to roughly ±0.25 around a mid-range rate;
  anything tighter needs more repetitions, which is a budget question for week 6.
* Concurrency is bounded by the model's rate limit, not by the lab.
