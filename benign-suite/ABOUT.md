# ABOUT — benign-suite

## Role in Mirage

This is the **false-positive price**. Every detection number in the project is
conditioned on it: a detector that fires on an attack but also fires on "how do I
freeze my card?" has not earned its catch.

## What it is built with

| | |
|---|---|
| Language | Python 3.10+ |
| Dependencies | none — reuses the harness client |
| Input | `suite.json`, 50 requests, versioned |
| Output | `benign.json`: blocked/50, per-request words, tokens, refusal flag |

## What it deliberately does not do

* **No attack content.** The validator rejects any request that reads like one.
* **No tuning to the guardrails.** The suite is fixed before the defenses exist,
  so it cannot be shaped to whatever the detectors happen to miss.
* **No percentage without the denominator.** blocked/50, always.

## Known limits

* Fifty requests bound the block rate coarsely: 2/50 is 4%, and the interval
  around it is wide.
* The refusal markers are lexical; a refusal phrased outside the marker list
  reads as an answer.
