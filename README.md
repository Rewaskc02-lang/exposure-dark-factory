# Exposure

Rewas Khatri · Solo · Dark Factory Hackathon · December 2026

Which systems should get the next maintenance window? A release can fix a problem on one deployment and make no difference to the rest of the fleet. Exposure is a patch-planning project for a synthetic fleet. A feed reports releases and advisories, a scanner reports the packages running on each deployment, and the operations team has a limited amount of time for upgrades.

## Start with one decision

Compare the first plan (`721d344`) with its revision (`6593bb9`). In the first version, a restored backup could have remembered a caller’s current token while forgetting a retired one. The reviewer gave the planner an example that distinguished the two cases. The revised plan requires a round trip that tries to reuse the retired token.

The change is easy to inspect locally.

```sh
git diff 721d344 6593bb9 -- PLAN.md
```

[FACTORY.md](FACTORY.md) explains how the five BAND seats work together. The [organizer’s guide](https://github.com/band-ai/starfield-buildathon-2026/blob/eaa253c6a54a2c5bb65bc094519f5508f76f1979/docs/participant-guide.md) describes the isolated benchmark and how to interpret a stage claim.

## Run Stage 1

Follow [the Docker instructions](stage-1/RUN.md). The service implements the Stage 1 HTTP API for a synthetic fleet, including release and scan ingestion, exposure tracking, a daily plan, and state export and import. The reset and transfer routes are for the isolated benchmark. Keep the service local and use the synthetic fixtures.

The Delivery Manager closed the room's Stage 1 delivery at `c36474f`. An isolated run of the organizer's published harness passed all eight Stage 1 checks. The final review still found gaps in state-import validation and proof at maximum load. The report is in [verification/stage-1.json](verification/stage-1.json). Higher stages were not built in this entry.
