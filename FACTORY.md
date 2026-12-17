# Five seats, two independent reviews

## What changed after the first attempt

An earlier practice build passed two of eight public checks. A later attempt stalled during planning. Those attempts are separate from the run documented here. The new room began with an empty Git tree at `84aecab`. All seats share one checkout so the reviewer can check exactly which commit the author means. This makes the handoff simple but limits how much work can happen in parallel. Only one author should be writing at a time.

## How to reproduce the setup

Create a fresh BAND room. Give the five seats separate identities, clear any previously saved working memory, and assign the corresponding files from `mandates/`. Use Codex with `gpt-5.6-luna` at high effort. Give each seat the same workspace with write access limited to that workspace. Within it, create an empty Git repository called `result` with an empty initial commit on main, then switch to a new branch called `exposure-entry`. Keep the organizer kit outside that checkout.

| Seat | Responsibility | Evidence to hand off |
| --- | --- | --- |
| Delivery Manager | Assign the task and settle who owns each step | Full requirements, checkout path and exact revision |
| Plan Author | Translate the requirements into small units of work | Committed plan with precise acceptance checks |
| Plan Reviewer | Look for a case the plan would allow but the spec forbids | Counterexample or review decision tied to the commit |
| Code Author | Implement the reviewed units and exercise them | Original commits and observed checks |
| Code Reviewer | Independently challenge the implementation | Reproduction steps, verdict and any remaining gaps |

Add all seats before the first task. Give only the manager the current specification and the location of the checkout. The manager sends the task and specification directly to each assignee. For Stage 1, the first message set the scope and the next three carried the specification. A missing part makes a handoff incomplete. Reviewers address findings directly to the author. The manager tracks the revision under review and closes the stage with a report.

Between the task and the manager’s report, the operator observes. After the report, check that the working tree is clean and that HEAD matches the reported revision. Use the organizer’s isolated runner to check that exact version. Preserve the report alongside the revision. Keep earlier folders frozen when a new specification arrives.

## The review that changed the plan

The first plan described how to copy state into a new instance. The reviewer asked what happened if the system began with a token, rotated it, exported its data, and then restored that data elsewhere. If the export stored only active tokens, someone could reuse the first one.

At 10:16:35 UTC on 17 December, the reviewer sent four findings to the planner. The revised plan at `6593bb9` calls for preserving retired tokens and caller identity, checking the origin of imported data, testing a hard stop immediately after an acknowledged write, and timing startup and requests against a fully specified workload. The planner committed that change 72 seconds after the review message. This is evidence of a design change. Runtime behavior needs its own test evidence.

The next review found that the plan used one timing limit for every operation. A reset that took two seconds would have been rejected even though the specification allows ten. The same review asked how an export from one instance could be verified by a fresh instance. Commit `fea161b` separates the two time budgets and adds a cross-instance check. The fixed verification material described in that plan is meant for a synthetic benchmark. It should not be treated as a production secret.

## What the room delivered

The Code Author committed the service in layers. After the initial runtime and API commits, the Code Reviewer measured the implementation and found that the request limit could reject the service's own large export. The author removed that static cap in `c36474f`. The Delivery Manager closed the stage there while review findings remained open. The isolated public benchmark subsequently passed 8 of 8 checks on that exact commit. The reviewer had also found incomplete validation of restored exposure and plan records. The review did not establish throughput and latency across the full documented workload. A later author revision appears in the transcript because it was posted after the manager closed the run.

The author loaded standing instructions on test-driven development, Git workflow, and security during the run. The read portions are under [mandates/reference/](mandates/reference/). The room transcript also includes the relevant tool results.

## Time and model usage

From the first seat reply at 15:38:46 IST through the last seat message at 16:20:07 IST, the room took 41 minutes and 21 seconds. The organizer's tool counted 714,664 input tokens, 27,510,837 cache-read tokens and 173,006 output tokens over five Codex seats, including the follow-up recorded in the transcript. It excluded operator and platform review sessions. Codex ran through account authentication. A separate per-run cash charge was not available.

[usage.json](usage.json) records the measured usage. [room.json](room.json) is the full session export.
