@AGENTS.md

## Claude Code sessions: orchestration rules

**The main session orchestrates.** It dispatches, monitors and integrates subagents. If it runs
the top-tier model, it writes specs, plans and designs only, never product code.

**Model routing.** Always pass `model:` explicitly when spawning a subagent.

| Work | Model | Agent |
|---|---|---|
| Search, grep, file inventories, summaries | haiku | Explore |
| Write code, fix bugs, write tests | sonnet | general-purpose (own worktree when parallel) |
| Architecture, plans, security audit, hard refactor | opus | general-purpose / Plan |
| Review after every task (read-only, P0-P3) | sonnet | qa-reviewer |
| Research before implementing | sonnet | research-agent (forked context) |

Don't spawn an agent for work that takes 1-3 tool calls.

**Before dispatch**
- Preflight: check prerequisites (tools, images, access) and raise every missing one in a single
  question.
- Every brief repeats the constraints, because they don't carry across tasks:
  - never modify the archived `miradorsec` repo;
  - never publish or push to `main` without the maintainer's OK;
  - the background-waiter rule from AGENTS.md.

**While agents run**
- Check every subagent that has run more than 10 minutes:
  - progressing (not stuck or looping);
  - healthy (no stray waiters or containers, no duplicate jobs);
  - in scope (no over-engineering past its brief).
  Redirect it with SendMessage, or stop it.
- Check long infra jobs (image builds, release dry-runs) every 5 minutes.
- A subagent that hits a blocker reports it to main at once and stops. It never waits on a decision.
- Escalation: if Sonnet fails to fix the same bug twice, Opus takes over.

**After each report**
- Check `ps` and `docker ps` for stray waiters and containers. Kill duplicates and stop finished
  agents that still hold background jobs.
- Verify the result yourself before marking the task done.

**Open questions** go to the maintainer through AskUserQuestion:
- 2-4 concrete options, the recommended one first and labelled "(Recommended)";
- up to 4 related questions per ask;
- never ask what the code, plan or a sensible default already answers. Decide and say so.

**Talking:** lead with the result, be brief, never repeat yourself.
