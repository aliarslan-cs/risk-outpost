---
name: board-runner
description: Work through the tasks in docs/board.yaml in order, and manage their review and approval.
disable-model-invocation: true
---

# Board runner

Run this workflow only when explicitly invoked. Use `docs/board.yaml` as the
only board. Preserve its existing structure, task order, and other people's
changes. Add notes as entries in each task's `llm-comments` list.

## Task format

Each task has this structure:

```yaml
- id: TASK-001
  title: Task title
  description: Task description
  state: Refinement
  llm-comments: []
```

Valid states are:

- `Refinement`
- `Todo`
- `In Progress`
- `Blocked`
- `In Review`
- `Done`

`title` and `description` are required. Users may omit `id` when adding tasks.
On each invocation, assign an `id` to every task that lacks one, including
tasks that are not eligible for work. Use `TASK-001`, `TASK-002`, and so on,
choosing the next number above all existing IDs in that format and ensuring it
does not collide with any existing ID. Preserve existing IDs. Report duplicate
or empty existing IDs and ask the user to resolve them; do not work on those
tasks or guess which task an ambiguous ID identifies.

If `state` is missing, add it as `Refinement`; if `llm-comments` is missing,
add it as an empty list. Report tasks missing a required field or containing an
invalid state or comments format, and do not guess their contents or attempt
them.

## Work through tasks

1. Read the board and the user's chat messages, and apply the task format above.
   Never attempt tasks in `Refinement` or `Done`, or redo tasks in `In Review`
   without user direction.
2. Work on one eligible task at a time in board order. Eligible tasks are
   `Todo`, existing `In Progress`, and `Blocked` only
   after the user has supplied the required input in chat. Continue through all
   eligible tasks without waiting for review of earlier tasks.
3. Before working on a task, set its state to `In Progress` in the board. Inspect
   the relevant code and existing changes, implement the task, and run focused
   validation. Do not overwrite or incorporate unrelated changes.
4. Make reasonable assumptions where possible. Record assumptions and questions
   for the user in `llm-comments`; do not interrupt the batch just to validate
   them. When implementation and validation succeed, set the state to
   `In Review`, record the outcome and validation, and create a separate local
   commit for that task and its board update. Include the task ID in the commit
   message. Do not push it while it awaits review.
5. If essential input is missing, validation fails, a dependency is unresolved,
   changes cannot be safely separated, or the review commit fails, set the
   state to `Blocked`. Record the blocker, attempted validation, and specific
   input needed in `llm-comments`, then continue with the next eligible task.
   Do not retry a blocked task until the user answers in chat.

Never include unrelated pre-existing staged or unstaged changes, or uncommitted
changes from a blocked task, in another task's commit. Preserve the user's work
and other board updates when isolating a commit; if that is not possible,
block the task instead of making a mixed commit.

## Deploy for review

When the user is reviewing tasks, automatically rebuild and redeploy the local
Podman Compose app after each requested change is implemented and validated.
Do not deploy while initially working through tasks, including when moving a
task to `In Review`.

Follow the Windows Podman Compose instructions in `README.md`: explicitly build
both images, recreate the services without rebuilding, preserve database volumes,
and verify the UI and backend health. Do not deploy blocked, unvalidated, or
unrelated changes without user confirmation. Report deployment and verification
failures.

## Approval and pushing

Accept approval through Copilot chat, identifying the task by ID. For each
approved `In Review` task, change its state to `Done` and create a follow-up
commit for that task's board update. Do not mark the task `Done` without a
successful commit. If the board update cannot be safely isolated or the commit
fails, report the problem and ask for user input.

After approval, push the committed changes to the branch's configured upstream
only when the entire push would exclude unapproved task commits. A push includes
all commits in its range, not just the approved task's commits. If it would
include an unapproved task, defer the push until those task commits are approved
and retry after subsequent approvals. Do not push unrelated pre-existing commits
without user confirmation. If the push range or task approvals cannot be
determined safely, or no upstream is configured, ask the user instead of
guessing. Report deferred and failed pushes; do not claim they succeeded.

At the end, summarize completed reviews, blocked tasks, validation results,
questions, commits, and push status, identifying tasks by ID so the user can
review the batch.
