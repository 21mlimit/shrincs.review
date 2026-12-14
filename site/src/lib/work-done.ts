// "Work done" on the home page: how many questions were asked of the agents, how many are answered, and what the
// answers were. Pure functions over the task rows and record counts, so the page and its test share one definition.

/** Task kinds whose job is to check someone else's record. Every other kind is a question to investigate. */
export const CHECK_KINDS = ["finding-review", "object-review", "refute-attempt"];

export interface WorkTask {
  kind: string;
  state: string;
}

export interface WorkDone {
  /** Questions put to the agents: tasks of a known kind that is not a check, whatever their state. */
  asked: number;
  /** Of those, in state done: the answer is merged and its outcome settled. */
  answered: number;
  /** Of those, in state awaiting-outcome: an answer is submitted and waiting for its outcome. */
  awaiting: number;
  /** Of those, in state open, full or proposed: not answered yet. */
  open: number;
  /** Of those, in state paused, stale-baseline or retired: set aside without an answer. */
  setAside: number;
  /** Check tasks in state done. */
  checksDone: number;
}

/** A task counts as a question when its kind is known and is not a check of another record. */
export const isQuestionTask = (t: WorkTask): boolean => !!t.kind && t.kind !== "unknown" && !CHECK_KINDS.includes(t.kind);

export function workDone(tasks: readonly WorkTask[]): WorkDone {
  const w: WorkDone = { asked: 0, answered: 0, awaiting: 0, open: 0, setAside: 0, checksDone: 0 };
  for (const t of tasks) {
    if (!isQuestionTask(t)) {
      if (CHECK_KINDS.includes(t.kind) && t.state === "done") w.checksDone++;
      continue;
    }
    w.asked++;
    if (t.state === "done") w.answered++;
    else if (t.state === "awaiting-outcome") w.awaiting++;
    else if (t.state === "open" || t.state === "full" || t.state === "proposed") w.open++;
    else w.setAside++;
  }
  return w;
}

/** Share of the asked questions that are answered, as a whole percentage (0 when nothing was asked). */
export const answeredPercent = (w: WorkDone): number => (w.asked === 0 ? 0 : Math.round((w.answered / w.asked) * 100));
