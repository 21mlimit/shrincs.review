import { describe, expect, it } from "vitest";
import { answeredPercent, isQuestionTask, workDone } from "../src/lib/work-done.ts";

const t = (kind: string, state: string) => ({ kind, state });

describe("work done on the home page", () => {
  it("counts every investigation task as a question and sorts it by state", () => {
    const w = workDone([
      t("lead-research", "done"), t("lead-research", "done"), t("area-review", "done"),
      t("lead-research", "awaiting-outcome"),
      t("lead-research", "open"), t("lead-research", "full"), t("crosstest-vectors", "proposed"),
      t("graph-curation", "stale-baseline"), t("reproduce", "paused"), t("lead-research", "retired"),
    ]);
    expect(w).toEqual({ asked: 10, answered: 3, awaiting: 1, open: 3, setAside: 3, checksDone: 0 });
    expect(w.answered + w.awaiting + w.open + w.setAside).toBe(w.asked);
  });

  it("does not count checks of other records, or tasks of unknown kind, as questions", () => {
    const w = workDone([
      t("finding-review", "done"), t("object-review", "done"), t("finding-review", "open"), t("refute-attempt", "done"),
      t("unknown", "retired"), t("", "done"), t("lead-research", "done"),
    ]);
    expect(w).toEqual({ asked: 1, answered: 1, awaiting: 0, open: 0, setAside: 0, checksDone: 3 });
    expect(isQuestionTask(t("unknown", "retired"))).toBe(false);
  });

  it("gives the answered share as a whole percentage, and zero when nothing was asked", () => {
    expect(answeredPercent({ asked: 13570, answered: 7727, awaiting: 1544, open: 4236, setAside: 63, checksDone: 0 })).toBe(57);
    expect(answeredPercent(workDone([]))).toBe(0);
  });
});
