import type { AiLevel } from "@/lib/types_ext";

/** The four AI levels, least to most: how much of the AI agents' work a
 *  model does. What each one adds is said once, here. */
export const AI_LEVELS: { value: AiLevel; label: string; aside: string }[] = [
  { value: "none", label: "No AI", aside: "no agent asks a model" },
  { value: "less", label: "Less", aside: "a model plans: rounds, scans, specifications, input tests" },
  {
    value: "half",
    label: "Half",
    aside:
      "and rates High, Critical and unconfirmed findings, reviews apps, summarises reports, orders a scan's deeper tests, answers questions (Ask)",
  },
  { value: "full", label: "Full", aside: "every agent, for every finding; orders all of a scan's tests" },
];

export const aiLevelLabel = (level: string): string => AI_LEVELS.find((l) => l.value === level)?.label ?? level;

/** The levels a project may choose under an installation at `most`. */
export const aiLevelsUpTo = (most: AiLevel) => AI_LEVELS.slice(0, AI_LEVELS.findIndex((l) => l.value === most) + 1);

/** Whether a model answers in this mode: the level means something only then. */
/** Whether a mode, as the API or an older record names it, is the hosted
 *  one. ("anthropic" is its older name: a proposal stored before the rename
 *  may still say it.) */
export const isHosted = (mode: string): boolean => mode === "hosted" || mode === "anthropic";

export const modelAnswers = (mode: string): boolean => isHosted(mode) || mode === "self_hosted";
