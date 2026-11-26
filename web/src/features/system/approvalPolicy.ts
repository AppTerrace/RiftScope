import type { SecondApprover } from "@/lib/types_ext";

/** Who may approve a plan, in the words every page uses: the choice, and the
 *  line that says how it stands. */
export const APPROVAL_POLICY: Record<SecondApprover, { label: string; line: string }> = {
  off: {
    label: "One approver",
    line: "One approver per plan, who may be the person who asked.",
  },
  destructive: {
    label: "A second person when a plan changes the target",
    line: "A plan that changes the target needs someone other than the person who asked; others need one approver.",
  },
  always: {
    label: "Always a second person",
    line: "Every plan is approved by someone other than the person who asked.",
  },
};

export const APPROVAL_POLICY_ORDER: SecondApprover[] = ["off", "destructive", "always"];
