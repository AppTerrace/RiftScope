import {
  Bot,
  ClipboardCheck,
  FileSearch,
  FileText,
  Radar,
  Route,
  ShieldAlert,
  Smartphone,
  TextCursorInput,
  Wrench,
} from "lucide-react";

import type { AgentKind } from "@/lib/types_ext";

/** Each agent's mark, wherever the AI agents page names it. */
export const AGENT_ICON: Record<AgentKind, typeof Bot> = {
  spec: FileSearch,
  planner: Radar,
  triage: ShieldAlert,
  reporter: FileText,
  remediation: Wrench,
  apk_review: Smartphone,
  compliance: ClipboardCheck,
  input_tests: TextCursorInput,
  round_designer: Route,
  design_brief: FileSearch,
};
