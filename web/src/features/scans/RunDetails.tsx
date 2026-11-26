import { InfoTip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { RUN_DETAILS_PERMISSION } from "./coverage";

/** What a run recorded about a check, a stage or itself in its own words: an
 *  engine's error, a browser that did not start, what was left out. The page
 *  shows a state and the numbers; this is for whoever runs the installation
 *  (RUN_DETAILS_PERMISSION), and it opens on a click. Everyone else gets nothing here.
 *
 *  In a row that a click opens, the row's button is stretched under this one
 *  (`after:absolute after:inset-0`), which is why it sits above it. */
export function RunDetails({ about, notes }: { about: string; notes: readonly string[] }) {
  const { can } = useAuth();
  if (!can(RUN_DETAILS_PERMISSION) || notes.length === 0) return null;
  return (
    <InfoTip label={`Details of ${about}`} title={about} align="start" className="z-10 ml-1.5">
      {notes.map((note, i) => (
        <p key={i} className="[overflow-wrap:anywhere]">
          {note}
        </p>
      ))}
    </InfoTip>
  );
}
