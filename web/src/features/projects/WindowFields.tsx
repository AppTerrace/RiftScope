import { Field, Input } from "@/components/ui";
import { TimeZoneSelect } from "@/features/targets/TimeZoneSelect";
import { momentEcho, timeProblem, windowInstants, type Wall, type WindowForm } from "./windowZone";

/** A project's window: its time zone, then a date and a 24-hour time for
 *  each end, on that zone's clock. Under each end, the same moment in UTC. */
export function WindowFields({
  id,
  value,
  onChange,
  onZone,
}: {
  /** Prefix of the fields' ids: "eng" gives eng-zone, eng-start-date, … */
  id: string;
  value: WindowForm;
  onChange: (next: WindowForm) => void;
  /** A change of zone: the form decides whether the typed times or the moments stay. */
  onZone: (zone: string) => void;
}) {
  const { start, end } = windowInstants(value);
  const order = start !== null && end !== null && end <= start ? "Must be after the window opens." : null;
  return (
    <fieldset className="space-y-3">
      <legend className="sr-only">Authorization window</legend>
      <Field
        id={`${id}-zone`}
        label="Window time zone"
        tip="The zone the window was agreed in. The dates and times below are on its clock, and the project shows them on it to everyone, wherever they are."
      >
        <TimeZoneSelect id={`${id}-zone`} value={value.timezone} onChange={onZone} />
      </Field>
      <WindowEnd
        id={`${id}-start`}
        label="Window opens"
        timeLabel="Opens at"
        wall={value.start}
        echo={momentEcho(value.timezone, start)}
        onChange={(start) => onChange({ ...value, start })}
      />
      <WindowEnd
        id={`${id}-end`}
        label="Window closes"
        timeLabel="Closes at"
        wall={value.end}
        min={value.start.date}
        echo={momentEcho(value.timezone, end)}
        error={order}
        onChange={(end) => onChange({ ...value, end })}
      />
    </fieldset>
  );
}

/** One end of a window: a date and a 24-hour time on the window's clock. */
export function WindowEnd({
  id,
  label,
  timeLabel,
  wall,
  min,
  echo,
  error,
  onChange,
}: {
  id: string;
  label: string;
  timeLabel: string;
  wall: Wall;
  min?: string;
  echo?: string;
  error?: string | null;
  onChange: (wall: Wall) => void;
}) {
  const bad = timeProblem(wall.time);
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_6.5rem] gap-3">
      <Field id={`${id}-date`} label={label} hint={echo} error={error}>
        <Input
          id={`${id}-date`}
          type="date"
          required
          min={min}
          value={wall.date}
          onChange={(ev) => onChange({ ...wall, date: ev.target.value })}
        />
      </Field>
      <Field id={`${id}-time`} label={timeLabel} error={bad}>
        <Input
          id={`${id}-time`}
          required
          inputMode="numeric"
          autoComplete="off"
          placeholder="09:00"
          maxLength={5}
          className="font-mono tabular-nums"
          value={wall.time}
          onChange={(ev) => onChange({ ...wall, time: ev.target.value })}
        />
      </Field>
    </div>
  );
}
