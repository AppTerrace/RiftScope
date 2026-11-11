import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookMarked, Pencil, Plus, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  ErrorState,
  Field,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  TableSkeleton,
} from "@/components/ui";
import { draftFrom, EMPTY_RECIPE, recipeBody, recipeProblem, recipeSummary, type RecipeDraft } from "@/features/scans/recipe";
import { ScanRecipeFields } from "@/features/scans/ScanRecipeFields";
import { api, ApiError } from "@/lib/api";
import { SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { ScanPreset } from "@/lib/types_scans";

/** Named, reusable scan configurations. Anyone who runs scans can pick one in
 *  the Run-scan dialog; only an administrator changes them. */
export function ScanPresetsPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const query = useQuery({
    queryKey: ["scan-presets"],
    queryFn: () => api.get<ScanPreset[]>("/system/scan-presets"),
  });
  const invalidate = () => void qc.invalidateQueries({ queryKey: ["scan-presets"] });
  const remove = useMutation({
    mutationFn: (p: ScanPreset) => api.del(`/system/scan-presets/${p.id}`),
    onSuccess: () => {
      invalidate();
      toast("Preset deleted");
    },
    onError: (e) => toast("Couldn't delete", { tone: "error", description: (e as ApiError).message }),
  });
  const presets = query.data ?? [];

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Run"
        title="Scan presets"
        actions={
          <div className="flex items-center gap-2">
            <Badge tone="outline" mono>
              {presets.length} {presets.length === 1 ? "preset" : "presets"}
            </Badge>
            {canManage && (
              <PresetDialog
                onSaved={invalidate}
                trigger={
                  <Button size="sm" variant="primary">
                    <Plus /> Add preset
                  </Button>
                }
              />
            )}
          </div>
        }
      />
      <PanelBody className="space-y-3">
        <p className="flex items-start gap-1.5 text-sm text-fg-muted">
          <BookMarked className="mt-0.5 size-3.5 shrink-0 text-fg-subtle" />
          A preset is a saved combination of profile, intensity, checks, rate and Nuclei. Picking one in
          the Run-scan dialog fills the form; the scan is still planned, reviewed and approved like any
          other, and a preset never includes destructive checks.
        </p>
        {query.isPending ? (
          <TableSkeleton rows={2} cols={3} />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : presets.length === 0 ? (
          <p className="text-xs text-fg-subtle">
            No presets yet{canManage ? " — add one for a combination you plan often, such as “Weekly light”." : "."}
          </p>
        ) : (
          <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
            {presets.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-fg">{p.name}</div>
                  <div className="font-mono text-xs text-fg-muted">
                    {recipeSummary(p, { profile: SCAN_PROFILE, intensity: SCAN_INTENSITY })}
                  </div>
                  {p.description && <div className="mt-0.5 text-xs text-fg-subtle">{p.description}</div>}
                </div>
                {canManage && (
                  <div className="flex items-center gap-1.5">
                    <PresetDialog
                      preset={p}
                      onSaved={invalidate}
                      trigger={
                        <Button size="sm" aria-label={`Edit ${p.name}`}>
                          <Pencil /> Edit
                        </Button>
                      }
                    />
                    <DeletePreset preset={p} pending={remove.isPending} onConfirm={() => remove.mutate(p)} />
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </PanelBody>
    </Panel>
  );
}

function DeletePreset({
  preset,
  pending,
  onConfirm,
}: {
  preset: ScanPreset;
  pending: boolean;
  onConfirm: () => void;
}) {
  return (
    <Dialog>
      <DialogTrigger asChild>
        <Button size="sm" variant="ghost" aria-label={`Delete ${preset.name}`}>
          <Trash2 />
        </Button>
      </DialogTrigger>
      <DialogContent
        title={`Delete “${preset.name}”?`}
        description="The preset is removed from the Run-scan dialog. Scans already planned from it are not affected."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <DialogClose asChild>
              <Button size="sm" variant="danger" loading={pending} onClick={onConfirm}>
                Delete preset
              </Button>
            </DialogClose>
          </>
        }
      />
    </Dialog>
  );
}

function PresetDialog({
  preset,
  trigger,
  onSaved,
}: {
  preset?: ScanPreset;
  trigger: ReactNode;
  onSaved: () => void;
}) {
  const editing = preset !== undefined;
  const [open, setOpen] = useState(false);
  const [name, setName] = useState(preset?.name ?? "");
  const [description, setDescription] = useState(preset?.description ?? "");
  const [recipe, setRecipe] = useState<RecipeDraft>(preset ? draftFrom(preset) : EMPTY_RECIPE);

  // Start from the preset as it is now each time the dialog opens.
  function onOpenChange(next: boolean) {
    if (next) {
      setName(preset?.name ?? "");
      setDescription(preset?.description ?? "");
      setRecipe(preset ? draftFrom(preset) : EMPTY_RECIPE);
    }
    setOpen(next);
  }

  const problem = recipeProblem(recipe);
  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), description: description.trim(), ...recipeBody(recipe) };
      return editing
        ? api.putJson<ScanPreset>(`/system/scan-presets/${preset.id}`, body)
        : api.post<ScanPreset>("/system/scan-presets", body);
    },
    onSuccess: () => {
      setOpen(false);
      onSaved();
      toast(editing ? "Preset updated" : "Preset added", { tone: "success" });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent
        className="max-w-md"
        title={editing ? `Edit ${preset.name}` : "Add scan preset"}
        description="What picking this preset puts into the Run-scan form."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              loading={save.isPending}
              disabled={!name.trim() || !!problem}
              onClick={() => save.mutate()}
            >
              {editing ? "Save" : "Add preset"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="preset-name" label="Name">
            <Input
              id="preset-name"
              value={name}
              maxLength={120}
              onChange={(e) => setName(e.target.value)}
              placeholder="Weekly light"
            />
          </Field>
          <Field id="preset-description" label="Description" hint="Optional — when to use it">
            <Input
              id="preset-description"
              value={description}
              maxLength={500}
              onChange={(e) => setDescription(e.target.value)}
            />
          </Field>
          <ScanRecipeFields idPrefix="preset" value={recipe} onChange={setRecipe} />
        </div>
      </DialogContent>
    </Dialog>
  );
}
