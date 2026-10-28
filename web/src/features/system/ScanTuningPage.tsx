import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  ErrorState,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  Switch,
  TableSkeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { WordlistCategory, Wordlists } from "@/lib/types_ext";

const PLACEHOLDER: Record<string, string> = {
  dir: "/private/",
  sensitive_file: "/config.bak",
  redirect_param: "returnUrl",
  reflection_param: "comment",
};

/** Admin-only page to extend or trim the probe lists every scan uses. More
 *  entries → more varied requests and broader coverage. */
export function ScanTuningPage() {
  const { can } = useAuth();
  const canManage = can("system:manage");
  const query = useQuery({
    queryKey: ["scan-wordlists"],
    queryFn: () => api.get<Wordlists>("/system/scan-wordlists"),
  });

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Scan tuning"
        description="The directory, file and parameter lists every scan probes. Extend a list to widen coverage, or disable a built-in you don't want sent. Changes apply to the next scan."
      />
      <PageBody className="space-y-3">
        {query.isPending ? (
          <TableSkeleton rows={4} cols={3} />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          query.data.categories.map((cat) => (
            <CategoryPanel key={cat.category} cat={cat} canManage={canManage} />
          ))
        )}
      </PageBody>
    </div>
  );
}

function CategoryPanel({ cat, canManage }: { cat: WordlistCategory; canManage: boolean }) {
  const qc = useQueryClient();
  const [value, setValue] = useState("");
  const [signature, setSignature] = useState("");
  const invalidate = () => qc.invalidateQueries({ queryKey: ["scan-wordlists"] });

  const add = useMutation({
    mutationFn: () =>
      api.post("/system/scan-wordlists", {
        category: cat.category,
        value: value.trim(),
        signature: cat.category === "sensitive_file" && signature.trim() ? signature.trim() : null,
      }),
    onSuccess: () => {
      setValue("");
      setSignature("");
      invalidate();
      toast("Added to the list", { tone: "success" });
    },
    onError: (e) => toast("Couldn't add", { tone: "error", description: (e as ApiError).message }),
  });
  const toggle = useMutation({
    mutationFn: (v: { id: string; enabled: boolean }) =>
      api.patch(`/system/scan-wordlists/${v.id}`, { enabled: v.enabled }),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/system/scan-wordlists/${id}`),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't remove", { tone: "error", description: (e as ApiError).message }),
  });

  const customValues = new Set(cat.entries.map((e) => e.value));
  const defaultsShown = cat.defaults;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Probe list"
        title={cat.label}
        actions={
          <Badge tone="outline" mono>
            {cat.effective.length} active
          </Badge>
        }
      />
      <PanelBody className="space-y-3">
        {canManage && (
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (value.trim()) add.mutate();
            }}
          >
            <Input
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={PLACEHOLDER[cat.category] ?? "value"}
              className="w-56 font-mono text-xs"
            />
            {cat.category === "sensitive_file" && (
              <Input
                value={signature}
                onChange={(e) => setSignature(e.target.value)}
                placeholder="body signature (optional)"
                className="w-56 text-xs"
              />
            )}
            <Button type="submit" size="sm" variant="primary" loading={add.isPending} disabled={!value.trim()}>
              <Plus /> Add
            </Button>
          </form>
        )}

        {/* Operator-added entries (toggle / delete). */}
        {cat.entries.length > 0 && (
          <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
            {cat.entries.map((e) => (
              <div key={e.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
                <span className="flex items-center gap-2 font-mono text-xs text-fg">
                  {e.value}
                  {e.signature && <Badge tone="outline" mono>sig: {e.signature}</Badge>}
                  {!e.enabled && <Badge tone="outline">disabled</Badge>}
                </span>
                {canManage && (
                  <span className="flex items-center gap-2">
                    <Switch
                      checked={e.enabled}
                      onCheckedChange={(enabled) => toggle.mutate({ id: e.id, enabled })}
                    />
                    <Button size="sm" variant="ghost" onClick={() => remove.mutate(e.id)} aria-label="Remove">
                      <Trash2 />
                    </Button>
                  </span>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Built-in defaults, shown compactly; disable one by adding it above as disabled. */}
        <div>
          <div className="label-mono mb-1.5">Built-in ({defaultsShown.length})</div>
          <div className="flex flex-wrap gap-1">
            {defaultsShown.map((d) => {
              const overridden = customValues.has(d);
              const active = cat.effective.includes(d);
              return (
                <Badge
                  key={d}
                  tone="outline"
                  mono
                  className={!active ? "line-through opacity-50" : overridden ? "opacity-70" : ""}
                >
                  {d}
                </Badge>
              );
            })}
          </div>
        </div>
      </PanelBody>
    </Panel>
  );
}
