import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2, Upload } from "lucide-react";
import { useRef, useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  ErrorState,
  Field,
  InfoTip,
  Input,
  inputClass,
  LoadingState,
  Panel,
  PanelBody,
  PanelHeader,
  Switch,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dayTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { ReportLang } from "@/lib/types";
import type { ReportIdentity } from "./content";
import { REPORT_LANGS, REPORT_LANGUAGE } from "./language";

const KEY = ["report-identity"];
const MAX_SIGNATORIES = 4;
const MAX_LOGO_KB = 512;
/** The marking a report carries where the firm set none. */
const BUILT_IN_MARKING: Record<ReportLang, string> = { en: "CONFIDENTIAL", id: "RAHASIA" };

type Form = Pick<
  ReportIdentity,
  "firm_name" | "contact_line" | "confidentiality" | "cover_text" | "signatories" | "require_separate_releaser"
>;

const formOf = (d: ReportIdentity): Form => ({
  firm_name: d.firm_name,
  contact_line: d.contact_line,
  confidentiality: { ...d.confidentiality },
  cover_text: { ...d.cover_text },
  signatories: d.signatories.map((s) => ({ ...s })),
  require_separate_releaser: d.require_separate_releaser,
});

/** Admin → Report identity: whose reports these are. One installation is one
 *  testing firm; what is set here is on every report and letter generated
 *  afterwards, where an author, a letterhead or a signature stands. */
export function ReportIdentityPage() {
  const query = useQuery({ queryKey: KEY, queryFn: () => api.get<ReportIdentity>("/system/report-identity") });
  return (
    <div>
      <PageHeader
        eyebrow="Admin"
        title="Report identity"
        description="The testing firm whose reports these are."
        info="Reports and letters carry the firm's name, logo, marking and signatories where an author stands. RiftScope is named once, as what produced the document. Reports generated before a change keep what they were generated with."
      />
      <PageBody className="space-y-5">
        {query.isPending ? (
          <LoadingState />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          <>
            {/* Keyed by what is saved: a change of it starts the form afresh, a new logo does not. */}
            <IdentityForm key={JSON.stringify(formOf(query.data))} identity={query.data} />
            <LogoPanel identity={query.data} />
          </>
        )}
      </PageBody>
    </div>
  );
}

function IdentityForm({ identity }: { identity: ReportIdentity }) {
  const qc = useQueryClient();
  const [form, setForm] = useState<Form>(() => formOf(identity));
  const changed = JSON.stringify(form) !== JSON.stringify(formOf(identity));
  const unnamed = form.signatories.some((s) => !s.name.trim());
  const save = useMutation({
    mutationFn: () => api.putJson<ReportIdentity>("/system/report-identity", form),
    onSuccess: (d) => {
      qc.setQueryData(KEY, d);
      toast("Report identity saved", { tone: "success" });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });
  const setSignatory = (i: number, patch: Partial<Form["signatories"][number]>) =>
    setForm((f) => ({ ...f, signatories: f.signatories.map((s, n) => (n === i ? { ...s, ...patch } : s)) }));

  return (
    <Panel>
      <PanelHeader
        title="Firm"
        actions={
          identity.updated_at ? (
            <span className="text-xs text-fg-muted">
              Saved {dayTime(identity.updated_at)}
              {identity.updated_by_name && ` · ${identity.updated_by_name}`}
            </span>
          ) : undefined
        }
      />
      <PanelBody className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field
            id="firm-name"
            label="Firm name"
            hint={identity.license_name ? `Empty: ${identity.license_name}, from the license` : "Optional"}
            tip="On the cover, in the footer of every page, and over the signatures of a letter. Left empty, reports carry the name the license was issued to; with no license either, they name no author."
          >
            <Input
              id="firm-name"
              maxLength={200}
              value={form.firm_name}
              placeholder={identity.license_name}
              onChange={(e) => setForm({ ...form, firm_name: e.target.value })}
            />
          </Field>
          <Field id="firm-contact" label="Address or contact line" hint="Optional · one line">
            <Input
              id="firm-contact"
              maxLength={400}
              value={form.contact_line}
              onChange={(e) => setForm({ ...form, contact_line: e.target.value })}
            />
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          {REPORT_LANGS.map((lang) => (
            <Field
              key={lang}
              id={`marking-${lang}`}
              label={`Confidentiality marking · ${REPORT_LANGUAGE[lang]}`}
              hint={`Empty: ${BUILT_IN_MARKING[lang]}`}
            >
              <Input
                id={`marking-${lang}`}
                maxLength={60}
                value={form.confidentiality[lang]}
                onChange={(e) =>
                  setForm({ ...form, confidentiality: { ...form.confidentiality, [lang]: e.target.value } })
                }
              />
            </Field>
          ))}
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          {REPORT_LANGS.map((lang) => (
            <Field
              key={lang}
              id={`cover-${lang}`}
              label={`Cover text · ${REPORT_LANGUAGE[lang]}`}
              hint="Optional · 400 characters"
              tip="A few lines of the firm's own under the title on the cover of a report in this language."
            >
              <textarea
                id={`cover-${lang}`}
                rows={3}
                maxLength={400}
                className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
                value={form.cover_text[lang]}
                onChange={(e) => setForm({ ...form, cover_text: { ...form.cover_text, [lang]: e.target.value } })}
              />
            </Field>
          ))}
        </div>

        <div role="group" aria-label="Signatories" className="space-y-2">
          <div className="flex items-center gap-1.5">
            <span className="text-xs font-medium text-fg-muted">Signatories</span>
            <InfoTip label="About signatories">
              Who signs a closure or status letter, in this order, each with room for a signature. With none, a letter
              ends with the firm&apos;s name and who prepared it.
            </InfoTip>
          </div>
          {form.signatories.map((s, i) => (
            <div key={i} className="flex items-center gap-2">
              <Input
                aria-label={`Name of signatory ${i + 1}`}
                placeholder="Name"
                maxLength={120}
                value={s.name}
                onChange={(e) => setSignatory(i, { name: e.target.value })}
              />
              <Input
                aria-label={`Title of signatory ${i + 1}`}
                placeholder="Title"
                maxLength={120}
                value={s.title}
                onChange={(e) => setSignatory(i, { title: e.target.value })}
              />
              <Button
                size="icon"
                variant="ghost"
                aria-label={`Remove signatory ${i + 1}`}
                onClick={() => setForm({ ...form, signatories: form.signatories.filter((_, n) => n !== i) })}
              >
                <Trash2 />
              </Button>
            </div>
          ))}
          {form.signatories.length < MAX_SIGNATORIES && (
            <Button
              size="sm"
              onClick={() => setForm({ ...form, signatories: [...form.signatories, { name: "", title: "" }] })}
            >
              <Plus /> Add a signatory
            </Button>
          )}
        </div>

        <div className="flex items-center gap-2 border-t border-border pt-4">
          <Switch
            id="separate-releaser"
            aria-label="Another person releases"
            checked={form.require_separate_releaser}
            onCheckedChange={(on) => setForm({ ...form, require_separate_releaser: on })}
          />
          <span className="text-sm text-fg">Another person releases</span>
          <InfoTip label="About releasing by another person">
            A generated report is a draft until a person releases it. Off, whoever generated a report may release it.
            On, it takes another person with the permission to release: a second pair of eyes before a client reads
            it.
          </InfoTip>
        </div>

        <div className="flex justify-end">
          <Button variant="primary" disabled={!changed || unnamed} loading={save.isPending} onClick={() => save.mutate()}>
            Save
          </Button>
        </div>
      </PanelBody>
    </Panel>
  );
}

function LogoPanel({ identity }: { identity: ReportIdentity }) {
  const qc = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const done = (title: string) => (d: ReportIdentity) => {
    qc.setQueryData(KEY, d);
    toast(title, { tone: "success" });
  };
  const upload = useMutation({
    mutationFn: (file: File) => api.put<ReportIdentity>("/system/report-identity/logo", file),
    onSuccess: done("Logo saved"),
    onError: (e) => toast("Couldn't save the logo", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: () => api.del<ReportIdentity>("/system/report-identity/logo"),
    onSuccess: done("Logo removed"),
    onError: (e) => toast("Couldn't remove the logo", { tone: "error", description: (e as ApiError).message }),
  });
  return (
    <Panel>
      <PanelHeader
        title="Logo"
        info="Shown where the firm's name would stand: on the cover and at the head of every page of a PDF report, and above the title of a Word report. What a file is, is read from its content; an SVG is refused."
      />
      <PanelBody className="flex flex-wrap items-center gap-4">
        {identity.has_logo ? (
          <img
            alt="The firm's logo"
            // The address changes with every save, so the picture shown is the one stored.
            src={`/api/system/report-identity/logo?v=${encodeURIComponent(identity.updated_at ?? "")}`}
            className="max-h-16 max-w-56 rounded-[var(--radius-sm)] border border-border bg-white p-1.5"
          />
        ) : (
          <span className="text-sm text-fg-muted">No logo</span>
        )}
        <input
          ref={input}
          type="file"
          aria-label="Logo file"
          accept="image/png,image/jpeg"
          className="sr-only"
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) upload.mutate(file);
          }}
        />
        <span className="flex items-center gap-2">
          <Button size="sm" loading={upload.isPending} onClick={() => input.current?.click()}>
            <Upload /> {identity.has_logo ? "Replace" : "Upload"}
          </Button>
          {identity.has_logo && (
            <Button size="sm" variant="ghost" loading={remove.isPending} onClick={() => remove.mutate()}>
              <Trash2 /> Remove
            </Button>
          )}
          <span className="text-xs text-fg-subtle">PNG or JPEG · {MAX_LOGO_KB} KB at most</span>
        </span>
      </PanelBody>
    </Panel>
  );
}
