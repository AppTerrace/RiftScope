/* The installed license as the Licensing page manages it: installing one, from
   its file or pasted as a key, and activating it (docs/licensing.md §8). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { ActivationState, ActivationStatus, LicenseStatus } from "@/lib/types_ext";
import { days } from "./editions";
import { ENTITLEMENTS_KEY } from "./useEntitlements";

export const ACTIVATION_KEY = ["license-activation"] as const;

/** What an installed license changes: the license itself, what it allows, and
 *  whether it still needs activating. */
const LICENSE_QUERIES: readonly (readonly string[])[] = [["offline"], ENTITLEMENTS_KEY, ACTIVATION_KEY];

/** Activation is still to do: the license works some days more ("pending"),
 *  or the install runs as Community until it is done ("overdue"). */
export function awaitsActivation(s: ActivationState | null | undefined): s is "pending" | "overdue" {
  return s === "pending" || s === "overdue";
}

/** Whether the installed license must be bound to this installation, and the
 *  request to send the vendor for it. Admins only: the API refuses others. */
export function useActivation({ enabled = true }: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: ACTIVATION_KEY,
    queryFn: () => api.get<ActivationStatus>("/system/license/activation"),
    enabled,
  });
}

export const ACTIVATION_REQUEST_FILE = "riftscope-activation-request.txt";

/** The request as a text file for email or removable media: the request, then
 *  the installation and license ids, one per line. */
export function activationRequestText(a: ActivationStatus): string {
  return [a.request, a.installation_id, a.license_id].filter(Boolean).join("\n") + "\n";
}

/** A license as its `.riftlicense` file, or pasted as a key (RSK1-…; an
 *  activation key is one too). A key goes as typed: the server ignores spaces,
 *  dashes, line breaks and case. */
export type LicenseInput = { file: File } | { key: string };

/** What the toast says once a license is in: what it is and for whom, or what
 *  is still to do about its activation. */
function announce(l: LicenseStatus, activating: boolean) {
  if (activating && l.activation === "activated") {
    toast("License activated", { tone: "success", description: l.message });
  } else if (activating && awaitsActivation(l.activation)) {
    toast("Not activated", { tone: "error", description: "That key is not an activation key for this installation." });
  } else if (l.activation === "overdue") {
    toast("License installed, not activated", { tone: "error", description: l.message });
  } else {
    toast(`${l.edition_label ?? "License"} license installed for ${l.org ?? "organization"}`, {
      tone: l.state === "expired" ? "error" : "success",
      description:
        l.activation === "pending" && l.activation_days_left != null
          ? `Activate it within ${days(l.activation_days_left)}.`
          : l.message,
    });
  }
}

/** Installs a license, then asks again for everything it decides. A refusal
 *  is the caller's to show. `activating`: the key is meant to activate the
 *  license installed now, and the toast says whether it did. */
export function useInstallLicense({ activating = false }: { activating?: boolean } = {}) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: LicenseInput) =>
      "file" in input
        ? api.postFile<LicenseStatus>("/system/license", input.file)
        : api.postForm<LicenseStatus>("/system/license", { key: input.key }),
    onSuccess: (l) => {
      for (const queryKey of LICENSE_QUERIES) void qc.invalidateQueries({ queryKey });
      announce(l, activating);
    },
  });
}

/** Activates the installed license with the vendor's server: the one call
 *  RiftScope makes to the vendor, and only when an admin asks. A refusal (the
 *  server's reason, or that it could not be reached) is the caller's to show. */
export function useActivateOnline() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<LicenseStatus>("/system/license/activate-online"),
    onSuccess: (l) => {
      for (const queryKey of LICENSE_QUERIES) void qc.invalidateQueries({ queryKey });
      announce(l, true);
    },
  });
}

/** A license key or activation key being pasted, and installing it. */
export function useLicenseKey({
  activating = false,
  onInstalled,
}: { activating?: boolean; onInstalled?: (l: LicenseStatus) => void } = {}) {
  const [key, setKey] = useState("");
  const install = useInstallLicense({ activating });
  return {
    key,
    install,
    ready: key.trim() !== "",
    change(value: string) {
      setKey(value);
      // A refusal is about the key as it was; editing it starts afresh.
      if (install.isError) install.reset();
    },
    submit(e?: FormEvent) {
      e?.preventDefault();
      if (!key.trim() || install.isPending) return;
      install.mutate(
        { key },
        {
          onSuccess: (l) => {
            setKey("");
            onInstalled?.(l);
          },
        },
      );
    },
    clear() {
      setKey("");
      install.reset();
    },
  };
}

export type LicenseKeyForm = ReturnType<typeof useLicenseKey>;
