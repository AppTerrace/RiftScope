import type { FindingMapping } from "@/lib/types";

/** "from CWE-89, by the list's own weaknesses": how one mapping was arrived at. */
export function howFiled(m: FindingMapping): string {
  if (m.basis.startsWith("class:")) {
    // An ATT&CK technique: by our own table, from the class of its weakness.
    const how = `from its weakness class (${m.basis.slice(6).replace(/_/g, " ")}), by RiftScope's own table`;
    return m.origin === "computed" ? `not on record: worked out now, ${how}` : how;
  }
  if (m.basis.startsWith("check:")) {
    // An entry of a list for AI applications, or a test of the AI Testing
    // Guide: by our own table, from what the check that filed it observes.
    const how = `from the check that filed it (${m.basis.slice(6)}), by RiftScope's own table`;
    return m.origin === "computed" ? `not on record: worked out now, ${how}` : how;
  }
  switch (m.origin) {
    case "filed":
      return "as the check filed it";
    case "cwe":
      return m.basis ? `from ${m.basis}, by the list's own weaknesses` : "from its weakness";
    case "continued":
      return m.basis ? `carried on from ${m.basis}` : "carried on from its 2021 category";
    case "ours":
      return `${m.basis ? `from ${m.basis}, ` : ""}RiftScope's reading: the list names no weaknesses`;
    case "person":
      return "as a person wrote or approved it";
    case "ai_approved":
      return "proposed by a model, approved by a person";
    case "migration":
      return "worked out at an upgrade, from that release's tables";
    case "computed":
      return "not on record: worked out now, from this release's tables";
    default:
      return m.origin;
  }
}
