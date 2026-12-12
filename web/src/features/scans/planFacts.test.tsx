/* One rule for what a plan sends, changes and is held to: the plan's own
   summary and the card that asks for its approval read the same facts. */
import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { renderApp } from "@/test/harness";
import { planFacts } from "./planFacts";
import { PlanSummary } from "./PlanSummary";

const PORTS = Array.from({ length: 1068 }, (_, i) => i + 1);

/** The Depot gateway's plan: a port scan of one host and nothing else. */
const PORT_SCAN = {
  test_classes: ["network_services"],
  ports: PORTS,
  estimated_requests: 1068,
  max_requests: 5000,
  rate_per_second: 4,
};

describe("planFacts", () => {
  it("says a port scan alone sends TCP connections only, counted in connection attempts", () => {
    const f = planFacts(PORT_SCAN, false);
    expect(f.range).toBe(true);
    expect(f.methods).toBe("TCP connections only");
    expect(f.scope).toBe("A port scan of 1,068 ports");
    expect(f.engines).toEqual([]);
    // The request budget does not hold connection attempts: no "(cap 5,000)".
    expect(f.limits).toEqual(["Up to 1,068 connection attempts"]);
    expect(f.changes).toEqual([]);
  });

  it("counts a range's discovery and ports as connection attempts", () => {
    const f = planFacts(
      { test_classes: ["host_discovery", "network_services"], ports: [22, 80, 443], estimated_requests: 2560 },
      false,
    );
    expect(f.methods).toBe("TCP connections only");
    expect(f.scope).toBe("Host discovery, then 3 ports on each host found");
    expect(f.limits).toEqual(["Up to 2,560 connection attempts"]);
  });

  it("says what a plan that asks the services sends, and the default credentials of one that may", () => {
    const asked = { test_classes: ["host_discovery", "network_services"], ports: [22, 80], udp_ports: [53, 161], service_probes: true };
    expect(planFacts(asked, false).methods).toBe("TCP connections, service greetings and UDP queries");
    expect(planFacts({ ...asked, icmp_discovery: true }, false).methods).toBe(
      "TCP connections, service greetings, UDP queries and ICMP echo",
    );
    expect(planFacts({ ...asked, network_logins: true }, true).methods).toBe(
      "TCP connections, service greetings and UDP queries; default credentials at network services",
    );
    // Beside web checks, after the HTTP methods.
    expect(
      planFacts({ test_classes: ["security_headers", "network_services"], ports: [22], udp_ports: [53], service_probes: true }, false)
        .methods,
    ).toBe("GET, HEAD and OPTIONS, and TCP connections, service greetings and UDP queries");
  });

  it("gives the estimate of web checks under their budget, and the budget when it binds", () => {
    expect(planFacts({ test_classes: ["security_headers"], estimated_requests: 612, max_requests: 5000 }, false)).toMatchObject({
      methods: "GET, HEAD and OPTIONS only",
      limits: ["Up to 612 requests"],
    });
    expect(
      planFacts(
        {
          test_classes: ["security_headers", "nuclei", "zap"],
          estimated_requests: 78238,
          max_requests: 5000,
          nuclei_rate_limit: 20,
          nuclei_timeout_seconds: 3600,
          zap_timeout_seconds: 900,
        },
        false,
      ).limits,
    ).toEqual(["5,000 requests", "Nuclei 60 min", "ZAP 15 min"]);
  });

  it("keeps a port scan beside web checks apart from their requests", () => {
    const f = planFacts(
      {
        test_classes: ["security_headers", "network_services"],
        ports: PORTS,
        estimated_requests: 1680,
        max_requests: 1200,
        notes: ["The estimate exceeds the request budget of 1200 — the run will stop there and report partial results"],
      },
      false,
    );
    expect(f.methods).toBe("GET, HEAD and OPTIONS, and TCP connections");
    expect(f.engines).toEqual(["a port scan of 1,068 ports"]);
    expect(f.estimate).toBe(612);
    expect(f.limits).toEqual(["Up to 612 requests", "1,068 connection attempts"]);
    // 612 requests fit the budget: the attempts the API counted with them do not count against it.
    expect(f.overBudget).toBe(false);
  });

  it("says a state-changing plan sends more than reads", () => {
    expect(planFacts({ test_classes: ["security_headers"], destructive_classes: ["brute_force"] }, true).methods).toBe(
      "GET, POST and other methods",
    );
  });
});

describe("the plan's own summary", () => {
  it("states the same facts as the card for a port scan alone", () => {
    renderApp(<PlanSummary plan={PORT_SCAN} destructive={false} />);
    const sends = screen.getByRole("region", { name: "What it sends" });
    expect(sends).toHaveTextContent("TCP connections only");
    expect(sends).toHaveTextContent("A port scan of 1,068 ports");
    expect(sends).not.toHaveTextContent("GET");
    const limits = screen.getByRole("region", { name: "Limits" });
    expect(limits).toHaveTextContent("Up to 1,068 connection attempts");
    expect(limits).not.toHaveTextContent("requests");
    expect(limits).toHaveTextContent("4 attempts per second");
  });
});
