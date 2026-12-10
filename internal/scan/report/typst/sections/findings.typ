// 3 Inventory, 4 Findings by severity, 5 OWASP Agentic Top 10 view and 6 Remediation plan.

#import "common.typ": h1, h2, tbl, fields

#let inventory(d) = {
  h1("3. Inventory")
  h2("Agent clients")
  tbl(("Client", "Scope", "Unit", "Configuration files"), d.inventory.clients, "No agent client was found.")
  h2("MCP servers")
  let servers = ("Name", "Client", "Scope", "Transport", "Command or host", "Pinned")
  tbl(servers, d.inventory.mcp_servers, "No MCP server was found.")
  h2("Workflows with agents")
  tbl(("Workflow", "Triggers", "Agent jobs"), d.inventory.workflows, "No workflow with an agent was found.")
  h2("Bypass configurations")
  tbl(("Finding", "Location", "Configuration", "Status"), d.inventory.bypass,
    "No built-in bypass finding was recorded; see Not assessed for coverage gaps.")
}

#let findings(d) = {
  h1("4. Findings by severity")
  if d.findings.len() == 0 { par("No finding was reported.") }
  for f in d.findings {
    h2(f.heading)
    fields((
      ("Where", f.where),
      ("Evidence (redacted)", f.evidence),
      ("Why it matters", f.why),
      ("References", f.references),
      ("Remediation", f.remediation),
      ("OWASP mapping", f.owasp),
    ))
  }
}

#let owasp(d) = {
  h1("5. OWASP Agentic Top 10 view")
  tbl(("Category", "Findings"), d.owasp, "", widths: (1fr, 1fr))
}

#let plan(d) = {
  h1("6. Remediation plan")
  par(d.plan.note)
  let header = ("Priority", "Finding", "Remediation", "Owner")
  tbl(header, d.plan.rows, "No finding needs remediation.", widths: (auto, 1fr, 1fr, 2.5cm))
}
