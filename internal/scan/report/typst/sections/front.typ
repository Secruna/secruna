// Cover, 1 Executive summary and 2 Scope and method.

#import "common.typ": h1, h2, tbl, items, fields

#let cover(d) = {
  v(3cm)
  par(text(size: 22pt, weight: "bold", d.meta.title))
  v(1cm)
  fields((
    ("Client", d.meta.client),
    ("Period of the assessment", d.meta.period),
    ("Assessor", d.meta.assessor),
    ("Secruna version", d.meta.secruna_version),
    ("Rules version", d.meta.rules_version),
    ("Document status", d.meta.status),
  ))
  pagebreak()
}

#let summary(d) = {
  h1("1. Executive summary")
  par(d.summary.examined)
  h2("Most important findings")
  items(d.summary.top, "No finding was reported.")
  h2("Findings by severity")
  tbl(("Severity", "Findings"), d.summary.counts, "")
  h2("Recommended first actions")
  items(d.summary.actions, "The scan recommends no action.")
}

#let scope(d) = {
  h1("2. Scope and method")
  h2("Examined")
  tbl(("Unit", "Kind", "Files examined"), d.scope.units, "No unit is recorded.")
  h2("Access, method and dates")
  items(d.scope.method, "")
  h2("Tools and versions")
  tbl(("Tool", "Version"), d.scope.tools, "")
  h2("What was not examined")
  items(d.scope.not_examined, "")
}
