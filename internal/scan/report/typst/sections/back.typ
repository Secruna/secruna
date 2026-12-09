// 7 Recommended policy, 8 Not assessed, 9 Limits of this assessment and appendices A and B.

#import "common.typ": h1, h2, tbl, items

#let policy(d) = {
  h1("7. Recommended policy")
  items(d.policy_notes, "")
  raw(d.policy, block: true)
}

#let not-assessed(d) = {
  h1("8. Not assessed")
  items(d.not_assessed.fixed, "")
  par(d.not_assessed.asi)
  par(d.not_assessed.scopes)
  h2("Rules and inputs not assessed")
  tbl(("Rule", "ASI", "Unit", "Path", "Reason"), d.not_assessed.rows, "No rule or input was skipped.")
  h2("Could not be read")
  tbl(("Path", "Code", "Message"), d.not_assessed.unread, "No read error was recorded.")
}

#let limits(d) = {
  h1("9. Limits of this assessment")
  items(d.limits, "")
}

#let rules(d) = {
  h1("Appendix A: Rule catalogue")
  par(d.rules.note)
  tbl(("Rule", "Version"), d.rules.rows, "No rule is recorded in the result.")
}

#let suppressed(d) = {
  h1("Appendix B: Suppressed and baselined findings")
  tbl(("Rule", "Location", "Reason", "Expires"), d.suppressed.rows, "No finding was suppressed.")
  par(d.suppressed.baselined)
}
