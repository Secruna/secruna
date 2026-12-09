// Helpers of the report template. Headings, cells and list items are strings, shown as they are.

#let h1(s) = heading(level: 1, s)
#let h2(s) = heading(level: 2, s)

// A table with a header row, or the text empty when there is no row.
#let tbl(header, rows, empty, widths: auto) = if rows.len() == 0 {
  par(empty)
} else {
  table(
    columns: if widths == auto { header.len() * (1fr,) } else { widths },
    table.header(..header.map(c => strong(c))),
    ..rows.flatten().map(c => [#c]),
  )
}

// A bulleted list of strings, or the text empty when there is none.
#let items(xs, empty) = if xs.len() == 0 { par(empty) } else { list(..xs.map(x => [#x])) }

// A two-column table of field and value pairs.
#let fields(rows) = tbl(("Field", "Value"), rows, "", widths: (auto, 1fr))
