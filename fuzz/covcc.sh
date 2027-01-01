#!/bin/sh
# gcc for the coverage report of run.sh. Nim writes a #line directive before a statement,
# which may become many lines of C. gcc counts on from there, so that the statements below
# looked reached when they were not. Here every line of C gets the number of its statement,
# and what Nim gave none, like the first statement behind an `if`, gets none: such a line is
# not in the report.
for arg; do
  case "$arg" in
    *.nim.c)
      awk 'BEGIN      { none = "#line 1 \"generated.c\"" }
           more       { print; more = /\\$/; next }          # of a macro
           /\\$/      { more = 1; print; next }
           /^#line /  { at = $0; next }
           /^}/       { print; at = ""; print none; next }
           /^[ \t]*LA[0-9]+_:/ { print none; at = "" }   # behind an if, not in it
           at && !/^#/ { print at }
                      { print }' "$arg" > "$arg.tmp" && mv "$arg.tmp" "$arg" || exit 1 ;;
  esac
done
exec gcc "$@"
