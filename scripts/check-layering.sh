#!/bin/sh
# Fails if a workspace crate depends on a sibling crate that the table below does
# not allow, or if a workspace crate is missing from the table. Add a new crate
# to `allowed_siblings` in the same change that creates it.
set -eu
cd "$(dirname "$0")/.."

# Prints the sibling crates that $1 may depend on ("*" means any).
allowed_siblings() {
  case "$1" in
    ply-ast | ply-mcp) echo "" ;;
    ply-core) echo "ply-ast" ;; # the v0.2 verifier reads the symbol index
    ply-federation | ply-lsp) echo "ply-core" ;;
    ply-docs) echo "*" ;;
    *) return 1 ;;
  esac
}

# Space-separated, so the `case " $members "` membership tests below can match.
members=$(cargo tree --workspace --locked --offline --depth 0 --prefix none | awk 'NF { printf "%s ", $1 }')
failed=0

for crate in $members; do
  if ! allowed=$(allowed_siblings "$crate"); then
    echo "layering: crate '$crate' has no entry in scripts/check-layering.sh" >&2
    failed=1
    continue
  fi
  [ "$allowed" = "*" ] && continue
  deps=$(cargo tree -p "$crate" --locked --offline --depth 1 --prefix none | awk 'NR > 1 && NF { print $1 }')
  for dep in $deps; do
    case " $members " in
      *" $dep "*)
        case " $allowed " in
          *" $dep "*) ;;
          *)
            echo "layering: '$crate' must not depend on '$dep'" >&2
            failed=1
            ;;
        esac
        ;;
    esac
  done
done

[ "$failed" -eq 0 ] && echo "layering: ok"
exit "$failed"
