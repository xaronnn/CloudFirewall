#!/usr/bin/env bash
set -euo pipefail
dir=$(mktemp -d)
url=http://127.0.0.1:17991
php -S 127.0.0.1:17991 tests/http.php >"$dir/server.log" 2>&1 &
pid=$!
trap 'kill "$pid" || true; cat "$dir/server.log"; rm -rf "$dir"' EXIT
probe() {
  local code
  code=$(curl --retry 3 --retry-connrefused -sS -o "$dir/body" -D "$dir/headers" -w '%{http_code}' "$url$1")
  [[ $code == "$2" ]]
}
probe '/' 200
grep -qx ok "$dir/body"
! grep -qi '^Set-Cookie:' "$dir/headers"
probe '/?name=O%27Connor' 200
probe '/?text=%3Cb%3Emarkup%3C%2Fb%3E' 403
grep -qx Forbidden "$dir/body"
probe '/?text=SELECT%20%2A%20FROM' 403
for i in 1 2 3 4; do
  code=$(curl -sS -b "$dir/jar" -c "$dir/jar" -o "$dir/body" -D "$dir/headers" -w '%{http_code}' "$url/?session=1")
  if [[ $code == 429 ]]; then break; fi
  [[ $code == 200 ]]
done
[[ $code == 429 ]]
grep -qi '^Retry-After: ' "$dir/headers"
if grep -Ei 'Fatal error|Deprecated|Warning:' "$dir/server.log"; then exit 1; fi
