#!/bin/sh
# Builds once, then runs independent groups of tests side by side.
cd "$(dirname "$0")" || exit 1
D=.tools/dotnet/dotnet.exe
$D build tests/IISLogFinder.Tests -c Release -v q > /tmp/iislf-build.txt 2>&1 || { grep -E " error " /tmp/iislf-build.txt | sort -u; exit 1; }
T=$(mktemp -d)
i=0
for f in "FullyQualifiedName~ImportTests" "FullyQualifiedName~AnalyticsTests|FullyQualifiedName~ExportTests" \
  "FullyQualifiedName!~ImportTests&FullyQualifiedName!~AnalyticsTests&FullyQualifiedName!~ExportTests"; do
  i=$((i+1)); ( $D test tests/IISLogFinder.Tests -c Release --no-build --filter "$f" > "$T/$i" 2>&1; echo $? > "$T/$i.code" ) &
done
wait
grep -hE '^\s+Failed |Error Message|Exception|Expected|Actual|in D:.*Tests\.cs|^(Passed|Failed)!' "$T"/[0-9] | cut -c1-260
r=0; for c in "$T"/*.code; do [ "$(cat "$c")" = 0 ] || r=1; done
rm -rf "$T"; exit $r
