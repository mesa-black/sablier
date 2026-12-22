#!/bin/sh
# Regression test: the fixture must produce exactly these verdicts.
# It exists because the risk model IS the product — if the discrimination
# between harvesting, signatures and noise breaks, the tool is worthless.
set -eu
cd "$(dirname "$0")/.."

./bin/sablier scan tests/fixtures/sample --out=/tmp/sablier-test.html --json=/tmp/sablier-test.json --quiet || true

check() {
	found=$(php -r '
		$f = json_decode(file_get_contents(getenv("SABLIER_TEST_JSON") ?: "/tmp/sablier-test.json"), true);
		$n = 0;
		foreach ($f as $x) { if ($x["verdict"] === $argv[1] && $x["algorithm"] === $argv[2]) { ++$n; } }
		echo $n;
	' "$1" "$2")
	if [ "$found" != "$3" ]; then
		echo "✗ $1 / $2: expected $3, got $found"
		exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "$1" "$2" "$3"
}

echo
check compromised rsa      1   # RSA key for backups kept ten years
check clear       aes-256  2   # symmetric cryptography is not the subject
check watch       rsa-sign 2   # a signature cannot be harvested
check urgent      sha1     1   # a classical problem, not a quantum one
check noise       md5      1   # md5 as a cache key is not a vulnerability
echo

# --- accepting a finding -----------------------------------------------------
# The two rules that keep this feature from emptying the tool: an accepted
# finding stays visible under its own verdict, and the acceptance expires.
acc=$(mktemp -d)/sablier.json
cp tests/fixtures/sample/sablier.json "$acc"
fp=$(php -r '
	$f = json_decode(file_get_contents("/tmp/sablier-test.json"), true);
	foreach ($f as $x) { if ($x["verdict"] === "urgent") { echo $x["fingerprint"]; break; } }
')

./bin/sablier accept "$fp" --reason="test" --until=2099-01-01 --declare="$acc" >/dev/null
export SABLIER_TEST_JSON=/tmp/sablier-acc.json
./bin/sablier scan tests/fixtures/sample --declare="$acc" --json=/tmp/sablier-acc.json --out=/tmp/sablier-acc.html --quiet || true
check accepted sha1 1

# The same acceptance, expired, must hand the finding back.
sed -i.bak 's/2099-01-01/2020-01-01/' "$acc"
./bin/sablier scan tests/fixtures/sample --declare="$acc" --json=/tmp/sablier-acc.json --out=/tmp/sablier-acc.html --quiet || true
check urgent sha1 1
rm -rf "$(dirname "$acc")"

unset SABLIER_TEST_JSON

# --- the pipeline verdict ----------------------------------------------------
# The baseline is what lets the tool live in a pipeline, and one rule separates
# it from a suppression file: a red finding it already recorded still stops the
# build. Only an acceptance clears it, because only an acceptance carries a
# reason, a date and a reviewer.
work=$(mktemp -d)
cp -R tests/fixtures/sample/. "$work/"
./bin/sablier scan "$work" --json="$work/baseline.json" --out="$work/r.html" --quiet >/dev/null || true

status() {
	code=0
	./bin/sablier scan "$work" --baseline="$work/baseline.json" --out="$work/r.html" --quiet >"$work/out.txt" 2>&1 || code=$?
	if [ "$code" != "$2" ]; then
		echo "✗ baseline $1: expected exit $2, got $code"
		cat "$work/out.txt"
		rm -rf "$work"
		exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "baseline" "$1" "exit $2"
}

status "red" 2
for fp in $(php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	foreach ($f as $x) { if (in_array($x["verdict"], ["compromised", "urgent"], true)) { echo $x["fingerprint"], " "; } }
' "$work/baseline.json"); do
	./bin/sablier accept "$fp" --reason="regression test" --until=2099-01-01 --declare="$work/sablier.json" >/dev/null
done
status "decided" 0

# Nothing in the declaration moved; a single new file must still stop it.
printf '<?php\n\nreturn hash("sha1", $payload);\n' >"$work/src/NewToken.php"
status "new file" 2
rm -rf "$work"

# --- somebody else's inventory ----------------------------------------------
# The import is the whole claim that this tool is a judgement layer rather than
# another scanner: a CBOM produced elsewhere, crossed with a declaration
# written here, must come out with the same verdicts our own scan produces.
cbom=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --cbom="$cbom/round.json" --json="$cbom/scan.json" \
	--out="$cbom/r.html" --quiet >/dev/null || true
./bin/sablier judge "$cbom/round.json" --declare=tests/fixtures/sample/sablier.json \
	--json="$cbom/judged.json" --out="$cbom/j.html" --quiet >/dev/null || true

same=$(php -r '
	$key = static function (array $rows): array {
		$o = [];
		foreach ($rows as $r) { $o[$r["algorithm"]."|".$r["file"]] = $r["verdict"]; }
		ksort($o);
		return $o;
	};
	$a = $key(json_decode(file_get_contents($argv[1]), true));
	$b = $key(json_decode(file_get_contents($argv[2]), true));
	echo $a === $b && $a !== [] ? count($a) : "0";
' "$cbom/scan.json" "$cbom/judged.json")
if [ "$same" = "0" ]; then
	echo "✗ cbom: the round trip changed the verdicts"
	rm -rf "$cbom"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "cbom" "roundtrip" "$same verdicts"

# A CBOM from another tool, in a language this one cannot read at all.
export SABLIER_TEST_JSON="$cbom/foreign.json"
./bin/sablier judge tests/fixtures/cbom/foreign.json --declare=tests/fixtures/cbom/sablier.json \
	--json="$cbom/foreign.json" --out="$cbom/f.html" --quiet >/dev/null || true
check compromised rsa      1   # RSA encrypting a backup kept twelve years
check watch       rsa-sign 1   # the same algorithm signing: not harvestable
check clear       aes-256  1   # and the symmetric cipher next to it is fine
check urgent      sha1     1
unset SABLIER_TEST_JSON

# A location of "./.env.example" keeps its dot and loses its prefix: the first
# naive trim ate both, and .env is exactly the file this tool must keep reading.
if [ "$(php -r '
	foreach (json_decode(file_get_contents($argv[1]), true) as $x) {
		if ($x["file"] === ".env.example") { echo "ok"; break; }
	}
' "$cbom/foreign.json")" != "ok" ]; then
	echo "✗ cbom: a ./-prefixed dotfile location came out mangled"
	rm -rf "$cbom"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "cbom" "location" "./ stripped, dot kept"

# What it could not read must be named, not dropped.
if ! grep -q "Camellia" "$cbom/f.html"; then
	echo "✗ cbom: an unjudged component vanished instead of being printed"
	rm -rf "$cbom"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "cbom" "unjudged" "named"
rm -rf "$cbom"

# --- and the server stays out of the operator's way --------------------------
# Running the suite used to open two browser windows, because `serve` opens one
# for the person who typed it and could not tell a person from a pipe. Checked
# here rather than remembered, since the next window would be as surprising.
if grep -q "posix_isatty" bin/sablier; then
	printf '  ✓ %-24s %-10s %s\n' "serve" "quiet" "no browser opened for a script"
else
	echo "✗ serve: nothing stops it opening a browser in a pipeline"
	exit 1
fi

# --- the interview in a browser ----------------------------------------------
# The terminal version is for us; this one is for the room. Walk the whole
# flow the way a person would — start, the system's context, one subject
# answered, one skipped, the questions about the tool itself — and check that
# what comes out is the same declaration the CLI would have written.
web=$(mktemp -d)
cp -R tests/fixtures/sample/. "$web/"
rm -f "$web/sablier.json"
./bin/sablier serve "$web" --out="$web/sablier.json" --port=8791 >"$web/serve.log" 2>&1 &
server=$!
sleep 2

walk=$(php -r '
	$base = "http://127.0.0.1:8791";
	$post = static function (string $path, array $fields) use ($base): void {
		@file_get_contents($base.$path, false, stream_context_create(["http" => [
			"method" => "POST",
			"header" => "Content-Type: application/x-www-form-urlencoded",
			"content" => http_build_query($fields),
			"follow_location" => 0,
			"ignore_errors" => true,
		]]));
	};
	if (!str_contains((string) @file_get_contents($base."/"), "SABLIER")) { echo "no intro"; return; }
	$post("/start", []);
	$post("/subject", ["step" => "context", "service_until" => "2032", "regime" => "anssi"]);
	$post("/subject", ["step" => "subject", "action" => "answer", "name" => "backups", "retention" => "10", "harm" => "2", "note" => "ten years"]);
	$post("/subject", ["step" => "subject", "action" => "skip"]);
	$post("/feedback", ["missing" => "how many clients", "unclear" => "fingerprint"]);
	echo str_contains((string) @file_get_contents($base."/done"), "SABLIER") ? "ok" : "no done";
')
kill "$server" 2>/dev/null || true
wait "$server" 2>/dev/null || true
# Belt and braces: a server left holding the port would make the next run fail
# for a reason that has nothing to do with the code.
pkill -f "127.0.0.1:8791" 2>/dev/null || true

if [ "$walk" != "ok" ]; then
	echo "✗ web: the interview did not survive a full walk ($walk)"
	cat "$web/serve.log"
	rm -rf "$web"
	exit 1
fi

written=$(php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$log = json_decode(file_get_contents($argv[2]), true);
	echo ($d["service_until"] ?? 0) === 2032
		// A posted regime is ignored: that choice is not for the person being
		// interviewed. Nobody outside the field picks between NIST IR 8547,
		// CNSA 2.0 and an ANSSI position, and the question put five lines of
		// acronyms in front of somebody who was already lost. The auditor sets
		// it in the declaration, where it is reviewable.
		&& !isset($d["regime"])
		&& ($d["domains"]["backups"]["lifetime_years"] ?? -1) === 10
		&& count($log["record"] ?? []) === 2
		&& ($log["feedback"]["unclear"] ?? "") === "fingerprint"
		? "ok" : "no";
' "$web/sablier.json" "$web/session.json" 2>/dev/null)
if [ "$written" != "ok" ]; then
	echo "✗ web: the session did not write what was said"
	cat "$web/sablier.json" "$web/session.json" 2>/dev/null
	rm -rf "$web"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "web" "interview" "walked, declared, recorded"
rm -rf "$web"

# --- a lifetime has an author and a date ------------------------------------
# Acceptances expire and regulatory dates carry a verification date; a declared
# lifetime had neither, so one set in 2026 by somebody who left in 2028 still
# drove the verdicts in 2032 with nobody the wiser.
prov=$(mktemp -d)
cp -R tests/fixtures/sample/. "$prov/"
php -r '
	$d = json_decode(file_get_contents("tests/fixtures/sample/sablier.json"), true);
	$d["domains"]["backups"]["declared_by"] = "A. Durand";
	$d["domains"]["backups"]["declared_on"] = "2019-01-01";      // long stale
	$d["domains"]["session tokens"]["declared_on"] = date("Y-m-d");
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$prov/declared.json"
./bin/sablier scan "$prov" --declare="$prov/declared.json" --out="$prov/r.html" \
	--audit="$prov/audit.html" --quiet >/dev/null || true

if ! grep -q "A. Durand" "$prov/audit.html"; then
	echo "✗ provenance: the audit must say who declared a lifetime"
	rm -rf "$prov"
	exit 1
fi
if ! grep -q "2 ans" "$prov/audit.html" && ! grep -q "revues" "$prov/audit.html"; then
	echo "✗ provenance: a lifetime nobody revisited must be a blind spot"
	rm -rf "$prov"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "provenance" "author" "named, and stale after 2 years"

# A report that prints the command, the digest and a signature must say which
# build produced it.
#
# Read from the constant, never written out here. This line said "Sablier 0.5.0"
# and so it kept passing while the tool shipped 0.6.0, 0.7.0 and 0.8.0 — a test
# pinned to the value it was supposed to guard, which is a test that guards
# nothing. What forces the constant to move is the tag comparison further down.
if ! grep -q "Sablier $(php -r 'require "src/Version.php"; echo Sablier\Version::NUMBER;')" "$prov/audit.html"; then
	echo "✗ provenance: the audit must name the build that produced it"
	rm -rf "$prov"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "provenance" "version" "$(./bin/sablier --version)"
rm -rf "$prov"

# --- the system's own horizon, and whose deadline applies --------------------
# Two facts about the system rather than about its data, and both move every
# verdict under them: the last secret is written on the last day of service,
# and the expiry year depends on who the system answers to.
ctx=$(mktemp -d)
cp -R tests/fixtures/sample/. "$ctx/"
php -r '
	$d = json_decode(file_get_contents("tests/fixtures/sample/sablier.json"), true);
	unset($d["expiry_year"]);                 // the regime must set it
	$d["regime"] = "anssi";                   // 2030 rather than 2035
	$d["service_until"] = 2032;               // still writing in 2032
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$ctx/strict.json"

./bin/sablier scan "$ctx" --declare="$ctx/strict.json" --json="$ctx/strict.out.json" --out="$ctx/r.html" --quiet >/dev/null || true

# Backups keep data ten years. Writing until 2032 means the last record is
# exposed until 2042, not until 2036 — and the deadline it is measured against
# is ANSSI's 2030 rather than 2035, because the declaration says who we are.
exposure=$(php -r '
	foreach (json_decode(file_get_contents($argv[1]), true) as $row) {
		if ($row["verdict"] === "compromised") { echo str_contains($row["because"], "2042") ? "ok" : $row["because"]; return; }
	}
	echo "no compromised finding";
' "$ctx/strict.out.json")
if [ "$exposure" != "ok" ]; then
	echo "✗ context: the last record is written on the last day of service ($exposure)"
	rm -rf "$ctx"
	exit 1
fi
if ! grep -q '2030' "$ctx/r.html"; then
	echo "✗ context: the regime must set the expiry the report is measured against"
	rm -rf "$ctx"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "context" "regime" "ANSSI 2030, exposed to 2042"

# A system retired before its own crossing date never crosses: the one answer
# in this report that lets somebody do nothing, for a good reason.
php -r '
	$d = json_decode(file_get_contents("tests/fixtures/sample/sablier.json"), true);
	// Backups keep data ten years against a 2045 expiry, so they cross in
	// 2036 — and the service stops in 2030, six years before that.
	$d["expiry_year"] = 2045;
	$d["service_until"] = 2030;
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$ctx/short.json"
./bin/sablier scan "$ctx" --declare="$ctx/short.json" --out="$ctx/short.html" --calendar="$ctx/short.ics" --quiet >/dev/null || true
# The apostrophe is escaped in the HTML, so match on a piece without one.
if ! grep -q "avant la bascule de 2036" "$ctx/short.html"; then
	echo "✗ context: a system that stops before its crossing must say so"
	rm -rf "$ctx"
	exit 1
fi
if grep -q 'BEGIN:VEVENT' "$ctx/short.ics"; then
	echo "✗ context: a crossing the system never reaches is not an appointment"
	rm -rf "$ctx"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "context" "horizon" "retired before its crossing"
rm -rf "$ctx"

# --- the interview ------------------------------------------------------------
# The number nobody can state directly is derived from two they answer every
# week, and the larger one wins: data you must keep is data that can still be
# stolen. An answer the tool does not understand is asked again, never guessed.
iv=$(mktemp -d)
cp -R tests/fixtures/sample/. "$iv/"
rm -f "$iv/sablier.json"
# Two blank lines first: the interview opens with the system's horizon and the
# regime, and skipping both is a legitimate answer.
printf '\n\nbackups\n10\n2\nTen years of accounting in there.\nsession tokens\n0\n1\n\n' \
	| ./bin/sablier declare "$iv" --out="$iv/sablier.json" >/dev/null 2>&1 || true

derived=$(php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$backups = $d["domains"]["backups"] ?? null;
	$tokens = $d["domains"]["session tokens"] ?? null;
	// Retention 10 beats harm 2; harm 1 beats retention 0.
	echo ($backups["lifetime_years"] ?? -1) === 10 && ($tokens["lifetime_years"] ?? -1) === 1
		&& ($backups["note"] ?? "") !== "" ? "ok" : "no";
' "$iv/sablier.json")
if [ "$derived" != "ok" ]; then
	echo "✗ interview: the lifetime must be the larger of retention and harm"
	cat "$iv/sablier.json"
	rm -rf "$iv"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "lifetime" "retention or harm, whichever is longer"

# The same name twice is one domain in two places. A dry run produced "accès
# technique" and "acces" for two areas, and keeping only the last path would
# have dropped half of what was said.
merged=$(php -r '
	foreach (["Lang", "Value", "Assessor", "Catalogue", "Finding", "SourceFile", "Declaration", "Interview"] as $class) {
		require "src/$class.php";
	}
	$merged = Sablier\Interview::merge([], [
		["name" => "accès", "paths" => ["src/A/*"], "lifetime" => 3, "note" => "une"],
		["name" => "accès", "paths" => ["src/B/*"], "lifetime" => 7, "note" => "deux"],
	]);
	$domain = $merged["domains"]["accès"];
	echo count($domain["paths"]) === 2 && $domain["lifetime_years"] === 7 ? "ok" : "no";
')
if [ "$merged" != "ok" ]; then
	echo "✗ interview: the same name twice must keep both places and the longer lifetime"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "same name" "two places, one domain"

# And the declaration it writes must produce the verdicts the fixture expects.
./bin/sablier scan "$iv" --json="$iv/out.json" --out="$iv/r.html" --quiet >/dev/null || true
if [ "$(php -r '
	$n = 0;
	foreach (json_decode(file_get_contents($argv[1]), true) as $row) {
		if ($row["verdict"] === "compromised") { ++$n; }
	}
	echo $n;
' "$iv/out.json")" != "1" ]; then
	echo "✗ interview: the written declaration did not reproduce the expected verdict"
	rm -rf "$iv"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "declaration" "scan agrees with the answers"
rm -rf "$iv"

# --- the date a domain crosses the line --------------------------------------
# The arithmetic has one answer and the report must print it rather than draw
# it: backups keep data ten years against a 2035 expiry, so anything encrypted
# from 2026 outlives the algorithm. And a domain that only signs never crosses
# anything, because a signature is not harvested — printing a date about it
# would be the chart's old bug, in words.
cross=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --out="$cross/r.html" --calendar="$cross/c.ics" --quiet >/dev/null || true
if ! grep -q "backups — 10 ans — bascule franchie depuis 2026" "$cross/r.html"; then
	echo "✗ crossings: expected backups to have crossed in 2026"
	rm -rf "$cross"
	exit 1
fi
if grep -q "session tokens" "$cross/r.html" && grep -q "bascule" "$cross/r.html" && \
	php -r 'exit(str_contains(file_get_contents($argv[1]), "session tokens — ") ? 0 : 1);' "$cross/r.html"; then
	echo "✗ crossings: a domain that only signs was given a crossing date"
	rm -rf "$cross"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "crossings" "date" "backups crossed in 2026"

# A past crossing is not an appointment: the calendar carries the ones ahead.
events=$(grep -c 'BEGIN:VEVENT' "$cross/c.ics" || true)
if [ "$events" != "0" ] || ! grep -q 'BEGIN:VCALENDAR' "$cross/c.ics"; then
	echo "✗ crossings: a calendar of past dates is a calendar nobody opens ($events events)"
	rm -rf "$cross"
	exit 1
fi

# Projected forward, the same domain has not crossed yet and must be bookable.
./bin/sablier scan tests/fixtures/sample --year=2020 --out="$cross/r.html" --calendar="$cross/future.ics" --quiet >/dev/null || true
if [ "$(grep -c 'BEGIN:VEVENT' "$cross/future.ics")" != "1" ]; then
	echo "✗ crossings: expected one event for a crossing still ahead"
	rm -rf "$cross"
	exit 1
fi
if [ "$(php -r '
	foreach (explode("\r\n", file_get_contents($argv[1])) as $line) {
		if (strlen($line) > 75) { echo "long"; return; }
	}
	echo "ok";
' "$cross/future.ics")" != "ok" ]; then
	echo "✗ crossings: iCalendar lines must fold at 75 octets"
	rm -rf "$cross"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "crossings" "calendar" "one event, folded to spec"
rm -rf "$cross"

# --- what hides in the files nobody reads ------------------------------------
# Three verifiable facts, and one photo that must stay silent. The silent one
# is the test that matters: a tool that cries wolf about an ordinary image
# loses the right to be believed about a backup key.
asset=$(mktemp -d)
./bin/sablier scan tests/fixtures/assets --json="$asset/out.json" --out="$asset/r.html" --quiet >/dev/null || true
shape=$(php -r '
	$rows = json_decode(file_get_contents($argv[1]), true);
	$byFile = [];
	foreach ($rows as $row) { $byFile[basename($row["file"])][] = $row; }
	$key = $byFile["logo-with-key.png"] ?? [];
	$payload = $byFile["banner-with-payload.png"] ?? [];
	$archive = $byFile["icon-is-an-archive.png"] ?? [];
	echo count($key) === 1 && $key[0]["algorithm"] === "rsa"
		&& count($payload) === 1 && $payload[0]["verdict"] === "declare" && $payload[0]["confidence"] !== "high"
		&& count($archive) === 1 && $archive[0]["verdict"] === "declare"
		&& !isset($byFile["ordinary.png"])
		? "ok" : "no";
' "$asset/out.json")
if [ "$shape" != "ok" ]; then
	echo "✗ assets: expected one key finding, two to confirm, and silence on the ordinary image"
	cat "$asset/out.json"
	rm -rf "$asset"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "assets" "key" "reported once"
printf '  ✓ %-24s %-10s %s\n' "assets" "hidden" "payload and disguise, to confirm"
printf '  ✓ %-24s %-10s %s\n' "assets" "ordinary" "silent"
rm -rf "$asset"

# --- published vulnerabilities in declared libraries -------------------------
# The claim that separates this from the rest of the report: a library with a
# published hole is a problem today, not in 2035. Without the advisory file the
# same lock file must stay plain inventory — a tool that guesses in the absence
# of data is worse than one that says it did not look.
adv=$(mktemp -d)
./bin/sablier scan tests/fixtures/advisories --json="$adv/plain.json" --out="$adv/r.html" --quiet >/dev/null || true
./bin/sablier scan tests/fixtures/advisories --advisories=tests/fixtures/advisories/advisories.json \
	--json="$adv/judged.json" --out="$adv/r.html" --quiet >/dev/null || true

verdicts=$(php -r '
	$read = static function (string $file): array {
		$out = [];
		foreach (json_decode(file_get_contents($file), true) as $row) { $out[$row["algorithm"]] = $row; }
		return $out;
	};
	$plain = $read($argv[1]);
	$judged = $read($argv[2]);
	// phpseclib is rsa, firebase/php-jwt is rsa-sign, otphp is sha1.
	$was = $plain["rsa"]["verdict"] ?? "?";
	$now = $judged["rsa"]["verdict"] ?? "?";
	$refs = $judged["rsa"]["references"] ?? [];
	$untouched = $judged["sha1"]["verdict"] ?? "?";   // no advisory in the fixture
	echo $was === "watch" && $now === "urgent" && in_array("CVE-2023-27560", $refs, true) && $untouched === "watch"
		? "ok" : "was=$was now=$now untouched=$untouched";
' "$adv/plain.json" "$adv/judged.json")
if [ "$verdicts" != "ok" ]; then
	echo "✗ advisories: expected watch → urgent for the vulnerable library only ($verdicts)"
	rm -rf "$adv"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "advisories" "verdict" "watch → urgent"

# A medium or low advisory is attached, never promoted: the threshold is the
# one make cve applies to our own images, and it has to be visible.
low=$(php -r '
	foreach (json_decode(file_get_contents($argv[1]), true) as $row) {
		if ($row["algorithm"] === "aes-256") { echo $row["verdict"]; return; }
	}
	echo "absent";
' "$adv/judged.json")
if [ "$low" = "urgent" ]; then
	echo "✗ advisories: a low-severity advisory promoted a finding"
	rm -rf "$adv"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "advisories" "threshold" "low not promoted"

# The collection keeps what this tool inventories and counts the rest; a
# project's whole dependency tree does not belong under a cryptographic heading.
scoped=$(php -r '
	foreach (["Lang", "Value", "Catalogue", "Finding", "SourceFile", "Detector/DetectorInterface", "Detector/DependencyDetector", "Advisories"] as $class) {
		require "src/$class.php";
	}
	$report = ["Results" => [["Vulnerabilities" => [
		["PkgName" => "phpseclib/phpseclib", "VulnerabilityID" => "CVE-1", "Severity" => "HIGH", "FixedVersion" => "3.0.19"],
		["PkgName" => "symfony/http-kernel", "VulnerabilityID" => "CVE-2", "Severity" => "CRITICAL"],
		["PkgName" => "lodash", "VulnerabilityID" => "CVE-3", "Severity" => "HIGH"],
	]]]];
	$collected = Sablier\Advisories::fromScannerReport($report, "test", "/tmp");
	echo count($collected["packages"]) === 1 && $collected["other_vulnerable_packages"] === 2 ? "ok" : "no";
')
if [ "$scoped" != "ok" ]; then
	echo "✗ advisories: the collection must keep cryptographic packages and count the others"
	rm -rf "$adv"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "advisories" "scope" "crypto kept, rest counted"
rm -rf "$adv"

# --- published defects, cited rather than asserted -------------------------
# A CVE is a dated fact somebody else published; the post-quantum deadline is
# not one. The table must cover the first family and leave the second alone,
# or the report turns a horizon into an accusation.
refs=$(php -r '
	$rows = json_decode(file_get_contents($argv[1]), true);
	$byAlgorithm = [];
	foreach ($rows as $row) { $byAlgorithm[$row["algorithm"]] = $row["references"]; }
	$broken = $byAlgorithm["sha1"] ?? [];
	$quantum = $byAlgorithm["rsa"] ?? ["unexpected"];
	echo $broken === ["CVE-2005-4900"] && $quantum === [] ? "ok" : "no";
' /tmp/sablier-test.json)
if [ "$refs" != "ok" ]; then
	echo "✗ references: a broken algorithm must carry its CVE, a quantum deadline must not"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "references" "sha1" "CVE-2005-4900"

# --- the audit document ------------------------------------------------------
# The second report is read by people who did not write the code and may have
# to weigh it in a dispute. Three things must hold: every finding is numbered
# so the opinion can cite it, nothing about the auditor is invented, and the
# document exists in the three languages like everything else.
aud=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --out="$aud/t.html" --audit="$aud/a.html" \
	--json="$aud/a.json" --quiet >/dev/null || true

# One long line of HTML: count occurrences, not lines.
facts=$(grep -o '<tr><td class="n">' "$aud/a.html" | wc -l | tr -d ' ')
findings=$(php -r 'echo count(json_decode(file_get_contents($argv[1]), true));' "$aud/a.json")
if [ "$facts" != "$findings" ]; then
	echo "✗ audit: $findings findings but $facts numbered facts"
	rm -rf "$aud"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "audit" "facts" "$facts numbered"

# The command is printed so a third party can repeat it, which means it has to
# be repeatable: the path of the machine that produced the document is neither
# useful to a reader nor ours to publish.
if grep -q "<code>$PWD/bin/sablier" "$aud/a.html"; then
	echo "✗ audit: the reproduction command carries an absolute path"
	rm -rf "$aud"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "audit" "command" "relative, and repeatable"

# An absent auditor prints as a field to complete, never as a plausible name.
if ! grep -q 'class="todo"' "$aud/a.html"; then
	echo "✗ audit: an unsupplied identity was not flagged as missing"
	rm -rf "$aud"
	exit 1
fi
php -r '
	$d = json_decode(file_get_contents("tests/fixtures/sample/sablier.json"), true);
	$d["audit"] = ["client" => "Acme", "auditor" => "A. Lambert", "organisation" => "Acme Audit",
		"reference" => "T-1", "mandate" => "regression test", "statement" => "regression test"];
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$aud/declared.json"
./bin/sablier scan tests/fixtures/sample --declare="$aud/declared.json" --out="$aud/t.html" \
	--audit="$aud/signed.html" --quiet >/dev/null || true
if grep -q 'class="todo"' "$aud/signed.html" || ! grep -q 'A. Lambert' "$aud/signed.html"; then
	echo "✗ audit: a supplied identity did not reach the document"
	rm -rf "$aud"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "audit" "identity" "declared or flagged"

# The auditor's identity is filled from their own file; the engagement is not,
# and a declaration that states a field wins over the convenience one.
cat >"$aud/identity.json" <<'IDENTITY'
{ "auditor": "A. Lambert", "organisation": "Lambert & Co", "client": "Wrong Client" }
IDENTITY
php -r '
	$d = json_decode(file_get_contents("tests/fixtures/sample/sablier.json"), true);
	$d["audit"] = ["client" => "Acme"];
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$aud/engagement.json"
SABLIER_IDENTITY="$aud/identity.json" ./bin/sablier scan tests/fixtures/sample --declare="$aud/engagement.json" \
	--out="$aud/t.html" --audit="$aud/merged.html" --quiet >/dev/null || true
if ! grep -q 'A. Lambert' "$aud/merged.html" || grep -q 'Wrong Client' "$aud/merged.html" || ! grep -q 'Acme' "$aud/merged.html"; then
	echo "✗ audit: the identity file must fill the blanks and lose every conflict"
	rm -rf "$aud"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "audit" "identity" "filled, declaration wins"

for lang in fr en es; do
	./bin/sablier scan tests/fixtures/sample --lang="$lang" --out="$aud/t.html" \
		--audit="$aud/$lang.html" --quiet >/dev/null || true
	if ! grep -q 'id="s10"' "$aud/$lang.html"; then
		echo "✗ audit: the $lang document is missing its tenth section"
		rm -rf "$aud"
		exit 1
	fi
done
printf '  ✓ %-24s %-10s %s\n' "audit" "languages" "fr en es"
rm -rf "$aud"

# --- signing ------------------------------------------------------------------
# A signature that verifies against whatever key came with it proves only that
# someone had a key; the expected key comes from the versioned declaration.
keydir=$(mktemp -d)
./bin/sablier keygen --out="$keydir/a.key" >"$keydir/a.out"
./bin/sablier keygen --out="$keydir/b.key" >"$keydir/b.out"
pub=$(grep -o '"signing_public_key": "[^"]*"' "$keydir/a.out" | cut -d'"' -f4)
other=$(grep -o '"signing_public_key": "[^"]*"' "$keydir/b.out" | cut -d'"' -f4)

php -r '
	$d = json_decode(file_get_contents("tests/fixtures/sample/sablier.json"), true);
	$d["signing_public_key"] = $argv[1];
	file_put_contents($argv[2], json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$pub" "$keydir/right.json"
php -r '
	$d = json_decode(file_get_contents("tests/fixtures/sample/sablier.json"), true);
	$d["signing_public_key"] = $argv[1];
	file_put_contents($argv[2], json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$other" "$keydir/wrong.json"

./bin/sablier scan tests/fixtures/sample --declare="$keydir/right.json" --sign="$keydir/a.key" \
	--out="$keydir/r.html" --quiet >/dev/null || true

signcheck() {
	if ./bin/sablier verify "$1" ${2:+--declare=$2} >/dev/null 2>&1; then result=valid; else result=rejected; fi
	if [ "$result" != "$3" ]; then
		echo "✗ signature $4: expected $3, got $result"
		rm -rf "$keydir"
		exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "signature" "$4" "$3"
}

signcheck "$keydir/r.html.sig" "$keydir/right.json" valid "declared key"
signcheck "$keydir/r.html.sig" "$keydir/wrong.json" rejected "another key"
php -r '
	$b = json_decode(file_get_contents($argv[1]), true);
	$b["digest"] = str_repeat("0", 64);
	file_put_contents($argv[2], json_encode($b));
' "$keydir/r.html.sig" "$keydir/tampered.sig"
signcheck "$keydir/tampered.sig" "" rejected "tampered digest"

# --- the sky of the keys -----------------------------------------------------
# A signed page draws its keys as a constellation, by Stellar's mapping. Three
# things keep the drawing honest. It is the one Stellar draws: a sky that
# depended on which program drew it would be worse than none, so the port must
# reproduce Stellar's own reference list exactly. It is the sky of the keys
# that signed, not of anything else on the page. And an unsigned report has no
# keys, so it draws nothing.
php -r '
	require "src/Sky.php";
	$vectors = json_decode(file_get_contents("tests/fixtures/stellar-v1.json"), true);
	foreach ($vectors as $v) {
		$sky = new Sablier\Sky(hex2bin($v["digest"]));
		$drawn = [$sky->name, array_map("array_values", $sky->stars), $sky->edges, array_map("array_values", $sky->field)];
		if ($drawn !== [$v["name"], $v["stars"], $v["edges"], $v["field"]]) {
			fwrite(STDERR, "✗ sky: the digest ".$v["digest"]." is not drawn as Stellar draws it\n");
			exit(1);
		}
	}
	printf("  ✓ %-24s %-10s %d reference skies, drawn as Stellar draws them\n", "sky", "mapping", count($vectors));
' || { rm -rf "$keydir"; exit 1; }
skyname=$(php -r '
	spl_autoload_register(static fn (string $c) => require "src/".str_replace("\\", "/", substr($c, 8)).".php");
	$b = json_decode(file_get_contents($argv[1]), true);
	echo (new Sablier\Sky(Sablier\Signature::keysHash($b["public_key"], $b["hybrid"]["public_key"] ?? "")))->name;
' "$keydir/r.html.sig")
if [ -z "$skyname" ] || [ "$(grep -c '<figure class="seal-sky">' "$keydir/r.html")" != 1 ] \
	|| ! grep -q "<strong>$skyname</strong>" "$keydir/r.html"; then
	echo "✗ sky: a signed page does not draw the sky of its keys [$skyname]"
	rm -rf "$keydir"; exit 1
fi
if grep -q 'class="seal-sky"' /tmp/sablier-test.html; then
	echo "✗ sky: an unsigned report draws a sky, and it has no keys"
	rm -rf "$keydir"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "sky" "page" "$skyname, on the signed page only"

# The same name by the two other roads. The message a reader receives carries
# it, and their own `sablier verify` computes it from the keys in the file: a
# page that drew another sky than its keys' would be contradicted by both.
# And a signature that fails names nothing: those keys are nobody's.
if ! grep -q "threema://compose?text=[^\"]*$(printf '%s' "$skyname" | sed 's/ /%20/')" "$keydir/r.html"; then
	echo "✗ sky: the Threema message does not name the sky of the keys"
	rm -rf "$keydir"; exit 1
fi
./bin/sablier verify "$keydir/r.html.sig" --declare="$keydir/right.json" --json="$keydir/v.json" >"$keydir/v.out" 2>&1 || true
if ! grep -q "$skyname" "$keydir/v.out" || ! grep -q "\"sky\": *\"$skyname\"" "$keydir/v.json"; then
	echo "✗ sky: verify does not name the sky of the keys"
	cat "$keydir/v.out"; rm -rf "$keydir"; exit 1
fi
./bin/sablier verify "$keydir/r.html.sig" --declare="$keydir/wrong.json" >"$keydir/v.out" 2>&1 || true
if grep -q "$skyname" "$keydir/v.out"; then
	echo "✗ sky: verify names the sky of keys whose signature it rejected"
	rm -rf "$keydir"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "sky" "named" "in the Threema message and by verify; not under a rejected signature"

# The whole hash, so that the drawing can be checked by something that is not
# this tool: half of it (the fingerprint) compares keys and draws nothing. The
# page and verify must print the same line, in the notation Stellar reads —
# SHA256: and 43 characters of unpadded base64, which decode to the 32 bytes
# the sky was drawn from.
skyhash=$(php -r '
	spl_autoload_register(static fn (string $c) => require "src/".str_replace("\\", "/", substr($c, 8)).".php");
	$b = json_decode(file_get_contents($argv[1]), true);
	$line = Sablier\Signature::fullFingerprint($b["public_key"], $b["hybrid"]["public_key"] ?? "");
	$raw = base64_decode(substr($line, 7), true);
	if (preg_match("#^SHA256:[A-Za-z0-9+/]{43}$#", $line) !== 1 || $raw === false || strlen($raw) !== 32
		|| (new Sablier\Sky($raw))->name !== $argv[2]) { exit(1); }
	echo $line;
' "$keydir/r.html.sig" "$skyname") || { echo "✗ sky: the whole hash is not a SHA256: line that draws the same sky"; rm -rf "$keydir"; exit 1; }
./bin/sablier verify "$keydir/r.html.sig" --declare="$keydir/right.json" --json="$keydir/v.json" >"$keydir/v.out" 2>&1 || true
if ! grep -qF "<code>$skyhash</code>" "$keydir/r.html" || ! grep -qF "$skyhash" "$keydir/v.out" \
	|| ! php -r 'exit((json_decode(file_get_contents($argv[1]), true)["signature"]["keys_sha256"] ?? "") === $argv[2] ? 0 : 1);' "$keydir/v.json" "$skyhash"; then
	echo "✗ sky: the page and verify do not print the same whole hash of the keys"
	rm -rf "$keydir"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "sky" "whole hash" "one SHA256: line on the page and in verify, which draws the same sky"

# --- the page itself, signed beside it ---------------------------------------
# The findings signature cannot cover a page that displays it, so a page edited
# by hand used to verify. Each page is now signed as the file it is, in
# <page>.page.sig, and one changed character fails the check.
if [ ! -s "$keydir/r.html.page.sig" ]; then
	echo "✗ page: a signed scan wrote no page signature"
	rm -rf "$keydir"; exit 1
fi
covers=$(php -r '
	$b = json_decode(file_get_contents($argv[1]), true);
	echo $b["covers"] ?? "?", "/", $b["file"] ?? "?", "/", $b["sha256"] === hash_file("sha256", $argv[2]) ? "same" : "other";
' "$keydir/r.html.page.sig" "$keydir/r.html")
if [ "$covers" != "page/r.html/same" ]; then
	echo "✗ page: the page signature describes [$covers]"
	rm -rf "$keydir"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "page" "sign" "r.html.page.sig, the hash of the file"

if ! ./bin/sablier verify "$keydir/r.html.sig" --declare="$keydir/right.json" >"$keydir/v.out" 2>&1 \
	|| ! grep -q "conforme à sa signature" "$keydir/v.out"; then
	echo "✗ page: an untouched page does not verify"
	cat "$keydir/v.out"; rm -rf "$keydir"; exit 1
fi
if ! ./bin/sablier verify "$keydir/r.html.page.sig" --declare="$keydir/right.json" >/dev/null 2>&1; then
	echo "✗ page: the page signature does not verify on its own"
	rm -rf "$keydir"; exit 1
fi
if ./bin/sablier verify "$keydir/r.html.page.sig" --declare="$keydir/wrong.json" >/dev/null 2>&1; then
	echo "✗ page: a page signed by a key the declaration does not name passed"
	rm -rf "$keydir"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "page" "verify" "beside the report, on its own, and the key checked"

# One character. Not a finding, not a verdict — a full stop.
cp "$keydir/r.html" "$keydir/r.html.orig"
php -r '
	$p = file_get_contents($argv[1]);
	$i = strpos($p, "</body>");
	file_put_contents($argv[1], substr_replace($p, ".", $i, 0));
' "$keydir/r.html"
if ./bin/sablier verify "$keydir/r.html.sig" >"$keydir/v.out" 2>&1; then
	echo "✗ page: a page changed by one character still verifies"
	rm -rf "$keydir"; exit 1
fi
if ! grep -q "MODIFIÉE après sa signature" "$keydir/v.out"; then
	echo "✗ page: the failure does not say the page was modified"
	cat "$keydir/v.out"; rm -rf "$keydir"; exit 1
fi
if ./bin/sablier verify "$keydir/r.html.page.sig" >/dev/null 2>&1; then
	echo "✗ page: the page signature on its own accepts a changed page"
	rm -rf "$keydir"; exit 1
fi
mv "$keydir/r.html.orig" "$keydir/r.html"
printf '  ✓ %-24s %-10s %s\n' "page" "tamper" "one character changed, verification fails"

# The signature file edited to match the edited page: the hash moves, the
# signature over it does not, and that is a different failure.
php -r '
	$b = json_decode(file_get_contents($argv[1]), true);
	$b["sha256"] = str_repeat("0", 64);
	file_put_contents($argv[2], json_encode($b));
' "$keydir/r.html.page.sig" "$keydir/forged.page.sig"
cp "$keydir/r.html" "$keydir/forged"
if ./bin/sablier verify "$keydir/forged.page.sig" >/dev/null 2>&1; then
	echo "✗ page: a page signature with an edited hash passed"
	rm -rf "$keydir"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "page" "forged" "an edited hash breaks the signature"

# A report from before page signatures: the findings still verify, and the
# reader is told the page itself was not checked — a note, not a failure.
mv "$keydir/r.html.page.sig" "$keydir/r.html.page.sig.kept"
if ! ./bin/sablier verify "$keydir/r.html.sig" --declare="$keydir/right.json" >"$keydir/v.out" 2>&1; then
	echo "✗ page: an older report without a page signature now fails"
	cat "$keydir/v.out"; rm -rf "$keydir"; exit 1
fi
if ! grep -q "pas de signature de la page" "$keydir/v.out"; then
	echo "✗ page: an older report is not told its page went unchecked"
	rm -rf "$keydir"; exit 1
fi
mv "$keydir/r.html.page.sig.kept" "$keydir/r.html.page.sig"
printf '  ✓ %-24s %-10s %s\n' "page" "older" "no page signature: said, not failed"

# The audit document is signed too, and prints the command that checks it.
./bin/sablier scan tests/fixtures/sample --declare="$keydir/right.json" --sign="$keydir/a.key" \
	--out="$keydir/p.html" --audit="$keydir/p-audit.html" --quiet >/dev/null || true
if [ ! -s "$keydir/p-audit.html.page.sig" ] || ! grep -q "sablier verify p-audit.html.page.sig" "$keydir/p-audit.html" \
	|| ! ./bin/sablier verify "$keydir/p-audit.html.page.sig" --declare="$keydir/right.json" >/dev/null 2>&1; then
	echo "✗ page: the audit document is not signed, or does not say how to check it"
	rm -rf "$keydir"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "page" "audit" "signed, named, checked"

# --- the footer says what left the machine -----------------------------------
# It used to promise that nothing was sent, which stopped being true with the
# probe, the timestamps and the anchoring. It now says, for the report it ends,
# what did leave — and "nothing" only when nothing did. Rendered in process:
# the variants that involve the network are built, not dialled.
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	Sablier\Lang::use("fr");
	$base = "Sablier n\x27enregistre rien et ne dépend de rien. ";
	$file = " Ce fichier ne charge aucune ressource externe : il se lit hors ligne et se transmet tel quel — par Threema.";
	$probe = ["target" => "example.org:443", "facts" => [], "notes" => []];
	$token = ["time" => "20261117000000Z", "authority" => "Example TSA", "algorithm" => "", "serial" => "1", "imprint" => str_repeat("ab", 32), "path" => "r.html.tsr"];
	$anchor = ["state" => "anchored", "height" => 975744, "time" => 1763337600, "calendars" => [], "path" => "r.html.ots", "since" => ""];
	$cases = [
		"nothing" => [[], [], null, "Pour ce rapport, rien n\x27est sorti de cette machine."],
		"probe" => [[$probe], [], null, "Pour ce rapport, rien d\x27autre n\x27est sorti de cette machine que : une poignée de main TLS, celle de n\x27importe quel navigateur, avec l\x27hôte déclaré (example.org:443)."],
		"timestamp" => [[], [$token], null, "Pour ce rapport, rien d\x27autre n\x27est sorti de cette machine que : l\x27empreinte des constats — 32 octets, dans une requête d\x27environ 70, jamais le code ni les constats eux-mêmes — vers l\x27autorité d\x27horodatage (Example TSA)."],
		"anchor" => [[], [$token], $anchor, "l\x27autorité d\x27horodatage (Example TSA) ; une empreinte de cette empreinte, mêlée à un nombre tiré au hasard (32 octets), vers les calendriers OpenTimestamps ; le numéro du bloc 975 744, pour lire son en-tête public dans la chaîne Bitcoin."],
	];
	foreach ($cases as $name => [$probes, $timestamps, $anchored, $expected]) {
		$analysis = new Sablier\Analysis([], Sablier\Declaration::load(null), "t", 0, [], 2026, probes: $probes, timestamps: $timestamps, anchor: $anchored);
		$html = (new Sablier\Reporter\HtmlReporter())->render($analysis);
		preg_match("#<footer>(.*)</footer>#s", $html, $m);
		$footer = html_entity_decode(strip_tags($m[1] ?? ""), ENT_QUOTES);
		if (!str_starts_with($footer, $base) || !str_contains($footer, $expected) || !str_ends_with($footer, $file) || str_contains($footer, "n\x27envoie rien")) {
			fwrite(STDERR, "✗ footer $name: [$footer]\n"); exit(1);
		}
		if (!str_contains($m[1], "<a href=\"#partager\">par Threema</a>") || !str_contains($html, "<p class=\"share\" id=\"partager\">")) {
			fwrite(STDERR, "✗ footer $name: the Threema link or its anchor is missing\n"); exit(1);
		}
	}
	printf("  ✓ %-24s %-10s %s\n", "footer", "egress", "nothing, probe, timestamp, anchor: each said, with its figures");
' || exit 1

# The PDF beside the report is linked, relatively, and hidden in print; one the
# report cannot reach with a relative link is not linked at all.
pdfdir=$(mktemp -d)
mkdir -p "$pdfdir/sub"
./bin/sablier scan tests/fixtures/sample --no-probe --quiet --out="$pdfdir/r.html" --pdf="$pdfdir/r.pdf" >/dev/null 2>&1 || true
./bin/sablier scan tests/fixtures/sample --no-probe --quiet --out="$pdfdir/b.html" --pdf="$pdfdir/sub/b 1.pdf" >/dev/null 2>&1 || true
./bin/sablier scan tests/fixtures/sample --no-probe --quiet --out="$pdfdir/sub/c.html" --pdf="$pdfdir/c.pdf" >/dev/null 2>&1 || true
if ! grep -q '<span class="footer-pdf">, ou <a href="r.pdf">en PDF</a></span>.</footer>' "$pdfdir/r.html" \
	|| ! grep -q '<a href="sub/b%201.pdf">en PDF</a>' "$pdfdir/b.html" \
	|| grep -q 'footer-pdf">' "$pdfdir/sub/c.html" || ! grep -q '#partager' "$pdfdir/sub/c.html" \
	|| ! grep -q '\.footer-pdf{display:none}' "$pdfdir/r.html"; then
	echo "✗ footer: the PDF link is wrong (same directory, below, above)"
	grep -o '<footer>.*</footer>' "$pdfdir/r.html" "$pdfdir/b.html" "$pdfdir/sub/c.html"
	rm -rf "$pdfdir"; exit 1
fi
rm -rf "$pdfdir"
printf '  ✓ %-24s %-10s %s\n' "footer" "pdf" "beside and below: linked; above: not; hidden in print"

# --- the page signature carries the page's size ------------------------------
# verify states it as a figure, and on a mismatch the size signed against the
# size now. The size is signed (sablier-page/2); a 0.13.1 file (sablier-page/1,
# no size) still verifies, and the field cannot be added or removed silently.
sz=$(mktemp -d)
./bin/sablier keygen --out="$sz/k.json" >/dev/null 2>&1
./bin/sablier scan tests/fixtures/sample --no-probe --quiet --out="$sz/r.html" --sign="$sz/k.json" >/dev/null 2>&1 || true
bytes=$(php -r 'echo number_format(filesize($argv[1]), 0, "", " ");' "$sz/r.html")
./bin/sablier verify "$sz/r.html.page.sig" >"$sz/v.out" 2>&1 || { echo "✗ size: an untouched page fails"; cat "$sz/v.out"; rm -rf "$sz"; exit 1; }
grep -q "page r.html ($bytes octets) : conforme" "$sz/v.out" || { echo "✗ size: verify does not state $bytes octets"; cat "$sz/v.out"; rm -rf "$sz"; exit 1; }
./bin/sablier verify "$sz/r.html.page.sig" --lang=en >"$sz/v.out" 2>&1 || true
grep -q "page r.html ($(php -r 'echo number_format(filesize($argv[1]));' "$sz/r.html") bytes): matches" "$sz/v.out" || { echo "✗ size: English does not group with a comma"; cat "$sz/v.out"; rm -rf "$sz"; exit 1; }
printf '<!-- added -->' >>"$sz/r.html"
now=$(php -r 'echo number_format(filesize($argv[1]), 0, "", " ");' "$sz/r.html")
./bin/sablier verify "$sz/r.html.page.sig" >"$sz/v.out" 2>&1 && { echo "✗ size: a longer page passed"; rm -rf "$sz"; exit 1; }
grep -q -- "— $bytes octets signés, $now octets maintenant." "$sz/v.out" || { echo "✗ size: the mismatch does not give both sizes"; cat "$sz/v.out"; rm -rf "$sz"; exit 1; }
for edit in drop bump; do
	php -r '
		$b = json_decode(file_get_contents($argv[1]), true);
		if ($argv[3] === "drop") { unset($b["size"]); } else { ++$b["size"]; }
		file_put_contents($argv[2], json_encode($b));
	' "$sz/r.html.page.sig" "$sz/edited.page.sig" "$edit"
	cp "$sz/r.html" "$sz/edited"
	if ./bin/sablier verify "$sz/edited.page.sig" >/dev/null 2>&1; then
		echo "✗ size: a page signature with its size edited ($edit) passed"
		rm -rf "$sz"; exit 1
	fi
done
rm -rf "$sz"
./bin/sablier verify tests/fixtures/page-v1/page.html.page.sig >"/tmp/sablier-v1.out" 2>&1 \
	&& grep -q "page page.html (231 octets) : conforme" /tmp/sablier-v1.out \
	|| { echo "✗ size: a 0.13.1 page signature no longer verifies"; cat /tmp/sablier-v1.out; exit 1; }
printf '  ✓ %-24s %-10s %s\n' "page" "size" "stated, compared, signed; a 0.13.1 file still verifies"

# --- one report succeeding another -------------------------------------------
# A chain nobody has to ask for: a second run over the same output path names
# the digest it replaces, inside what is signed. A pile of reports becomes an
# audit trail, and a missing link shows.
#
# The second run is given something to find. It used to be the identical scan,
# which linked a digest to itself and passed — a chain of links that said
# nothing, which is what a seal does when it moves and the findings do not.
cp "$keydir/r.html.sig" "$keydir/first.sig"
chainsrc=$(mktemp -d)
cp -R tests/fixtures/sample/. "$chainsrc/"
printf '<?php\n$x = md5("a second run with something new in it");\n' > "$chainsrc/added.php"
./bin/sablier scan "$chainsrc" --declare="$keydir/right.json" --sign="$keydir/a.key" \
	--out="$keydir/r.html" --quiet >/dev/null || true
rm -rf "$chainsrc"
chain=$(php -r '
	$first = json_decode(file_get_contents($argv[1]), true);
	$second = json_decode(file_get_contents($argv[2]), true);
	echo !isset($first["previous"]) && ($second["previous"] ?? "") === $first["digest"] ? "ok" : "no";
' "$keydir/first.sig" "$keydir/r.html.sig")
if [ "$chain" != "ok" ]; then
	echo "✗ chain: the second report must name the first, and the first must name nobody"
	rm -rf "$keydir"
	exit 1
fi
# And the link is inside the signature: verification still passes.
signcheck "$keydir/r.html.sig" "$keydir/right.json" valid "chained report"
printf '  ✓ %-24s %-10s %s\n' "chain" "previous" "named and signed"
rm -rf "$keydir"

# --- live probe, against a server we control -------------------------------
# Pointing the tool at somebody else's host to test our own code is neither
# necessary nor polite. A local TLS server pinned to a classical group tests
# the path that matters, deterministically — and it is how the "Peer Temp Key"
# parsing bug was found in the first place.
if command -v openssl >/dev/null 2>&1; then
	tmp=$(mktemp -d)
	openssl req -x509 -newkey rsa:2048 -keyout "$tmp/k.pem" -out "$tmp/c.pem" \
		-days 2 -nodes -subj "/CN=localhost" 2>/dev/null
	openssl s_server -cert "$tmp/c.pem" -key "$tmp/k.pem" -accept 14433 -groups X25519 -quiet >/dev/null 2>&1 &
	server=$!
	sleep 2

	group=$(./bin/sablier probe 127.0.0.1:14433 2>/dev/null | grep -o 'X25519[A-Za-z0-9]*' | head -1)
	kill "$server" 2>/dev/null
	# `|| true` matters: wait returns the killed process's status, and set -e
	# would end the run here with everything reported as passing.
	wait "$server" 2>/dev/null || true
	rm -rf "$tmp"

	if [ "$group" = "X25519" ]; then
		printf '  ✓ %-24s %-10s %s\n' "probe" "group" "X25519"
	else
		echo "✗ probe: expected the classical group X25519, got \"${group:-nothing}\""
		exit 1
	fi
else
	echo "  · probe test skipped: no openssl binary"
fi
# --- STARTTLS dialogues ------------------------------------------------------
# Mail servers belong to other people; these dialogues are checked against a
# twenty-line local server instead.
tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -keyout "$tmp/k.pem" -out "$tmp/c.pem" \
	-days 2 -nodes -subj "/CN=localhost" 2>/dev/null

port=14600
for proto in smtp imap pop3; do
	port=$((port + 1))
	php tests/starttls-server.php "$proto" "$port" "$tmp/c.pem" "$tmp/k.pem" >/dev/null 2>&1 &
	fake=$!
	sleep 1

	got=$(./bin/sablier probe "$proto://127.0.0.1:$port" 2>/dev/null | grep -c 'TLSv1' || true)
	kill "$fake" 2>/dev/null || true
	wait "$fake" 2>/dev/null || true

	if [ "$got" -ge 1 ]; then
		printf '  ✓ %-24s %-10s %s\n' "starttls" "$proto" "upgraded"
	else
		echo "✗ starttls $proto: no TLS after the upgrade"
		rm -rf "$tmp"
		exit 1
	fi
done
rm -rf "$tmp"

# --- mx:// -------------------------------------------------------------------
# A domain's mail servers come from its MX records, best priority first; a null
# MX or no record leaves the target as declared, and the probe says so instead
# of knocking on the domain's web server. DNS is replaced: CI has no say in it.
mx=$(php -r '
	spl_autoload_register(static function (string $c): void {
		$p = "src/".str_replace("\\", "/", substr($c, 8)).".php";
		if (is_file($p)) { require $p; }
	});
	$dns = static fn (array $records): Closure => static fn (string $d): array => $records;
	$out = [
		implode(",", Sablier\Probe::expand("mx://Example.org.", $dns([["host" => "b.example.net.", "pri" => 20], ["host" => "a.example.net", "pri" => 10], ["host" => "A.example.net", "pri" => 30]]))),
		implode(",", Sablier\Probe::expand("mx://example.org", $dns([["host" => ".", "pri" => 0]]))),
		implode(",", Sablier\Probe::expand("mx://example.org", $dns([]))),
		implode(",", Sablier\Probe::expand("example.org", $dns([["host" => "a.example.net", "pri" => 10]]))),
		Sablier\Lang::has("probe.mx.none") && (new Sablier\Probe())->run("mx://example.org")["notes"] !== [] ? "noted" : "silent",
	];
	echo implode("|", $out);
')
expected='smtp://a.example.net:25,smtp://b.example.net:25|mx://example.org|mx://example.org|example.org|noted'
if [ "$mx" = "$expected" ]; then
	printf '  ✓ %-24s %-10s %s\n' "mx" "expand" "by priority, null MX kept as declared"
else
	echo "✗ mx: expected \"$expected\", got \"$mx\""
	exit 1
fi

# --- mail policy ---------------------------------------------------------------
# What the domain requires of its mail, from DNS and one https file, both
# replaced here. The first case is a real one: two DMARC records, which RFC 7489
# says amount to none, and nothing requiring encryption — the state of the
# domain that publishes this tool, until 8 December 2026.
mail=$(php -r '
	spl_autoload_register(static function (string $c): void {
		$p = "src/".str_replace("\\", "/", substr($c, 8)).".php";
		if (is_file($p)) { require $p; }
	});
	$policy = static function (array $txt, ?string $sts, array $tlsa): Sablier\MailPolicy {
		return new Sablier\MailPolicy(1,
			static fn (string $n): array => $txt[$n] ?? [],
			static fn (string $u): ?string => $u === "https://mta-sts.example.org/.well-known/mta-sts.txt" ? $sts : null,
			static fn (string $n): ?array => $tlsa[$n] ?? ["records" => 0, "secure" => true],
		);
	};
	$mx = ["mx1.mail.example.net", "mx2.mail.example.net"];
	$say = static function (array $r): string {
		$algos = array_map(static fn (Sablier\Finding $f): string => $f->algorithm, $r["findings"]);
		return (implode("+", $algos) ?: "none")."/".count($r["notes"]);
	};
	$testing = "version: STSv1\r\nmode: testing\r\nmx: mx1.mail.example.net\r\nmx: mx2.mail.example.net\r\nmax_age: 86400\r\n";
	$enforce = "version: STSv1\nmode: enforce\nmx: *.mail.example.net\nmax_age: 604800\n";
	$out = [
		// Two DMARC records, no MTA-STS, no DANE.
		$say($policy(["_dmarc.example.org" => ["v=DMARC1; p=none; rua=mailto:a@example.org", "v=DMARC1; p=none; rua=mailto:b@example.com"]], null, [])->run("example.org", $mx)),
		// One record in quarantine, reports to another domain that accepts them, MTA-STS testing, TLS-RPT.
		$say($policy([
			"_dmarc.example.org" => ["v=DMARC1; p=quarantine; rua=mailto:a@example.org,mailto:b@example.com"],
			"example.org._report._dmarc.example.com" => ["v=DMARC1"],
			"_mta-sts.example.org" => ["v=STSv1; id=20261208"],
			"_smtp._tls.example.org" => ["v=TLSRPTv1; rua=mailto:a@example.org"],
		], $testing, [])->run("example.org", $mx)),
		// The same, without the other domain accepting the reports: one note more.
		$say($policy([
			"_dmarc.example.org" => ["v=DMARC1; p=quarantine; rua=mailto:a@example.org,mailto:b@example.com"],
			"_mta-sts.example.org" => ["v=STSv1; id=20261208"],
			"_smtp._tls.example.org" => ["v=TLSRPTv1; rua=mailto:a@example.org"],
		], $testing, [])->run("example.org", $mx)),
		// Enforce through a wildcard that covers one label only, reject, a third MX left out.
		$say($policy([
			"_dmarc.example.org" => ["v=DMARC1; p=reject"],
			"_mta-sts.example.org" => ["v=STSv1; id=1"],
			"_smtp._tls.example.org" => ["v=TLSRPTv1; rua=mailto:a@example.org"],
		], $enforce, [])->run("example.org", [...$mx, "a.b.mail.example.net"])),
		// DANE on every MX under DNSSEC, no MTA-STS: required all the same.
		$say($policy(["_dmarc.example.org" => ["v=DMARC1; p=reject"]], null, [
			"_25._tcp.mx1.mail.example.net" => ["records" => 1, "secure" => true],
			"_25._tcp.mx2.mail.example.net" => ["records" => 2, "secure" => true],
		])->run("example.org", $mx)),
		// DANE records the resolver did not validate: ignored, and said.
		$say($policy(["_dmarc.example.org" => ["v=DMARC1; p=reject"]], null, [
			"_25._tcp.mx1.mail.example.net" => ["records" => 1, "secure" => false],
		])->run("example.org", $mx)),
		// Announced, but the policy cannot be fetched: as if there were none.
		$say($policy(["_dmarc.example.org" => ["v=DMARC1; p=reject"], "_mta-sts.example.org" => ["v=STSv1; id=1"]], null, [])->run("example.org", $mx)),
		// No mail server: DMARC alone, since a domain that receives nothing can still be forged.
		$say($policy([], null, [])->run("example.org", [])),
	];
	echo implode("|", $out);
')
expected='mail-spoofable+mail-tls-optional/0|mail-tls-optional/1|mail-tls-optional/2|none/1|none/0|mail-tls-optional/1|mail-tls-optional/1|mail-spoofable/0'
if [ "$mail" = "$expected" ]; then
	printf '  ✓ %-24s %-10s %s\n' "mail" "policy" "DMARC, MTA-STS, TLS-RPT, DANE"
else
	echo "✗ mail: expected \"$expected\", got \"$mail\""
	exit 1
fi

# --- a session handed over through a tunnel ----------------------------------
# A bind address is a bad judge of exposure: behind an SSH tunnel and a reverse
# proxy the server stays on the loopback and the link is still public. --expose
# mints the key anyway, --public prints the address to hand over, and the key is
# then required on every page.
exp=$(mktemp -d)
cp -R tests/fixtures/sample/. "$exp/"
rm -f "$exp/sablier.json"
./bin/sablier serve "$exp" --out="$exp/sablier.json" --port=8793 \
	--expose --public=https://audit.example.org >"$exp/serve.log" 2>&1 &
server=$!
sleep 2

key=$(sed -n 's#.*https://audit\.example\.org/?k=\([0-9a-f]*\).*#\1#p' "$exp/serve.log")
guard=$(php -r '
	$base = "http://127.0.0.1:8793";
	$code = static function (string $url): int {
		@file_get_contents($url, false, stream_context_create(["http" => ["ignore_errors" => true]]));
		foreach ($http_response_header ?? [] as $line) {
			if (preg_match("#^HTTP/\S+ (\d{3})#", $line, $m) === 1) { return (int) $m[1]; }
		}
		return 0;
	};
	printf("%d/%d", $code($base."/"), $code($base."/?k=".$argv[1]));
' "$key")
kill "$server" 2>/dev/null || true
wait "$server" 2>/dev/null || true
pkill -f "127.0.0.1:8793" 2>/dev/null || true

if [ -z "$key" ]; then
	echo "✗ expose: no key in the link that was handed over"
	cat "$exp/serve.log"; rm -rf "$exp"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "expose" "--public" "named, keyed"
if [ "$guard" != "403/200" ]; then
	echo "✗ expose: the key is not enforced (got $guard, wanted 403/200)"
	cat "$exp/serve.log"; rm -rf "$exp"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "expose" "guard" "403 without, 200 with"
rm -rf "$exp"

# --- three READMEs that still describe the same tool --------------------------
# The English one governs and the others are translations, which rot in silence
# unless something counts them. Headings are the cheap half of that: a section
# added to one and not the others shows up here rather than in front of a reader
# who does not read English.
for level in "^## " "^### "; do
	en=$(grep -c "$level" README.md || true)
	fr=$(grep -c "$level" README.fr.md || true)
	es=$(grep -c "$level" README.es.md || true)
	if [ "$en" != "$fr" ] || [ "$en" != "$es" ]; then
		echo "✗ readme: $level — en=$en fr=$fr es=$es, the translations have drifted"
		exit 1
	fi
done
printf '  ✓ %-24s %-10s %s\n' "readme" "three langs" "same sections in en, fr and es"

# The README was 1,484 lines and is now a page per subject under docs/, in the
# same three languages. That moved the rot rather than removing it: the drift to
# watch is now per document, and a section added to one translation and not the
# others is invisible to the check above.
for doc in advisories breach closed-network declaring design detection judging network pipeline reports signing; do
	for level in "^## " "^### "; do
		en=$(grep -c "$level" "docs/$doc.md" || true)
		fr=$(grep -c "$level" "docs/$doc.fr.md" || true)
		es=$(grep -c "$level" "docs/$doc.es.md" || true)
		if [ "$en" != "$fr" ] || [ "$en" != "$es" ]; then
			echo "✗ docs: $doc $level — en=$en fr=$fr es=$es, the translations have drifted"
			exit 1
		fi
	done
done
printf '  ✓ %-24s %-10s %s\n' "docs" "11 pages" "same sections in en, fr and es"

# And every link the three READMEs make must resolve. A README that is now
# mostly a map of other files fails in a new way: silently, by pointing at a
# page that was renamed or never written.
missing=0
for readme in README.md README.fr.md README.es.md; do
	for target in $(grep -oE '\]\((docs|examples)/[A-Za-z0-9._-]+\)' "$readme" | sed 's/^](//; s/)$//' | sort -u); do
		[ -e "$target" ] || { echo "✗ readme: $readme points at $target, which does not exist"; missing=1; }
	done
done
[ "$missing" -eq 0 ] || exit 1
printf '  ✓ %-24s %-10s %s\n' "readme links" "three langs" "every docs/ and examples/ target exists"

# --- no image this repository runs is named by a tag alone --------------------
# A tag is a pointer somebody else moves. The Makefile pinned its three images by
# digest and the launcher — the one thing a reader with no PHP actually runs —
# still named the bare tag, which is the worse half of the inconsistency: the
# checked digest sat beside it in the same directory. Two assertions, because the
# first alone would pass on two different digests.
launcher=$(sed -n 's/^image=${SABLIER_PHP_IMAGE:-\(.*\)}$/\1/p' sablier)
makefile=$(sed -n 's/^PHP_IMAGE ?= //p' Makefile)
case "$launcher" in
	*@sha256:*) ;;
	*) echo "✗ images: the launcher names '$launcher', a tag and not a digest"; exit 1 ;;
esac
if [ "$launcher" != "$makefile" ]; then
	echo "✗ images: launcher '$launcher' and Makefile '$makefile' disagree"
	exit 1
fi
for pinned in $(sed -n 's/^\(PHP\|TRIVY\)_IMAGE ?= //p' Makefile); do
	case "$pinned" in
		*@sha256:*) ;;
		*) echo "✗ images: $pinned is a tag and not a digest"; exit 1 ;;
	esac
done
case "$(sed -n 's/^PHPSTAN_SHA256 ?= //p' Makefile)" in
	*[!0-9a-f]*|'') echo "✗ images: phpstan.phar is not pinned by a SHA-256"; exit 1 ;;
	????????????????????????????????????????????????????????????????) ;;
	*) echo "✗ images: phpstan.phar's pin is not a SHA-256"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "images" "by digest" "launcher and Makefile pin the same bytes"

# --- the questions that can change something, first ---------------------------
# SHA-256 is sound at every lifetime, so a subject made only of it cannot be
# changed by any answer. On the first real project this tool was pointed at,
# that was question one of four. It is asked last now — not dropped, since the
# declaration outlives the scan.
ord=$(./bin/sablier worksheet tests/fixtures/order --out=/tmp/sablier-order.html >/dev/null 2>&1; php -r '
	$h = file_get_contents("/tmp/sablier-order.html");
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	echo implode(" ", array_map(static fn (array $s): string => implode(",", $s["paths"]), $d["subjects"]));
')
rm -f /tmp/sablier-order.html
if [ "$ord" != "src/Risky src/Safe" ]; then
	echo "✗ interview: the subject that decides nothing is not asked last ($ord)"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "order" "what can change a verdict comes first"

# The fixture that found this also found a hole: RSA used directly through
# openssl_public_encrypt was detected by nothing at all.
if ! ./bin/sablier scan tests/fixtures/order --json=/tmp/sablier-order.json --airgap --quiet >/dev/null 2>&1; then :; fi
if ! grep -q '"algorithm": "rsa"' /tmp/sablier-order.json; then
	echo "✗ detector: openssl_public_encrypt is invisible again"
	rm -f /tmp/sablier-order.json; exit 1
fi
rm -f /tmp/sablier-order.json
printf '  ✓ %-24s %-10s %s\n' "detector" "rsa" "openssl_public_encrypt is seen"

# --- the managed services, as far as a file can tell --------------------------
# Every report carries the line "the cryptography of your managed services
# appears in no file of this repository". That is true of an application, and
# false the moment the infrastructure sits beside it as code.
tf=$(mktemp -d)
./bin/sablier scan tests/fixtures/terraform --json="$tf/t.json" --out="$tf/t.html" \
	--airgap --quiet >/dev/null 2>&1 || true
found=$(php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	$v = [];
	foreach ($f as $x) { $v[] = $x["verdict"]."/".$x["algorithm"]; }
	sort($v);
	echo implode(" ", $v);
' "$tf/t.json")
# Encryption switched off at rest, a TLS floor below what is negotiated, the
# object encryption that is fine, and the two keys the infrastructure makes.
want="clear/aes-256 urgent/plaintext urgent/tls-obsolete watch/ecdsa watch/rsa-sign"
if [ "$found" != "$want" ]; then
	echo "✗ terraform: expected [$want], got [$found]"
	rm -rf "$tf"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "terraform" "decisions" "encryption off, TLS floor, keys"

# The commented-out attribute at the end of the fixture must count for nothing.
if [ "$(grep -c 'storage_encrypted' tests/fixtures/terraform/main.tf)" != "2" ]; then
	echo "✗ terraform: the fixture lost its commented-out decision"
	rm -rf "$tf"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "terraform" "comments" "a mention is still not a decision"

if ! grep -q "fournisseur\|provider\|proveedor" "$tf/t.html"; then
	echo "✗ terraform: the blind spot still claims nothing was read"
	rm -rf "$tf"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "terraform" "blind spot" "reworded, not removed"
rm -rf "$tf"

# --- Go ------------------------------------------------------------------------
# Go names its cryptography by package, so the detector reads qualified calls.
# Pinned: an HMAC is its own finding and not also its digest, a digest in a
# _test.go file is noise, a call in a comment is nothing, AES without a known
# key size is left to declare, and a TLS configuration's floor and hybrid group
# are read by name.
gd=$(mktemp -d)
./bin/sablier scan tests/fixtures/go --json="$gd/g.json" --out="$gd/g.html" --airgap --quiet >/dev/null 2>&1 || true
found=$(php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	$v = [];
	foreach ($f as $x) { $v[] = $x["verdict"]."/".$x["algorithm"]; }
	sort($v);
	echo implode(" ", $v);
' "$gd/g.json")
want="clear/hmac-sha1 clear/ml-kem clear/sha256 clear/sha3 declare/undetermined noise/sha1 urgent/md5 urgent/tls-obsolete watch/ecdsa watch/ed25519 watch/rsa-sign"
if [ "$found" != "$want" ]; then
	echo "✗ go: expected [$want], got [$found]"
	rm -rf "$gd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "go" "calls" "digests, signatures, key exchange, TLS by name"
if ! grep -q "crypto/tls" "$gd/g.html"; then
	echo "✗ go: the report no longer says what crypto/tls decides out of sight"
	rm -rf "$gd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "go" "blind spot" "crypto/tls and crypto/x509, said"
rm -rf "$gd"

# --- JavaScript ----------------------------------------------------------------
# WebCrypto names its algorithms as strings, node:crypto in OpenSSL's spelling.
# Pinned: AES's size is read from a generateKey's length and left to declare
# otherwise, PBKDF2 is found as a name and as a call, an HMAC carries its own
# digest, a hash given as a parameter is not a digest of its own, a digest in an
# e2e/ folder is noise, and a sentence, a comment or a minified bundle is
# nothing.
jd=$(mktemp -d)
./bin/sablier scan tests/fixtures/javascript --json="$jd/j.json" --out="$jd/j.html" --airgap --quiet >/dev/null 2>&1 || true
found=$(php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	$v = [];
	foreach ($f as $x) { $v[] = $x["verdict"]."/".$x["algorithm"]; }
	sort($v);
	echo implode(" ", $v);
' "$jd/j.json")
want="clear/aes-256 clear/aes-256 clear/hmac-sha1 clear/pbkdf2 clear/pbkdf2 clear/sha256 declare/undetermined noise/sha256 urgent/md5 urgent/sha1 watch/ed25519 watch/rsa"
if [ "$found" != "$want" ]; then
	echo "✗ javascript: expected [$want], got [$found]"
	rm -rf "$jd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "javascript" "calls" "WebCrypto and node:crypto, by name"
if php -r '$f = json_decode(file_get_contents($argv[1]), true); foreach ($f as $x) { if (str_ends_with($x["file"], "measures.js")) exit(0); } exit(1);' "$jd/j.json"; then
	echo "✗ javascript: a name in data (measures.js) was taken for a WebCrypto call"
	rm -rf "$jd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "javascript" "data" "a quoted name outside WebCrypto is not a call"
if ! grep -q "JavaScript" "$jd/j.html"; then
	echo "✗ javascript: the report no longer says what it cannot see"
	rm -rf "$jd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "javascript" "blind spot" "a name read from a variable, said"
rm -rf "$jd"

# --- telling an identifier from a security control ---------------------------
# Every line of this fixture was taken from a public repository during the
# false-positive measurement (docs/false-positives.md): 82 of the first 20
# repositories' 89 reds were wrong, and 3 of 21 still are across 31. The rules
# that fixed it are subtle enough to rot quietly, so the verdicts are pinned here.
dg=$(mktemp -d)
./bin/sablier scan tests/fixtures/digests --json="$dg/d.json" --airgap --quiet >/dev/null 2>&1 || true
counts=$(php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	$v = [];
	foreach ($f as $x) { $v[$x["verdict"]] = ($v[$x["verdict"]] ?? 0) + 1; }
	printf("%d/%d/%d/%d", $v["noise"] ?? 0, $v["urgent"] ?? 0, $v["clear"] ?? 0, $v["watch"] ?? 0);
' "$dg/d.json")
rm -rf "$dg"
# Five identifiers, three real uses of a broken digest, two things to leave
# alone, two table entries to confirm — and nothing at all for the call that
# only appears in a comment.
if [ "$counts" != "5/3/2/2" ]; then
	echo "✗ digests: identity and security no longer tell apart (noise/urgent/clear/watch = $counts)"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "digests" "identity" "hash codes, locks and filenames are noise"
printf '  ✓ %-24s %-10s %s\n' "digests" "security" "tokens, fingerprints and KDFs stay red"
printf '  ✓ %-24s %-10s %s\n' "digests" "hmac" "a keyed digest is not its digest"
printf '  ✓ %-24s %-10s %s\n' "digests" "tables" "a protocol's algorithm list is inventory"

# --- a checksum where a signature should be -----------------------------------
# Found by writing a blog post: a reset link signed with crc32() and an auth
# token checked with hash('crc32b') produced nothing at all, and the report's
# blind spots did not say so. The fixture keeps both sides: the same function
# verifying a download, sharding a session or naming an ETag must stay silent,
# and the keyed control beside them must stay clear.
ck=$(mktemp -d)
./bin/sablier scan tests/fixtures/checksums --json="$ck/c.json" --out="$ck/c.html" --airgap --quiet >/dev/null 2>&1 || true
counts=$(php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	$v = [];
	foreach ($f as $x) { $k = $x["verdict"]."/".$x["algorithm"]; $v[$k] = ($v[$k] ?? 0) + 1; }
	printf("%d/%d/%d/%d", $v["urgent/checksum"] ?? 0, $v["noise/md5"] ?? 0, $v["clear/hmac-sha256"] ?? 0, count($f));
' "$ck/c.json")
# Three checksums doing a signature's job, the md5 its function name still
# files as an identifier, the HMAC — and nothing from Integrity.php or from
# the Luhn check, which no rule can see.
if [ "$counts" != "3/1/1/5" ]; then
	echo "✗ checksums: a lock and an integrity check no longer tell apart (urgent/noise/clear/total = $counts)"
	rm -rf "$ck"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "checksums" "locks" "crc32 beside a token or a link is red"
printf '  ✓ %-24s %-10s %s\n' "checksums" "integrity" "crc32 on a file, a shard or an etag is silent"
if ! grep -q "Luhn" "$ck/c.html"; then
	echo "✗ checksums: the report no longer says it cannot see a Luhn check"
	rm -rf "$ck"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "checksums" "blind spot" "a hand-written Luhn is declared unseen"
rm -rf "$ck"

# --- health data, where the lifetime is written in law -----------------------
# The input this tool normally has to go and ask for is, in health, set by the
# Code de la santé publique: twenty years for a patient record, up to seventy
# for pharmacovigilance. Against a 2030 deadline the arithmetic is not close,
# and the fixture exists so that stops being a claim.
hd=$(mktemp -d)
./bin/sablier scan tests/fixtures/health --json="$hd/h.json" --out="$hd/h.html" \
	--airgap --quiet >/dev/null 2>&1 || true
verdicts=$(php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	$v = [];
	foreach ($f as $x) { $v[$x["verdict"]] = ($v[$x["verdict"]] ?? 0) + 1; }
	printf("%d/%d", $v["compromised"] ?? 0, \count($f));
' "$hd/h.json")
if [ "$verdicts" != "2/2" ]; then
	echo "✗ health: expected both findings compromised, got $verdicts"
	rm -rf "$hd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "health" "verdicts" "twenty and seventy years, both lost"

# The crossing dates are the readable half of that arithmetic, and both are
# decades in the past: 2030 − 70 + 1 and 2030 − 20 + 1.
if ! grep -q "1961" "$hd/h.html" || ! grep -q "2011" "$hd/h.html"; then
	echo "✗ health: the crossing dates are not what the retention implies"
	rm -rf "$hd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "health" "crossing" "1961 and 2011, both long past"
rm -rf "$hd"

# --- the classical half of a hybrid is kept on purpose -----------------------
# A finding is about one line; hybridation is a property of the composition. The
# tool cannot see that another call signs the same bytes, so the declaration
# says it — and a verdict telling somebody to retire the classical half of a
# hybrid is telling them to undo it.
hyb=$(mktemp -d)
cp -R tests/fixtures/sample/. "$hyb/"
before=$(./bin/sablier scan "$hyb" --json="$hyb/a.json" --no-probe --quiet >/dev/null 2>&1 || true; php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	foreach ($f as $x) { if ($x["algorithm"] === "rsa-sign" && $x["file"] === "deploy/backup.sh") { echo $x["verdict"]; return; } }
' "$hyb/a.json")
# The fixture signs with RSA twice (deploy/backup.sh, src/Tokens.php): the one
# read is named, not the first found.
# On the domain that already owns the finding: resolve() keeps the first glob
# that matches, so a domain appended at the end would never be reached.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["domains"]["backups"]["hybrid"] = true;
	file_put_contents($argv[1], json_encode($d));
' "$hyb/sablier.json"
after=$(./bin/sablier scan "$hyb" --json="$hyb/b.json" --out="$hyb/b.html" --no-probe --quiet >/dev/null 2>&1 || true; php -r '
	$f = json_decode(file_get_contents($argv[1]), true);
	foreach ($f as $x) { if ($x["algorithm"] === "rsa-sign" && $x["file"] === "deploy/backup.sh") { echo $x["verdict"]; return; } }
' "$hyb/b.json")
if [ "$before" != "watch" ] || [ "$after" != "clear" ]; then
	echo "✗ hybrid: a declared pairing did not change the verdict ($before → $after)"
	rm -rf "$hyb"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "hybrid domain" "verdict" "kept on purpose, not to migrate"

# Declared, never observed — and the report has to say which.
if ! grep -qi "déclaration\|declaration\|declarac" "$hyb/b.html"; then
	echo "✗ hybrid: the report does not say the pairing is only declared"
	rm -rf "$hyb"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "hybrid domain" "blind spot" "asserted, not observed"
rm -rf "$hyb"

# --- the signature this tool tells everybody else to migrate to --------------
# Ed25519 always, ML-DSA-65 in addition where OpenSSL 3.5 can make one. Skipped
# rather than failed on an older library, which is the behaviour being tested.
if openssl list -signature-algorithms 2>/dev/null | grep -qi "ML-DSA-65"; then
	pq=$(mktemp -d)
	cp -R tests/fixtures/sample/. "$pq/"
	./bin/sablier keygen --out="$pq/k.key" >/dev/null 2>&1
	if [ ! -s "$pq/k.key.ml-dsa.pem" ]; then
		echo "✗ hybrid: keygen made no post-quantum key"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "hybrid" "keygen" "two keys, beside each other"

	./bin/sablier scan "$pq" --out="$pq/r.html" --sign="$pq/k.key" --no-probe --quiet >/dev/null 2>&1 || true
	both=$(php -r '
		$b = json_decode(file_get_contents($argv[1]), true);
		echo ($b["algorithm"] ?? "?"), "+", ($b["hybrid"]["algorithm"] ?? "none");
	' "$pq/r.html.sig")
	if [ "$both" != "Ed25519+ML-DSA-65" ]; then
		echo "✗ hybrid: the report carries [$both]"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "hybrid" "sign" "both signatures on one report"

	# The page is signed by the same two schemes. A page held by Ed25519 alone
	# beside a hybrid findings signature would be the weak half of the seal.
	both=$(php -r '
		$b = json_decode(file_get_contents($argv[1]), true);
		echo ($b["algorithm"] ?? "?"), "+", ($b["hybrid"]["algorithm"] ?? "none");
	' "$pq/r.html.page.sig")
	if [ "$both" != "Ed25519+ML-DSA-65" ]; then
		echo "✗ hybrid: the page signature carries [$both]"
		rm -rf "$pq"; exit 1
	fi
	php -r '
		$b = json_decode(file_get_contents($argv[1]), true);
		unset($b["hybrid"]);
		file_put_contents($argv[2], json_encode($b));
	' "$pq/r.html.page.sig" "$pq/r.html.page.sig.full"
	mv "$pq/r.html.page.sig" "$pq/keep"; mv "$pq/r.html.page.sig.full" "$pq/r.html.page.sig"
	if ./bin/sablier verify "$pq/r.html.sig" >/dev/null 2>&1; then
		echo "✗ hybrid: a page signature stripped of its post-quantum half passed"
		rm -rf "$pq"; exit 1
	fi
	mv "$pq/keep" "$pq/r.html.page.sig"
	printf '  ✓ %-24s %-10s %s\n' "hybrid" "page" "the page signed twice too, and a stripped half fails"

	if ! ./bin/sablier verify "$pq/r.html.sig" 2>&1 | grep -q "ML-DSA-65"; then
		echo "✗ hybrid: verify says nothing about the second signature"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "hybrid" "verify" "both checked, both named"

	# A post-quantum signature that does not match must fail the whole file,
	# even though the Ed25519 half still holds.
	php -r '
		$b = json_decode(file_get_contents($argv[1]), true);
		$sig = base64_decode($b["hybrid"]["signature"]);
		$sig[10] = $sig[10] === "A" ? "B" : "A";
		$b["hybrid"]["signature"] = base64_encode($sig);
		file_put_contents($argv[1], json_encode($b));
	' "$pq/r.html.sig"
	if ./bin/sablier verify "$pq/r.html.sig" 2>&1 | grep -q "valide, Ed25519 et post-quantique\|valid, Ed25519 and post-quantum"; then
		echo "✗ hybrid: a forged post-quantum signature passed"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "hybrid" "tamper" "a forged second half fails the file"

	# The post-quantum key is vouched for by the declaration, like the other
	# one. Without that it would be asserted by the very file it signs, which
	# is worth nothing to whoever can already forge the Ed25519 half — and that
	# reader is the only reason this signature exists.
	./bin/sablier keygen --out="$pq/other.key" >/dev/null 2>&1
	php -r '
		$d = json_decode(file_get_contents($argv[1]), true);
		$d["signing_public_key_pq"] = shell_exec("openssl pkey -in ".escapeshellarg($argv[2])." -pubout 2>/dev/null");
		file_put_contents($argv[1], json_encode($d));
	' "$pq/sablier.json" "$pq/other.key.ml-dsa.pem"
	if ! ./bin/sablier verify "$pq/r.html.sig" --declare="$pq/sablier.json" 2>&1 | grep -qi "reconna\|vouches\|reconoce"; then
		echo "✗ hybrid: a post-quantum key nobody vouched for was accepted"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "hybrid" "key" "the declaration vouches for both"

	# The key an auditor should actually want: made for one report, used once,
	# gone. Nothing to store, and the fingerprint is what ties the document to
	# a person — carried by a channel that proves who they are.
	eph=$(./bin/sablier scan "$pq" --out="$pq/e.html" --sign=ephemeral --no-probe 2>&1 \
		| grep -oE "[0-9A-F]{4}( [0-9A-F]{4}){7}" | head -1)
	if [ -z "$eph" ]; then
		echo "✗ ephemeral: no fingerprint printed"
		rm -rf "$pq"; exit 1
	fi
	if grep -q "PRIVATE" "$pq/e.html.sig"; then
		echo "✗ ephemeral: a private key reached the signature file"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "ephemeral" "sign" "one key, one report, one fingerprint"

	# The key is destroyed after the pages are signed, not before: the page
	# signature carries the same pair as the findings one, both halves.
	same=$(php -r '
		$a = json_decode(file_get_contents($argv[1]), true);
		$b = json_decode(file_get_contents($argv[2]), true);
		echo $a["public_key"] === $b["public_key"] && ($a["hybrid"]["public_key"] ?? 1) === ($b["hybrid"]["public_key"] ?? 2) ? "same" : "other";
	' "$pq/e.html.sig" "$pq/e.html.page.sig")
	if [ "$same" != "same" ] || ! ./bin/sablier verify "$pq/e.html.page.sig" --fingerprint="$eph" >/dev/null 2>&1; then
		echo "✗ ephemeral: the page is not signed by the key made for this report"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "ephemeral" "page" "the page signed by the same one-off key"

	if ! ./bin/sablier verify "$pq/e.html.sig" --fingerprint="$eph" >/dev/null 2>&1; then
		echo "✗ ephemeral: the printed fingerprint does not check out"
		rm -rf "$pq"; exit 1
	fi
	if ./bin/sablier verify "$pq/e.html.sig" --fingerprint="0000 0000 0000 0000 0000 0000 0000 0000" >/dev/null 2>&1; then
		echo "✗ ephemeral: a fingerprint nobody gave was accepted"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "ephemeral" "fingerprint" "checked, and a wrong one refused"

	# And the report says what it carries. A document signed twice whose own
	# seal claims one signature is the report contradicting itself, which is
	# the fault this block exists to catch.
	if ! grep -q "Ed25519 + ML-DSA-65" "$pq/e.html"; then
		echo "✗ ephemeral: the report does not name both of its signatures"
		rm -rf "$pq"; exit 1
	fi
	if grep -q "seal-caveat.*vuln\|classe lui-même comme vulnérable" "$pq/e.html"; then
		echo "✗ ephemeral: the report still warns its signature is quantum-vulnerable"
		rm -rf "$pq"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "ephemeral" "seal" "the report names both signatures"
	rm -rf "$pq"
else
	printf '  · %-24s %-10s %s\n' "hybrid" "skipped" "no ML-DSA in this OpenSSL"
fi

# --- a closed site: refuse, and print anyway ---------------------------------
# --airgap is not --no-probe with a different name. One skips a step, the other
# refuses the commands that would reach out — and still produces a PDF, because
# a report that cannot be printed cannot be signed or filed.
for forbidden in probe advisories; do
	if ./bin/sablier "$forbidden" --airgap example.org >/dev/null 2>&1; then
		echo "✗ airgap: $forbidden ran anyway"
		exit 1
	fi
done
# --timestamp reaches an authority over HTTP. It was written after the airgap
# switch and was not wired into it, so on a closed site it would have tried.
if SABLIER_AIRGAP=1 ./bin/sablier scan tests/fixtures/sample --out=/tmp/sablier-gap.html \
	--sign=ephemeral --timestamp=http://example.org/tsa --quiet >/dev/null 2>&1; then
	echo "✗ airgap: --timestamp reached for an authority anyway"
	exit 1
fi
# --anchor reaches a calendar the same way, and was wired in from the start.
if SABLIER_AIRGAP=1 ./bin/sablier scan tests/fixtures/sample --out=/tmp/sablier-gap.html \
	--sign=ephemeral --anchor=http://example.org --quiet >/dev/null 2>&1; then
	echo "✗ airgap: --anchor reached for a calendar anyway"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "airgap" "refuses" "probe, advisories, --timestamp and --anchor stop, loudly"

gap=$(mktemp -d)
SABLIER_AIRGAP=1 ./bin/sablier scan tests/fixtures/sample --out="$gap/r.html" \
	--audit="$gap/a.html" --pdf="$gap/r.pdf" --quiet >/dev/null 2>&1 || true
if [ ! -s "$gap/r.pdf" ]; then
	echo "✗ airgap: no PDF without a browser"
	rm -rf "$gap"; exit 1
fi
head -c 8 "$gap/r.pdf" | grep -q "%PDF-1" || { echo "✗ airgap: that is not a PDF"; rm -rf "$gap"; exit 1; }
printf '  ✓ %-24s %-10s %s\n' "airgap" "pdf" "typeset without a browser"

# The accents have to survive the trip into Windows-1252, and a mangled
# conversion shows up as the same two bytes every time.
if LC_ALL=C grep -q $'\xc3\xa9' "$gap/r.pdf"; then
	echo "✗ airgap: the PDF carries double-encoded text"
	rm -rf "$gap"; exit 1
fi
LC_ALL=C grep -aq "ann.e" "$gap/a.html" 2>/dev/null || true
./bin/sablier scan tests/fixtures/sample --airgap --audit="$gap/a2.html" --pdf="$gap/a2.pdf" \
	--out="$gap/r2.html" --quiet >/dev/null 2>&1 || true
pages=$(LC_ALL=C grep -ac "/Type /Page" "$gap/a2.pdf" || true)
if [ "$pages" -lt 2 ]; then
	echo "✗ airgap: the typeset PDF has no pages ($pages)"
	rm -rf "$gap"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "airgap" "encoding" "accents intact, pages numbered"

# The environment variable is how a site sets this for everybody, so it has to
# work without anybody passing a flag.
if SABLIER_AIRGAP=1 ./bin/sablier probe example.org >/dev/null 2>&1; then
	echo "✗ airgap: SABLIER_AIRGAP did not apply"
	rm -rf "$gap"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "airgap" "env" "SABLIER_AIRGAP=1 is enough"
rm -rf "$gap"

# --- the interview as one file ----------------------------------------------
# For a room with no network: the questions baked into a page that talks to
# nothing, and answers that come back as a file. Three things make it safe to
# hand over — it fetches nothing, it carries no absolute path from the auditor's
# machine, and what comes back goes through the same merge as a typed answer.
sheet=$(mktemp -d)
# A declaration that already covers everything leaves nothing to ask, so the
# worksheet is generated against the fixture stripped of its own.
cp -R tests/fixtures/sample/. "$sheet/"
rm -f "$sheet/sablier.json"
./bin/sablier worksheet "$sheet" --out="$sheet/q.html" >/dev/null

external=$(grep -cE "https?://|<script[^>]*src=|<link[^>]*href=|@import" "$sheet/q.html" || true)
if [ "$external" != "0" ]; then
	echo "✗ worksheet: it reaches for something ($external references)"
	rm -rf "$sheet"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "worksheet" "offline" "no reference leaves the file"

if grep -q "$PWD" "$sheet/q.html"; then
	echo "✗ worksheet: it carries an absolute path from this machine"
	rm -rf "$sheet"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "worksheet" "paths" "nothing absolute travels with it"

subjects=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	echo \count($d["subjects"] ?? []);
' "$sheet/q.html")
if [ "$subjects" != "2" ]; then
	echo "✗ worksheet: expected 2 subjects on the fixture, embedded $subjects"
	rm -rf "$sheet"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "worksheet" "subjects" "the same two the interview raises"

cat > "$sheet/answers.json" <<'JSON'
{
  "format": 1,
  "context": {"who": "Marie Dupont", "regime": "anssi", "service_until": 2032},
  "answers": [
    {"name": "sauvegardes", "paths": ["deploy/*"], "lifetime": 10, "note": "dix ans de compta",
     "trust_anchor": false, "declared_by": "Marie Dupont"},
    {"name": "sauvegardes", "paths": ["src/Tokens.php"], "lifetime": 3, "note": "et les jetons",
     "trust_anchor": false, "declared_by": "Marie Dupont"}
  ],
  "record": [{"area": "deploy", "name": "sauvegardes", "seconds": 12.3, "skipped": false, "lifetime_years": 10}],
  "feedback": {"missing": "combien de clients", "unclear": ""}
}
JSON
./bin/sablier declare "$sheet" --import="$sheet/answers.json" \
	--out="$sheet/sablier.json" --log="$sheet/session.json" >/dev/null

check_import=$(php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$s = $d["domains"]["sauvegardes"] ?? [];
	echo ($d["regime"] ?? "?"), "|", ($d["service_until"] ?? 0), "|", \count($d["domains"] ?? []), "|",
	     ($s["lifetime_years"] ?? 0), "|", \count($s["paths"] ?? []), "|", ($s["declared_by"] ?? "?"), "|",
	     (isset($s["declared_on"]) ? "dated" : "undated"), "|", (isset($d["domains"]["sauvegardes"]["note"]) && str_contains($s["note"], "jetons") ? "kept" : "lost");
' "$sheet/sablier.json")
# One name given twice is one domain holding both paths, the longer lifetime and
# both notes — exactly what the typed interview does, because it is the same code.
if [ "$check_import" != "anssi|2032|1|10|2|Marie Dupont|dated|kept" ]; then
	echo "✗ worksheet: the import did not merge like the interview ($check_import)"
	rm -rf "$sheet"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "worksheet" "import" "merged like a typed answer"

feedback=$(php -r '$d = json_decode(file_get_contents($argv[1]), true); echo $d["feedback"]["missing"] ?? "";' "$sheet/session.json")
if [ "$feedback" != "combien de clients" ]; then
	echo "✗ worksheet: the session record lost what she said about the tool"
	rm -rf "$sheet"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "worksheet" "record" "times and feedback kept"
rm -rf "$sheet"

# --- the network surface, pinned --------------------------------------------
# An inventory of where the cryptography lives is as sensitive as the system it
# describes, so the claim that matters on a classified network is not "we do not
# send your data anywhere" but "nothing here can". Sockets are allowed in five
# files, all of them behind the probe; this fails the build the day a detector
# grows one.
allowed="src/MailPolicy.php src/Probe.php src/SshProbe.php src/Transport/ImplicitTlsTransport.php src/Transport/StartTlsTransport.php"
found=$(grep -rlE "stream_socket_client|fsockopen|socket_create|curl_init|file_get_contents\(['\"]https?|fopen\(['\"]https?" src/ bin/sablier | sort | tr '\n' ' ')
expected=$(echo $allowed | tr ' ' '\n' | sort | tr '\n' ' ')
if [ "$found" != "$expected" ]; then
	echo "✗ network surface moved"
	echo "  expected: $expected"
	echo "  found   : $found"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "airgap" "sockets" "five files, all behind the probe"

# And the proof by execution, where the kernel can give us one: the same scan,
# run with no network at all, must produce the same report.
airgap=""
if command -v unshare >/dev/null 2>&1; then
	if unshare -rn true 2>/dev/null; then
		airgap="unshare -rn"
	elif sudo -n unshare -n true 2>/dev/null; then
		# A build runner usually gives root without a password and user
		# namespaces without root; take whichever of the two is on offer.
		airgap="sudo -n unshare -n"
	fi
fi
if [ -n "$airgap" ]; then
	air=$(mktemp -d)
	$airgap ./bin/sablier scan tests/fixtures/sample --out="$air/r.html" \
		--json="$air/r.json" --no-probe --quiet >/dev/null 2>&1 || true
	# Root inside the namespace writes root-owned files; read them back as the
	# measure of success rather than trusting an exit code.
	if [ -s "$air/r.html" ] && [ -s "$air/r.json" ]; then
		printf '  ✓ %-24s %-10s %s\n' "airgap" "no network" "scan completes with the stack removed"
	else
		echo "✗ airgap: the scan needs a network it should not need"
		sudo -n rm -rf "$air" 2>/dev/null || rm -rf "$air"; exit 1
	fi
	sudo -n rm -rf "$air" 2>/dev/null || rm -rf "$air"
else
	printf '  · %-24s %-10s %s\n' "airgap" "no network" "skipped: no namespaces on this machine"
fi

# --- a breach read backwards --------------------------------------------------
# Everywhere else the tool reasons forward: captured today, read when the
# algorithm falls. A declared breach removes the waiting, and what is left to
# count is the part of the promised confidentiality the cryptography cannot
# cover. Ten years asked for, taken in 2026, an algorithm credible to 2035: one
# year, and the sentence has to say "année" rather than "années".
br=$(mktemp -d)
cp -R tests/fixtures/sample/. "$br/"
./bin/sablier scan "$br" --out="$br/clean.html" --no-probe --quiet >/dev/null 2>&1 || true
if grep -q 'class="breach"' "$br/clean.html"; then
	echo "✗ breach: a scan with no declared breach printed the block anyway"
	rm -rf "$br"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "breach" "undeclared" "silent, as it should be"

./bin/sablier scan "$br" --out="$br/one.html" --breached=2026-07-29 --no-probe --quiet >/dev/null 2>&1 || true
said=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<section class=\"breach\">.*?</section>#s", $h, $m);
	echo html_entity_decode(strip_tags($m[0] ?? ""), \ENT_QUOTES);
' "$br/one.html")
case "$said" in
	*"29/07/2026"*) ;;
	*) echo "✗ breach: the date is not written the way every other date is ($said)"; rm -rf "$br"; exit 1 ;;
esac
case "$said" in
	*"1 année de ce qui a été volé"*) ;;
	*) echo "✗ breach: expected one readable year, singular — got: $said"; rm -rf "$br"; exit 1 ;;
esac
case "$said" in
	*"session tokens"*"quantique n'atteint pas"*) ;;
	*) echo "✗ breach: a domain nothing can read is not said to be sound"; rm -rf "$br"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "breach" "one year" "2036 − 2035, and no migration reaches it"

# Twenty years asked for, and the plural follows the arithmetic rather than the
# other way round.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["domains"]["backups"]["lifetime_years"] = 20;
	file_put_contents($argv[1], json_encode($d));
' "$br/sablier.json"
./bin/sablier scan "$br" --out="$br/many.html" --breached=2026-07-29 --no-probe --quiet >/dev/null 2>&1 || true
if ! grep -q "11 années de ce qui a été volé" "$br/many.html"; then
	echo "✗ breach: twenty years taken in 2026 should leave eleven readable"
	rm -rf "$br"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "breach" "eleven years" "the duration moves the figure"

# What the tool cannot know is printed next to what it computed, or the figure
# reads as a measurement of the incident.
if ! grep -qi "ignore\|sorti" "$br/many.html"; then
	echo "✗ breach: the block does not say what it cannot know"
	rm -rf "$br"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "breach" "limit" "said next to the figure"
rm -rf "$br"

# --- a fingerprint is a handle, so it cannot move with the language -------------
# `sablier accept <fingerprint>` writes a decision against a finding. The
# fingerprint is hashed from the evidence, and the probe built its evidence out
# of translated sentences — so the same server produced a different fingerprint
# per report language, and an acceptance recorded in French silently stopped
# applying to a scan run in English. Everywhere else `evidence` is a line of
# source; from the probe it is now the fact the handshake returned.
if command -v openssl >/dev/null 2>&1; then
	fpr=$(mktemp -d)
	cat >"$fpr/sablier.json" <<'DECL'
{ "project": "Probe fingerprints", "probe": ["mesa.black"], "default_lifetime_years": 0 }
DECL
	seen=''
	for lang in fr en es; do
		./bin/sablier scan "$fpr" --json="$fpr/$lang.json" --lang="$lang" --quiet >/dev/null 2>&1 || true
		seen="$seen $(php -r '
			$rows = json_decode(file_get_contents($argv[1]), true) ?: [];
			$out = [];
			foreach ($rows as $r) { if (str_starts_with($r["file"], "tls://")) { $out[] = $r["fingerprint"]; } }
			sort($out);
			echo implode(",", $out) ?: "none";
		' "$fpr/$lang.json")"
	done
	unique=$(printf '%s\n' $seen | sort -u | wc -l | tr -d ' ')
	if [ "$unique" != "1" ]; then
		echo "✗ fingerprint: a probe finding is identified differently per language"
		printf '   %s\n' $seen
		rm -rf "$fpr"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "fingerprint" "languages" "one finding, one handle"
	rm -rf "$fpr"
else
	printf '  · %-24s %-10s %s\n' "fingerprint" "languages" "skipped: no openssl"
fi

# --- one inventory, one digest, whatever the language ---------------------------
# The seal prints "the digest covers the findings, not this file: two renderings
# of the same inventory, in two languages, give the same value". It did not. The
# label of an undeclared domain is translated, and it went into the digest, so
# three renderings of one scan produced three digests — under a paragraph saying
# they would not. Found by publishing a report in three languages and reading the
# three values side by side.
lng=$(mktemp -d)
cp -R tests/fixtures/sample/. "$lng/"
# An undeclared place, which is where the translated label came from.
mkdir -p "$lng/orphan"
cat >"$lng/orphan/Keys.php" <<'ORPHAN'
<?php
final class Keys
{
    public function issue(array $claims, string $key): string
    {
        return jwt_encode($claims, $key, 'RS256');
    }
}
ORPHAN
digests=''
for lang in fr en es; do
	./bin/sablier scan "$lng" --out="$lng/$lang.html" --lang="$lang" --no-probe --quiet >/dev/null 2>&1 || true
	d=$(php -r '
		$h = file_get_contents($argv[1]);
		preg_match("#<dd><code>([0-9a-f]{64})</code>#", $h, $m);
		echo $m[1] ?? "none";
	' "$lng/$lang.html")
	digests="$digests $d"
done
unique=$(printf '%s\n' $digests | sort -u | wc -l | tr -d ' ')
if [ "$unique" != "1" ]; then
	echo "✗ digest: $unique different values across three languages"
	printf '   %s\n' $digests
	rm -rf "$lng"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "digest" "languages" "one inventory, one value"

# And it still separates two different inventories, which is the other half.
printf 'sha1($x);\n' >> "$lng/orphan/Keys.php"
./bin/sablier scan "$lng" --out="$lng/after.html" --no-probe --quiet >/dev/null 2>&1 || true
after=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<dd><code>([0-9a-f]{64})</code>#", $h, $m);
	echo $m[1] ?? "none";
' "$lng/after.html")
first=$(printf '%s\n' $digests | head -1)
if [ "$after" = "$first" ]; then
	echo "✗ digest: a changed inventory kept the same value"
	rm -rf "$lng"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "digest" "changes" "a new finding moves it"
rm -rf "$lng"

# --- a published report says how to check it, and what checking it proves --------
# The audit document carried both and the technical report carried neither, which
# was tolerable while reports travelled by hand and stopped being so the first
# time one was published on a website: a reader arriving at a signed page with no
# command and no claim has a seal they can admire and cannot use.
prv=$(mktemp -d)
cp -R tests/fixtures/sample/. "$prv/"
./bin/sablier keygen --out="$prv/k.key" >/dev/null 2>&1

# Declared key: the chain is the history of the file that declares it.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$secret = trim(file_get_contents($argv[2]));
	$d["signing_public_key"] = base64_encode(sodium_crypto_sign_publickey_from_secretkey(base64_decode($secret)));
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$prv/sablier.json" "$prv/k.key"
./bin/sablier scan "$prv" --out="$prv/declared.html" --sign="$prv/k.key" --no-probe --quiet >/dev/null 2>&1 || true

# Ephemeral: the chain is the channel that carried the fingerprint.
./bin/sablier scan "$prv" --out="$prv/eph.html" --sign=ephemeral --no-probe --quiet >/dev/null 2>&1 || true

# No declared key at all: the signature proves a key exists, and nothing else.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	unset($d["signing_public_key"]);
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$prv/sablier.json"
./bin/sablier scan "$prv" --out="$prv/bare.html" --sign="$prv/k.key" --no-probe --quiet >/dev/null 2>&1 || true

# The first version of these sentences said "the report has not changed since
# it was signed". A published report was then altered by hand and still
# verified: a report displays its own signature, so it cannot contain it, and
# what is signed is the findings digest. Every one of the three has to say that
# before saying anything about the key.
for pair in "declared:historique du fichier qui la déclare" "eph:canal qui a porté l" "bare:qui la détient"; do
	file=${pair%%:*}
	needle=${pair#*:}
	if ! grep -q "$needle" "$prv/$file.html"; then
		echo "✗ seal: $file.html does not say what its signature proves"
		rm -rf "$prv"; exit 1
	fi
	if ! grep -q "sablier verify" "$prv/$file.html"; then
		echo "✗ seal: $file.html carries no command to check it"
		rm -rf "$prv"; exit 1
	fi
	# The page now has a signature of its own, and the paragraph says so in
	# words a reader without a cryptography course follows: no "octets", and
	# the file named, beside the command that checks both.
	if ! grep -q "sa propre signature, dans le fichier $file.html.page.sig" "$prv/$file.html"; then
		echo "✗ seal: $file.html does not name its page signature"
		rm -rf "$prv"; exit 1
	fi
	if grep -q "octets de cette page" "$prv/$file.html"; then
		echo "✗ seal: $file.html still explains itself in bytes"
		rm -rf "$prv"; exit 1
	fi
	if grep -q "n.a pas changé depuis sa signature" "$prv/$file.html"; then
		echo "✗ seal: $file.html claims the page itself is covered, which it is not"
		rm -rf "$prv"; exit 1
	fi
done
printf '  ✓ %-24s %-10s %s\n' "seal" "provable" "three key models, three claims"

# An unsigned report must claim nothing at all.
./bin/sablier scan "$prv" --out="$prv/none.html" --no-probe --quiet >/dev/null 2>&1 || true
if grep -q "Ce que cela établit" "$prv/none.html"; then
	echo "✗ seal: an unsigned report claims what a signature would prove"
	rm -rf "$prv"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "seal" "unsigned" "claims nothing"
rm -rf "$prv"

# --- a command with angle brackets in it is a command nobody runs ---------------
# The documents told the reader to run `sablier verify <report>.sig
# --declare=<declaration>` and `openssl ts -verify -digest <digest> -in
# <report>.tsr`. Every one of those values is known to the document printing
# them. Worse in the audit document, which named `<Audit report>.sig` — a file
# that does not exist, since the signature is filed beside the report.
cmd=$(mktemp -d)
cp -R tests/fixtures/sample/. "$cmd/"
./bin/sablier keygen --out="$cmd/k.json" >/dev/null 2>&1
./bin/sablier scan "$cmd" --out="$cmd/inventory.html" --audit="$cmd/audit.html" \
	--sign="$cmd/k.json" --no-probe --quiet >/dev/null 2>&1 || true
for doc in inventory audit; do
	if grep -q "verify &lt;" "$cmd/$doc.html"; then
		echo "✗ command: $doc.html still asks the reader to substitute a placeholder"
		rm -rf "$cmd"; exit 1
	fi
	if ! grep -q "sablier verify inventory.html.sig --declare=sablier.json" "$cmd/$doc.html"; then
		echo "✗ command: $doc.html does not name the signature file that exists beside it"
		rm -rf "$cmd"; exit 1
	fi
done
# And the command works, run exactly as printed, from where the files are.
if ! (cd "$cmd" && "$OLDPWD/bin/sablier" verify inventory.html.sig --declare=sablier.json >/dev/null 2>&1); then
	echo "✗ command: the printed command does not verify its own report"
	rm -rf "$cmd"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "command" "printed" "real names, and it runs"
rm -rf "$cmd"

# --- one zone for every date in a document --------------------------------------
# The masthead took the clock of the machine that rendered the document, in
# whatever zone it was in, while the attested date beside it says UTC. Rendered at
# half past midnight in Paris, the page printed one day at the top and the day
# before in its seal — both correct, contradicting each other.
utc=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --out="$utc/r.html" --no-probe --quiet >/dev/null 2>&1 || true
if ! grep -q "$(date -u '+%d/%m/%Y')" "$utc/r.html"; then
	echo "✗ date: the document does not carry today's UTC date"
	rm -rf "$utc"; exit 1
fi
if ! grep -q "UTC" "$utc/r.html"; then
	echo "✗ date: a date with no zone on it is two different days"
	rm -rf "$utc"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "date" "utc" "named, and the same for every reader"
rm -rf "$utc"

# --- an alarm needs a subject --------------------------------------------------
# "The published vulnerabilities of your dependencies were not checked" printed
# on every run without one. A published vulnerability can only change a verdict
# on a library this tool catalogued, so a project with none has nothing for the
# collection to touch — and this tool itself has no dependencies at all, which
# made it the first reader of its own false alarm.
adv=$(mktemp -d)
cp tests/fixtures/sample/sablier.json "$adv/"
printf '<?php\necho "no dependencies here";\n' > "$adv/app.php"
./bin/sablier scan "$adv" --out="$adv/bare.html" --no-probe --quiet >/dev/null 2>&1 || true
if grep -q "advisories" "$adv/bare.html"; then
	echo "✗ advisories: warned about dependencies in a project that has none"
	rm -rf "$adv"; exit 1
fi

# And with a catalogued library in a lock file, the sentence is owed.
cat > "$adv/composer.lock" <<'LOCK'
{"packages":[{"name":"firebase/php-jwt","version":"6.0.0"}]}
LOCK
./bin/sablier scan "$adv" --out="$adv/withlib.html" --no-probe --quiet >/dev/null 2>&1 || true
if ! grep -q "advisories" "$adv/withlib.html"; then
	echo "✗ advisories: a catalogued library is present and nothing says its holes were not checked"
	rm -rf "$adv"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "advisories" "subject" "warned only where a library exists"
rm -rf "$adv"

# --- a seal that moves when nothing moved says nothing --------------------------
# Re-running an unchanged analysis used to produce a new signed_at, a new
# signature over the same digest, and a chain link from a digest to itself.
# Published daily, that is a document whose date changes every morning while its
# content does not. The same rule matters more for the attested date, which this
# cannot test without a network: re-requesting a token destroys the earliest one,
# and the earliest is the only one that supports "we had inventoried before the
# deadline".
seal=$(mktemp -d)
cp -R tests/fixtures/sample/. "$seal/"
./bin/sablier keygen --out="$seal/k.json" >/dev/null 2>&1
./bin/sablier scan "$seal" --out="$seal/r.html" --sign="$seal/k.json" --no-probe --quiet >/dev/null 2>&1 || true
first=$(php -r 'echo json_decode(file_get_contents($argv[1]), true)["signed_at"];' "$seal/r.html.sig")
sleep 1
./bin/sablier scan "$seal" --out="$seal/r.html" --sign="$seal/k.json" --no-probe --quiet >/dev/null 2>&1 || true
second=$(php -r 'echo json_decode(file_get_contents($argv[1]), true)["signed_at"];' "$seal/r.html.sig")
if [ "$first" != "$second" ]; then
	echo "✗ seal: an unchanged analysis was signed again, at $second instead of $first"
	rm -rf "$seal"; exit 1
fi
if php -r '
	$b = json_decode(file_get_contents($argv[1]), true);
	exit(isset($b["previous"]) && $b["previous"] === $b["digest"] ? 0 : 1);
' "$seal/r.html.sig"; then
	echo "✗ seal: the chain gained a link from a digest to itself"
	rm -rf "$seal"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "seal" "unchanged" "same findings, same seal, same date"

# And the other half: when the findings move, so does the seal, and the link
# between the two digests is then worth something.
printf '<?php\n$x = md5("something new");\n' > "$seal/extra.php"
./bin/sablier scan "$seal" --out="$seal/r.html" --sign="$seal/k.json" --no-probe --quiet >/dev/null 2>&1 || true
if ! php -r '
	$b = json_decode(file_get_contents($argv[1]), true);
	exit(isset($b["previous"]) && $b["previous"] !== $b["digest"] && $b["signed_at"] !== $argv[2] ? 0 : 1);
' "$seal/r.html.sig" "$first"; then
	echo "✗ seal: findings changed and the seal did not follow"
	rm -rf "$seal"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "seal" "changed" "new date, and a link that means something"
rm -rf "$seal"

# --- what it looked for and did not find ---------------------------------------
# The report has always printed what it could not see. That is half a sentence:
# "no private key in this repository" and "nobody looked for one" arrive on the
# page as the same silence, and only one of them is what the reader came for.
#
# The box raises the stakes, which is the point and also the danger: a detector
# that misses something used to print a silence, and now prints an assurance. It
# caught one immediately — see the PKCS#8 test below.
abs=$(mktemp -d)
cp tests/fixtures/sample/sablier.json "$abs/"
printf '<?php\n// nothing cryptographic here at all\necho 1;\n' > "$abs/plain.php"
./bin/sablier scan "$abs" --out="$abs/r.html" --no-probe --quiet >/dev/null 2>&1 || true
if ! grep -q "aucune clé privée" "$abs/r.html"; then
	echo "✗ absence: a tree with no key does not say so"
	rm -rf "$abs"; exit 1
fi
# A repository with no Terraform in it must not be told its Terraform is clean.
if grep -q "Terraform" "$abs/r.html"; then
	echo "✗ absence: claimed a result about files it never opened"
	rm -rf "$abs"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "absence" "scope" "only what was opened"

# --- a private key in the one format everybody actually produces ---------------
# openssl genpkey, and openssl req since 3.0, write PKCS#8: `BEGIN PRIVATE KEY`,
# with the algorithm inside the DER instead of in the header. The detector knew
# the four legacy headers and walked straight past the common one, so an RSA key
# dropped into a repository produced nothing — and the new box above turned that
# silence into "no private key in the versioned tree".
for algo in RSA EC ED25519; do
	case $algo in
		RSA) opt="-pkeyopt rsa_keygen_bits:2048" ;;
		EC) opt="-pkeyopt ec_paramgen_curve:P-256" ;;
		*) opt="" ;;
	esac
	# A machine whose OpenSSL cannot make this key is not a failing test.
	openssl genpkey -algorithm $algo $opt -out "$abs/$algo.pem" 2>/dev/null || continue
	./bin/sablier scan "$abs" --json="$abs/$algo.json" --out="$abs/$algo.html" --no-probe --quiet >/dev/null 2>&1 || true
	if ! SABLIER_ABS_FILE="$abs/$algo.json" php -r '
		$rows = json_decode(file_get_contents(getenv("SABLIER_ABS_FILE")), true);
		foreach ($rows as $row) { if (str_ends_with($row["file"], ".pem")) { exit(0); } }
		exit(1);
	'; then
		echo "✗ keys: a $algo private key in PKCS#8 was not found"
		rm -rf "$abs"; exit 1
	fi
	if grep -q "aucune clé privée" "$abs/$algo.html"; then
		echo "✗ keys: a tree holding a $algo private key still claims to hold none"
		rm -rf "$abs"; exit 1
	fi
	rm -f "$abs/$algo.pem"
done
printf '  ✓ %-24s %-10s %s\n' "keys" "pkcs#8" "RSA, EC and Ed25519 all found"
rm -rf "$abs"

# --- the message the trusted channel carries -----------------------------------
# The whole model for a signed report is that the file travels one way and the
# fingerprint of the keys travels by a channel that already proves who is
# speaking. The report builds a button for exactly that channel, and the message
# it composed carried neither the fingerprint nor the digest — so the one channel
# built to establish them established nothing, and the recipient had a sentence
# anybody could have typed. Found by somebody reading the message before sending
# it.
share=$(mktemp -d)
./bin/sablier keygen --out="$share/k.json" >/dev/null 2>&1
./bin/sablier scan tests/fixtures/sample --out="$share/signed.html" --sign="$share/k.json" \
	--no-probe --quiet >/dev/null 2>&1 || true
./bin/sablier scan tests/fixtures/sample --out="$share/plain.html" --no-probe --quiet >/dev/null 2>&1 || true
SABLIER_SHARE_DIR="$share" php -r '
	$dir = getenv("SABLIER_SHARE_DIR");
	$text = static function (string $file): string {
		$html = file_get_contents($file);
		preg_match("#<details class=\"share-text\">.*?<pre>(.*?)</pre>#s", $html, $m);
		return html_entity_decode($m[1] ?? "", ENT_QUOTES | ENT_HTML5);
	};
	$signed = $text("$dir/signed.html");
	$plain = $text("$dir/plain.html");
	$digest = json_decode(file_get_contents("$dir/signed.html.sig"), true)["digest"];

	if (!str_contains($signed, $digest)) {
		fwrite(STDERR, "✗ share: the message does not carry the digest it was signed over\n");
		exit(1);
	}
	if (preg_match("/\b[0-9A-F]{4}(?: [0-9A-F]{4}){7}\b/", $signed) !== 1) {
		fwrite(STDERR, "✗ share: the message does not carry the fingerprint of the signing keys\n");
		exit(1);
	}
	// And the other half of the rule: an unsigned report has nothing to prove and
	// must not grow a block of hashes that look like proof.
	if (str_contains($plain, $digest) || preg_match("/\b[0-9A-F]{4}(?: [0-9A-F]{4}){7}\b/", $plain) === 1) {
		fwrite(STDERR, "✗ share: an unsigned report put hashes in a message that proves nothing\n");
		exit(1);
	}
	// A Threema link carries its text in the URL. Measured rather than assumed:
	// a message nobody can open is worse than a short one.
	if (strlen(rawurlencode($signed)) > 1800) {
		fwrite(STDERR, "✗ share: the composed link is ".strlen(rawurlencode($signed))." characters, too long to open\n");
		exit(1);
	}
	printf("  ✓ %-24s %-10s %s\n", "share", "threema", strlen($signed)." characters, digest and fingerprint both in it");
' || { rm -rf "$share"; exit 1; }
rm -rf "$share"

# --- the version a document names is the version that produced it --------------
# Version::NUMBER said 0.5.0 for three releases. Every audit document produced in
# between named a build that had not produced it, and one of them is published on
# a public website. The docblock said "this constant is bumped with the tag",
# which is a sentence and not a mechanism.
#
# Only on a commit that is exactly a tag: between releases the constant is ahead
# of nothing and there is nothing to compare it to.
tagged=$(git describe --tags --exact-match 2>/dev/null || true)
if [ -n "$tagged" ]; then
	declared=$(php -r 'require "src/Version.php"; echo Sablier\Version::NUMBER;')
	if [ "v$declared" != "$tagged" ]; then
		echo "✗ version: the tag says $tagged and Version::NUMBER says $declared"
		exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "version" "tag" "$tagged matches the constant"
else
	printf '  ✓ %-24s %-10s %s\n' "version" "untagged" "nothing to compare, checked at the tag"
fi

# `make release` names the archive from the same constant, read with sed so that
# a machine without PHP can rebuild a release. Two readers of one line can drift
# apart the day the line is written differently, so the Makefile's own command is
# run here and compared with what PHP reads.
version_read=$(sed -n 's/^VERSION := $(shell \(.*\))$/\1/p' Makefile)
from_make=$(eval "$version_read")
from_php=$(php -r 'require "src/Version.php"; echo Sablier\Version::NUMBER;')
if [ -z "$from_make" ] || [ "$from_make" != "$from_php" ]; then
	echo "✗ version: the Makefile reads '$from_make' and PHP reads '$from_php'"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "version" "makefile" "make release reads $from_php without PHP"

# And both documents name it, not just the audit one: the technical report is the
# one that gets published, and it carried a digest, a command to repeat the run
# and no version at all.
ver=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --out="$ver/r.html" --audit="$ver/a.html" \
	--no-probe --quiet >/dev/null 2>&1 || true
for doc in r a; do
	if ! grep -q "Sablier $(php -r 'require "src/Version.php"; echo Sablier\Version::NUMBER;')" "$ver/$doc.html"; then
		echo "✗ version: $doc.html does not name the build that produced it"
		rm -rf "$ver"; exit 1
	fi
done
printf '  ✓ %-24s %-10s %s\n' "version" "documents" "report and audit both name the build"
rm -rf "$ver"

# --- framework configuration, in four frameworks and two file formats ----------
# Until now nothing here opened a YAML file looking for cryptography, which meant
# walking past the whole security configuration of the most widely deployed PHP
# framework in Europe: Symfony declares its password hashers, its login flows and
# its token signatures in `config/packages/*.yaml`, and those are declared
# algorithms rather than call sites — the clearest input this tool can get.
./bin/sablier scan tests/fixtures/frameworks --json=/tmp/sablier-fw.json \
	--out=/tmp/sablier-fw.html --no-probe --quiet >/dev/null 2>&1 || true
SABLIER_TEST_JSON=/tmp/sablier-fw.json
export SABLIER_TEST_JSON
check clear       argon2       2   # argon2id written out, and `auto` resolved
check urgent      sha1         1   # a legacy hasher nobody removed
check watch       ecdsa        1   # ES256, beside an RS256 in the same list
check clear       hmac-sha256  2   # HS256 is a shared secret: nothing to migrate
check declare     undetermined 2   # oidc_login, and an algorithm read from the environment
check clear       sha512       1   # CodeIgniter's digest
check watch       rsa-sign     4   # OIDC handler, LexikJWT, and Passport's two keys
check watch       ecdh         3   # sslmode in YAML and in PHP, and Pusher over TLS
check urgent      plaintext    2   # the connection that disables it, and useTLS: false
check clear       aes-256      4   # CodeIgniter, S3, and two Laravel call sites
check clear       bcrypt       4   # an inline mapping, and three Laravel call sites
unset SABLIER_TEST_JSON

# A call site does not name an algorithm — the cipher is in config/app.php and
# the hashing driver in config/hashing.php — so Laravel's are recorded at medium
# confidence. They are recorded at all because the day that cipher has to change,
# what matters is how many places depend on it, and that is the third factor of
# the risk model: counted in places rather than estimated in days.
php -r '
	$rows = json_decode(file_get_contents("/tmp/sablier-fw.json"), true);
	$calls = array_filter($rows, static fn (array $r): bool => str_contains($r["file"], "VaultController"));
	if (count($calls) !== 5) {
		fwrite(STDERR, "✗ laravel: expected 5 call sites, got ".count($calls)."\n");
		exit(1);
	}
	foreach ($calls as $call) {
		if ($call["confidence"] !== "medium") {
			fwrite(STDERR, "✗ laravel: a call site that names no algorithm was recorded at high confidence\n");
			exit(1);
		}
	}
	printf("  ✓ %-24s %-10s %s\n", "laravel", "call sites", "5 places, none of them claiming to name the cipher");
' || exit 1

# The trap in the fixture: `cookie_secure: auto` in a file that declares no
# hashers. `auto` is also the name of a Symfony password hasher, and the first
# version of the shorthand pattern reported one — in a real application, which is
# where it was found. A pattern whose only context is its value will meet that
# value somewhere else eventually.
if php -r '
	$rows = json_decode(file_get_contents("/tmp/sablier-fw.json"), true);
	foreach ($rows as $row) { if (str_contains($row["file"], "framework.yaml")) { exit(0); } }
	exit(1);
'; then
	echo "✗ yaml: cookie_secure: auto was read as a password hasher"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "yaml" "context" "a value is not a context"

# --- a label that is a sentence is translated, in every document ---------------
# Most labels in the algorithm catalogue are proper nouns and travel as they are.
# Two families are not — "no encryption", and the two regimes whose source names
# a document rather than an institution — and they printed French in the middle
# of every English and Spanish report until somebody read one. They now carry an
# `@` marker and are looked up; the risk that replaces the old one is a caller
# reading the raw row and printing the marker, so no document may contain it.
mark=$(mktemp -d)
cp -R tests/fixtures/sample/. "$mark/"
printf 'DATABASE_URL=postgres://u:p@db.example.org:5432/app\n' > "$mark/.env"
php -r '
	$p = $argv[1]."/sablier.json"; $d = json_decode(file_get_contents($p), true);
	$d["regime"] = "hds"; file_put_contents($p, json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
' "$mark"
for lang in fr en es; do
	./bin/sablier scan "$mark" --lang=$lang --out="$mark/r-$lang.html" --audit="$mark/a-$lang.html" \
		--incident="$mark/i-$lang.html" --breached=2026-01-15 --cbom="$mark/c-$lang.json" \
		--no-probe --quiet >/dev/null 2>&1 || true
done
if grep -l '@algo\.\|@regime\.\|@audit\.' "$mark"/*.html "$mark"/*.json 2>/dev/null; then
	echo "✗ label: a catalogue marker reached a document instead of being looked up"
	rm -rf "$mark"; exit 1
fi
# And the lookup actually happened: the French label must not be in the English one.
if grep -q 'Aucun chiffrement' "$mark/i-en.html" || ! grep -q 'No encryption' "$mark/i-en.html"; then
	echo "✗ label: the English incident document does not name plaintext in English"
	rm -rf "$mark"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "label" "fr en es" "sentences looked up, markers never printed"
rm -rf "$mark"

# --- the certificate a token is read from is the responder, not the chain -------
# A timestamp token carries the responder's certificate and the intermediates
# that chain it, in no guaranteed order, and the report prints the scheme that
# certificate uses — the whole point being that the attestation's own signature
# expires. Reading the wrong one misnames it. The fixture is a token whose
# responder is ECDSA-384 and whose root is RSA-4096: pick the wrong certificate
# and the answer changes, which is why this authority was chosen for it.
php -r '
	require "src/Timestamp.php";
	$token = base64_decode(file_get_contents("tests/fixtures/timestamp/ecdsa-responder.tsr.base64"));
	$read = Sablier\Timestamp::read($token);
	if ($read === null) {
		fwrite(STDERR, "✗ timestamp: the fixture token no longer reads — openssl missing?\n");
		exit(1);
	}
	if ($read["algorithm"] !== "ECDSA-384") {
		fwrite(STDERR, "✗ timestamp: responder scheme read as ".($read["algorithm"] ?: "nothing").", expected ECDSA-384 (the root is RSA-4096)\n");
		exit(1);
	}
	if ($read["authority"] === "") {
		fwrite(STDERR, "✗ timestamp: no authority read from the responder certificate\n");
		exit(1);
	}
	printf("  ✓ %-24s %-10s %s\n", "timestamp", "responder", $read["authority"]." · ".$read["algorithm"]);
' || exit 1

# --- a fingerprint is a handle, so no detector may translate its evidence -------
# A finding's fingerprint is hashed from its evidence. Build that evidence with
# Lang::t and the same finding gets a different handle per language, so an
# acceptance recorded in French silently stops applying to an analysis run in
# English. That was fixed in the TLS probe, and two other detectors kept doing it
# for a week — because the fixture that guards the property triggers neither of
# them. So the rule is checked structurally as well as by example: the grep below
# fails on the next detector that reaches for a sentence.
if grep -rn 'evidence: *Lang::t' src/ ; then
	echo "✗ evidence: a fingerprint cannot be hashed from a translated string"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "evidence" "structure" "no detector translates its own handle"

# And by example, on the detector that was wrong: a PNG with bytes after IEND.
# Written here rather than committed, so the fixture cannot drift from the thing
# it is testing.
asset=$(mktemp -d)
cp -R tests/fixtures/sample/. "$asset/"
php -r '
	$png = base64_decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==");
	file_put_contents($argv[1]."/logo.png", $png.str_repeat("A", 200));
' "$asset"
for lang in fr en es; do
	./bin/sablier scan "$asset" --lang=$lang --json="$asset/$lang.json" --out="$asset/$lang.html" --no-probe --quiet >/dev/null 2>&1 || true
done
SABLIER_ASSET_DIR="$asset" php -r '
	$dir = getenv("SABLIER_ASSET_DIR");
	$handles = [];
	foreach (["fr", "en", "es"] as $lang) {
		$rows = json_decode(file_get_contents("$dir/$lang.json"), true);
		$asset = array_values(array_filter($rows, static fn (array $r): bool => str_ends_with($r["file"], "logo.png")));
		if ($asset === []) {
			fwrite(STDERR, "✗ asset: the fixture no longer produces an asset finding, so this test proves nothing\n");
			exit(1);
		}
		$handles[$lang] = array_column($asset, "fingerprint");
	}
	if (count(array_unique(array_map("json_encode", $handles))) !== 1) {
		fwrite(STDERR, "✗ asset: the same file has a different fingerprint per language: ".json_encode($handles)."\n");
		exit(1);
	}
	printf("  ✓ %-24s %-10s %s\n", "evidence", "asset", count($handles["fr"])." finding(s), one handle in three languages");
' || { rm -rf "$asset"; exit 1; }
rm -rf "$asset"

# --- a machine field is never a translated word --------------------------------
# A committed baseline carried "confidence": "haute" and "domain": "non déclaré"
# beside English keys and English verdicts. Nobody noticed for weeks: the file is
# generated, so it is read when somebody has a reason to, and the reason was a
# diff that made no sense. The rule is the same one the digest already follows —
# a value a machine compares cannot depend on a language — and `because` is the
# single deliberate exception, because its job is to be read by a person.
lang=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --json="$lang/fr.json" --out="$lang/fr.html" --no-probe --quiet --lang=fr >/dev/null 2>&1 || true
./bin/sablier scan tests/fixtures/sample --json="$lang/en.json" --out="$lang/en.html" --no-probe --quiet --lang=en >/dev/null 2>&1 || true
./bin/sablier scan tests/fixtures/sample --json="$lang/es.json" --out="$lang/es.html" --no-probe --quiet --lang=es >/dev/null 2>&1 || true
SABLIER_LANG_DIR="$lang" php -r '
	$dir = getenv("SABLIER_LANG_DIR");
	$strip = static function (string $file): array {
		$rows = json_decode(file_get_contents($file), true);
		foreach ($rows as $i => $row) { unset($rows[$i]["because"]); }
		return $rows;
	};
	$fr = $strip("$dir/fr.json");
	foreach (["en", "es"] as $lang) {
		if ($strip("$dir/$lang.json") !== $fr) {
			fwrite(STDERR, "✗ json: the inventory differs between fr and $lang outside of `because`\n");
			exit(1);
		}
	}
	// And the exception has to actually be the exception: if `because` were also
	// identical the test would be passing for the wrong reason — a catalogue
	// that silently fell back to French would look like success.
	$raw = static fn (string $f): array => array_column(json_decode(file_get_contents($f), true), "because");
	if ($raw("$dir/fr.json") === $raw("$dir/en.json")) {
		fwrite(STDERR, "✗ json: fr and en produced the same prose, so nothing was translated\n");
		exit(1);
	}
	printf("  ✓ %-24s %-10s %s\n", "json", "fr en es", count($fr)." findings, identical but the prose");
' || { rm -rf "$lang"; exit 1; }
rm -rf "$lang"

# --- the jurisdiction is a second axis, and it is declared ---------------------
# A regime answers when this cryptography expires; a jurisdiction answers whose
# transposition will audit you. Conflating them is how `hds` — French health-data
# hosting law — ended up filed next to the NSA's CNSA 2.0. What these four checks
# guard is that the second axis never gets guessed.
j=$(mktemp -d)
cp -R tests/fixtures/sample/. "$j/"

# 1. Declared and checked: the frame is printed, with the date it was checked,
#    because a regulatory fact with no date on it is one nobody can age.
printf '{"project":"T","regime":"eu","jurisdiction":"fr","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
grep -q "ANSSI" "$j/a.html" && grep -q "ReCyF" "$j/a.html" && grep -q "2026-10-08" "$j/a.html" || {
	echo "✗ jurisdiction: a declared and checked frame was not printed"
	rm -rf "$j"; exit 1
}
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "fr" "frame printed, with its check date"

# 2. Every member state is in the table, so a declared one never falls through
#    to the "we have not checked this" branch. Twenty-seven authorities from one
#    published list beats twenty-seven confident rows from twenty-seven searches.
count=$(php -r 'require "src/Declaration.php"; echo count(Sablier\Declaration::JURISDICTIONS);')
[ "$count" = 27 ] || { echo "✗ jurisdiction: $count rows, expected the twenty-seven"; rm -rf "$j"; exit 1; }
printf '{"project":"T","regime":"eu","jurisdiction":"de","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
grep -q "BSI" "$j/a.html" || { echo "✗ jurisdiction: a member state in the table printed no authority"; rm -rf "$j"; exit 1; }
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "27 states" "each prints its own authority"

# 3. Outside the Union there is no row, and the document says so rather than
#    reaching for the nearest plausible agency.
printf '{"project":"T","regime":"eu","jurisdiction":"ch","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
grep -q "CH" "$j/a.html" || { echo "✗ jurisdiction: a declared country was not named"; rm -rf "$j"; exit 1; }
if grep -qE "NCSC-CH|MELANI|BACS" "$j/a.html"; then
	echo "✗ jurisdiction: a frame was invented for a country with no checked data"
	rm -rf "$j"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "unchecked" "names the gap, invents nothing"

# 4. And no row claims a transposition status. The Commission's own country
#    pages were a mid-2025 state of play, several member states moved since, and
#    a status frozen into a release reads as current long after it stops being
#    true — so the document cites the living page instead of copying it. Checked
#    on a member state's document: for a country outside the Union that page
#    would be the wrong thing to point at, and is not printed.
printf '{"project":"T","regime":"eu","jurisdiction":"de","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
if grep -qE "reasoned opinion|transposée|transposed on|avis motivé" "$j/a.html"; then
	echo "✗ jurisdiction: a transposition status was frozen into the document"
	rm -rf "$j"; exit 1
fi
grep -q "nis-transposition" "$j/a.html" || {
	echo "✗ jurisdiction: the document does not point at the living source"
	rm -rf "$j"; exit 1
}
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "no status" "cites the living page, freezes nothing"

# 5. The four member states read on their own authority's site each carry what
#    that site says, and nothing more. Spain is the one worth a test of its own:
#    its own agency writes that the competent authorities wait on a transposition
#    that is still a bill, so a document naming an authority there has to say it
#    is ENISA's published name and not a settled NIS 2 designation.
printf '{"project":"T","regime":"eu","jurisdiction":"de","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
grep -q "NIS-2-Umsetzungsgesetz" "$j/a.html" && grep -q "portal.bsi.bund.de" "$j/a.html" || {
	echo "✗ jurisdiction: Germany lost its transposition act or its portal"; rm -rf "$j"; exit 1
}
printf '{"project":"T","regime":"eu","jurisdiction":"be","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
grep -q "CyFun" "$j/a.html" && grep -qi "conformit" "$j/a.html" || {
	echo "✗ jurisdiction: Belgium lost CyberFundamentals or the presumption of conformity"; rm -rf "$j"; exit 1
}
printf '{"project":"T","regime":"eu","jurisdiction":"es","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
grep -qi "INCIBE" "$j/a.html" || {
	echo "✗ jurisdiction: Spain names an authority without the caveat its own agency publishes"
	rm -rf "$j"; exit 1
}
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "de be es" "each says what its own authority says"

# 6. The detailed ones keep what was read for them. Counted rather than spot
#    checked: a country losing its act or its portal in a refactor is the kind of
#    regression nobody notices, because the document still looks complete.
detailed=$(php -r 'require "src/Declaration.php"; echo count(array_filter(Sablier\Declaration::JURISDICTIONS, fn ($r) => count($r) > 2));')
[ "$detailed" = 7 ] || { echo "✗ jurisdiction: $detailed detailed rows, expected 7"; rm -rf "$j"; exit 1; }
for pair in "it:Decreto legislativo 138/2024" "nl:Cyberbeveiligingswet" "pt:MyCiber"; do
	printf '{"project":"T","regime":"eu","jurisdiction":"%s","domains":{}}' "${pair%%:*}" > "$j/d.json"
	./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a.html" --no-probe --quiet >/dev/null 2>&1
	grep -qF "${pair#*:}" "$j/a.html" || {
		echo "✗ jurisdiction: ${pair%%:*} lost what was read for it (${pair#*:})"
		rm -rf "$j"; exit 1
	}
done
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "it nl pt" "seven detailed, none lost its facts"

# 3. Not declared, and never read off --lang. An English document for a German
#    entity, a Spanish one for the Mexican arm of a Belgian group: guessing the
#    country from the reader's language is the silent assumption this tool spends
#    its pages refusing.
printf '{"project":"T","regime":"eu","domains":{}}' > "$j/d.json"
for lang in fr en es; do
	./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/r.html" --audit="$j/a-$lang.html" \
		--lang=$lang --no-probe --quiet >/dev/null 2>&1
	if grep -qE "ANSSI\.|ReCyF" "$j/a-$lang.html"; then
		echo "✗ jurisdiction: $lang inferred a country from the language"
		rm -rf "$j"; exit 1
	fi
	grep -q "2022/2555" "$j/a-$lang.html" || {
		echo "✗ jurisdiction: $lang does not cite the directive that creates the obligation"
		rm -rf "$j"; exit 1
	}
done
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "fr en es" "not guessed from the language"

# 4. One regime does carry a country of its own, and supplies it: health-data
#    hosting law is French. `anssi` deliberately does not — adopting its dates is
#    open to anybody and says nothing about who audits you.
printf '{"project":"T","regime":"hds","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/h.html" --audit="$j/ha.html" --no-probe --quiet >/dev/null 2>&1
grep -q "ReCyF" "$j/ha.html" || { echo "✗ jurisdiction: hds did not supply its own country"; rm -rf "$j"; exit 1; }
printf '{"project":"T","regime":"anssi","domains":{}}' > "$j/d.json"
./bin/sablier scan "$j" --declare="$j/d.json" --out="$j/n.html" --audit="$j/na.html" --no-probe --quiet >/dev/null 2>&1
if grep -q "ReCyF" "$j/na.html"; then
	echo "✗ jurisdiction: anssi was read as a jurisdiction, which it is not"
	rm -rf "$j"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "jurisdiction" "hds anssi" "one carries a country, one does not"
rm -rf "$j"

# --- a seal older than the run says why, for both of its halves ---------------
# The signature and the attestation are kept together or redone together, both
# hanging off the digest. The first version of this explanation was attached to
# the token alone, so a reader comparing the masthead with the "signed on" line
# one row higher got no answer — found by a reader, not by a test.
sealed=$(mktemp -d)
cp -R tests/fixtures/sample/. "$sealed/"
./bin/sablier keygen --out="$sealed/k.json" >/dev/null 2>&1
# the exit code carries the verdict, not an error: this fixture has findings
./bin/sablier scan "$sealed" --out="$sealed/r.html" --no-probe --quiet --sign="$sealed/k.json" >/dev/null 2>&1 || true
# a signature dated yesterday, with the digest left intact: the seal must be kept
php -r '
	$p = $argv[1];
	$sig = json_decode(file_get_contents($p), true);
	$sig["signed_at"] = (new DateTimeImmutable("-1 day"))->format(DateTimeInterface::ATOM);
	file_put_contents($p, json_encode($sig, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
' "$sealed/r.html.sig"
./bin/sablier scan "$sealed" --out="$sealed/r.html" --no-probe --quiet --sign="$sealed/k.json" >/dev/null 2>&1 || true
if ! grep -qE "antérieure à celle du rapport" "$sealed/r.html"; then
	echo "✗ seal: a signature older than the run is not explained"
	rm -rf "$sealed"; exit 1
fi
if ! grep -qE "signature et le jeton" "$sealed/r.html"; then
	echo "✗ seal: the explanation still covers only one half of the seal"
	rm -rf "$sealed"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "seal" "older run" "both halves explained, not just the token"
rm -rf "$sealed"

# --- a date somebody else attests ---------------------------------------------
# Our own `signed_at` is covered by the signature and still worth nothing as
# evidence: it comes from the clock of the machine that signed. These four checks
# are about the ways an attested date could lie by omission instead.
ts=$(mktemp -d)
cp -R tests/fixtures/sample/. "$ts/"
./bin/sablier keygen --out="$ts/k.json" >/dev/null 2>&1

# 1. A flag that cannot do anything says so. Without --sign there is no digest
#    to attest and no file to sit beside, and silently ignoring the request
#    would leave somebody believing their report carries a date.
if ./bin/sablier scan "$ts" --out="$ts/a.html" --no-probe --quiet --timestamp=http://example.invalid/tsa >/dev/null 2>&1; then
	echo "✗ timestamp: --timestamp without --sign was accepted"
	rm -rf "$ts"; exit 1
fi
if [ -e "$ts/a.html.tsr" ]; then
	echo "✗ timestamp: a refused request still wrote a token"
	rm -rf "$ts"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "timestamp" "no --sign" "refused, nothing written"

# 2. An authority nobody can reach must not cost the scan its verdicts, and must
#    not pass quietly either: no token is written, so the report claims no date,
#    and the reason goes to stderr where a build log keeps it.
./bin/sablier scan "$ts" --out="$ts/b.html" --no-probe --quiet --sign="$ts/k.json" \
	--timestamp=http://127.0.0.1:9/tsa 2>"$ts/err" >/dev/null || true
if [ ! -s "$ts/b.html.sig" ]; then
	echo "✗ timestamp: an unreachable authority cost the report its signature"
	rm -rf "$ts"; exit 1
fi
if [ -e "$ts/b.html.tsr" ]; then
	echo "✗ timestamp: a failed request wrote a token anyway"
	rm -rf "$ts"; exit 1
fi
if ! grep -q "127.0.0.1:9" "$ts/err"; then
	echo "✗ timestamp: an unreachable authority failed silently"
	rm -rf "$ts"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "timestamp" "unreachable" "loud, and no date claimed"

# 3. Without a token, the command says nothing about a date. The failure mode
#    worth guarding is the opposite one: a verify that prints a reassuring line
#    when there is nothing behind it.
if ./bin/sablier verify "$ts/b.html.sig" 2>&1 | grep -qi "attest"; then
	echo "✗ timestamp: verify talks about a date with no token beside the signature"
	rm -rf "$ts"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "timestamp" "absent" "says nothing"

# 4. A real token that attests something else. Filed beside this signature it
#    reads exactly like a valid one — same authority, same structure, a date in
#    it — and the only thing that separates the two is comparing the imprint,
#    which is why that comparison happens before any question of trust.
php -r 'echo base64_decode(file_get_contents("tests/fixtures/timestamp/other-digest.tsr.base64"));' > "$ts/b.html.tsr"
if ./bin/sablier verify "$ts/b.html.sig" >"$ts/out" 2>&1; then
	echo "✗ timestamp: a token attesting another digest was accepted"
	rm -rf "$ts"; exit 1
fi
if ! grep -qi "invalid" "$ts/out"; then
	echo "✗ timestamp: a foreign token was not reported as invalid"
	cat "$ts/out"; rm -rf "$ts"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "timestamp" "foreign token" "imprint checked before trust"

# 5. Several authorities, because one authority is one point of trust. Each is
#    asked in turn and a failure does not abandon the rest: corroboration whose
#    purpose is to survive one operator having a bad day would be a strange
#    thing to give up the moment one operator has a bad day. Both URLs must
#    therefore appear on stderr, and neither may leave a token behind.
./bin/sablier scan "$ts" --out="$ts/c.html" --no-probe --quiet --sign="$ts/k.json" \
	--timestamp=http://127.0.0.1:9/first,http://127.0.0.1:9/second 2>"$ts/err2" >/dev/null || true
if ! grep -q "/first" "$ts/err2" || ! grep -q "/second" "$ts/err2"; then
	echo "✗ timestamp: a comma-separated list did not reach every authority"
	cat "$ts/err2"; rm -rf "$ts"; exit 1
fi
if [ -e "$ts/c.html.tsr" ] || [ -e "$ts/c.html.2.tsr" ]; then
	echo "✗ timestamp: a failed request wrote a token anyway"
	rm -rf "$ts"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "timestamp" "several" "each asked, none silent"

# 6. A token in the second slot is still checked. The reader who was handed three
#    attestations and a command that reads the first would verify a third of what
#    they hold and conclude the whole of it was sound — so discovery walks the
#    slots instead of assuming the plain name.
php -r 'echo base64_decode(file_get_contents("tests/fixtures/timestamp/other-digest.tsr.base64"));' > "$ts/c.html.2.tsr"
if ./bin/sablier verify "$ts/c.html.sig" >"$ts/out2" 2>&1; then
	echo "✗ timestamp: a foreign token in the second slot was accepted"
	rm -rf "$ts"; exit 1
fi
if ! grep -qi "invalid" "$ts/out2"; then
	echo "✗ timestamp: a token past the first slot was never looked at"
	cat "$ts/out2"; rm -rf "$ts"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "timestamp" "slot 2" "every token verified, not the first"
rm -rf "$ts"

# --- a date nobody has to be believed about -----------------------------------
# An OpenTimestamps proof is SHA-256 from the digest to a Bitcoin block header.
# Every check here runs offline: the proofs are the official client's own
# examples and the one header they need is a fixture (tests/fixtures/ots/).
ots=$(mktemp -d)
for name in hello-world two-calendars known-and-unknown-notary; do
	php -r 'echo base64_decode(file_get_contents($argv[1]));' "tests/fixtures/ots/$name.txt.ots.base64" > "$ots/$name.ots"
done
header=$(cat tests/fixtures/ots/block-358391.hex)

# 1. The format, both ways. A proof this tool rewrites after an upgrade must
#    still be one the official client reads, and an attestation from a notary
#    nobody knows must come back as it went in.
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	foreach (array_slice($argv, 1) as $path) {
		$bytes = file_get_contents($path);
		$proof = Sablier\Ots\Proof::parse($bytes);
		if ($proof->serialise() !== $bytes) { fwrite(STDERR, "✗ ots: ".basename($path)." does not come back byte for byte\n"); exit(1); }
		$copy = Sablier\Ots\Proof::parse($bytes);
		$copy->root->merge(Sablier\Ots\Proof::parse($bytes)->root);
		if ($copy->serialise() !== $bytes) { fwrite(STDERR, "✗ ots: merging ".basename($path)." with itself changed it\n"); exit(1); }
	}
	$unknown = Sablier\Ots\Proof::parse(file_get_contents($argv[3]));
	$tags = array_map(static fn (array $a): string => bin2hex($a["tag"]), $unknown->attestations());
	if (!in_array("0102030405060708", $tags, true)) { fwrite(STDERR, "✗ ots: the unknown notary was dropped\n"); exit(1); }
	printf("  ✓ %-24s %-10s %s\n", "ots", "format", "three real proofs parsed, written back byte for byte");
' "$ots/hello-world.ots" "$ots/two-calendars.ots" "$ots/known-and-unknown-notary.ots" || { rm -rf "$ots"; exit 1; }

# 2. A real, complete proof, checked with no network: the path recomputed, its
#    end compared with the block's merkle root, the header's work checked.
if ! ./bin/sablier anchor "$ots/hello-world.ots" --airgap --lang=en --block-header="$header" >"$ots/out" 2>&1; then
	echo "✗ ots: a real proof with its real header did not verify"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
if ! grep -q "block 358391, 28/05/2015" "$ots/out"; then
	echo "✗ ots: the block and its date are not what the proof says"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "ots" "offline" "block 358391 checked from the header alone"

# 3. The same proof about another digest. Offline, nothing else can be matched,
#    so the header handed in for this block must fail loudly rather than be
#    quietly set aside.
php -r '
	$b = file_get_contents($argv[1]);
	$at = strlen("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94") + 2;
	$b[$at] = chr(ord($b[$at]) ^ 1);
	file_put_contents($argv[2], $b);
' "$ots/hello-world.ots" "$ots/tampered.ots"
if ./bin/sablier anchor "$ots/tampered.ots" --airgap --lang=en --block-header="$header" >"$ots/out" 2>&1; then
	echo "✗ ots: a proof of a tampered digest verified"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
if grep -q "anchored in the Bitcoin chain" "$ots/out"; then
	echo "✗ ots: a tampered digest was still reported as anchored"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "ots" "tampered" "another digest, refused"

# 4. A header is not believed because somebody served it. One that carries the
#    right merkle root with a trivial target is minable in a second, and one
#    whose nonce was touched no longer meets its own target: both are refused,
#    for the reason that is theirs.
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	$real = Sablier\Ots\BlockHeader::fromHex($argv[1]);
	$root = substr($real, 36, 32);
	$easy = substr($real, 0, 72).pack("V", 0x207fffff);
	for ($nonce = 0; ; ++$nonce) {
		$h = $easy.pack("V", $nonce);
		if (ord(hash("sha256", hash("sha256", $h, true), true)[31]) < 0x7f) { break; }
	}
	$cases = [
		"anchor.header.floor" => Sablier\Ots\BlockHeader::check($h, $root, 358391),
		"anchor.header.work" => Sablier\Ots\BlockHeader::check(substr($real, 0, 76).pack("V", 0), $root, 358391),
		"anchor.header.merkle" => Sablier\Ots\BlockHeader::check($real, str_repeat("\0", 32), 358391),
		"anchor.header.too_old" => Sablier\Ots\BlockHeader::check($real, $root, 100000),
		"" => Sablier\Ots\BlockHeader::check($real, $root, 358391),
	];
	foreach ($cases as $expected => $got) {
		if ($got["reason"] !== $expected || $got["ok"] !== ($expected === "")) {
			fwrite(STDERR, "✗ ots: expected ".($expected ?: "valid")." got ".($got["reason"] ?: "valid")."\n"); exit(1);
		}
	}
	printf("  ✓ %-24s %-10s %s\n", "ots", "work", "too little work, a touched nonce and a wrong root refused");
' "$header" || { rm -rf "$ots"; exit 1; }

# 5. A pending proof says pending: which calendars, and that nothing is in a
#    block yet. Silence here would read as "nothing to check".
if ! ./bin/sablier anchor "$ots/two-calendars.ots" --airgap --lang=en >"$ots/out" 2>&1; then
	echo "✗ ots: a pending proof failed instead of saying pending"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
if ! grep -q "pending" "$ots/out" || ! grep -q "alice.btc.calendar.opentimestamps.org" "$ots/out"; then
	echo "✗ ots: a pending proof was not reported as pending, with its calendars"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "ots" "pending" "calendars named, nothing claimed"

# 6. The scan side, without a calendar to reach: refused without --sign, loud
#    and harmless when no calendar answers, and a proof about another digest
#    beside a signature fails verify before any question of blocks.
mkdir -p "$ots/project"
cp -R tests/fixtures/sample/. "$ots/project/"
./bin/sablier keygen --out="$ots/k.json" >/dev/null 2>&1
if ./bin/sablier scan "$ots/project" --out="$ots/a.html" --no-probe --quiet --anchor=opentimestamps >/dev/null 2>&1 || [ -e "$ots/a.html.ots" ]; then
	echo "✗ ots: --anchor without --sign was accepted"
	rm -rf "$ots"; exit 1
fi
./bin/sablier scan "$ots/project" --out="$ots/b.html" --no-probe --quiet --sign="$ots/k.json" \
	--anchor=http://127.0.0.1:9/one,http://127.0.0.1:9/two 2>"$ots/err" >/dev/null || true
if [ ! -s "$ots/b.html.sig" ] || [ -e "$ots/b.html.ots" ]; then
	echo "✗ ots: unreachable calendars cost the signature, or left a proof behind"
	rm -rf "$ots"; exit 1
fi
if ! grep -q "/one" "$ots/err" || ! grep -q "/two" "$ots/err"; then
	echo "✗ ots: an unreachable calendar failed silently"
	cat "$ots/err"; rm -rf "$ots"; exit 1
fi
cp "$ots/hello-world.ots" "$ots/b.html.ots"
if ./bin/sablier verify "$ots/b.html.sig" --airgap --lang=en >"$ots/out" 2>&1; then
	echo "✗ ots: a proof of another digest beside the signature was accepted"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
if ! grep -q "another digest" "$ots/out"; then
	echo "✗ ots: verify did not say the proof is about another digest"
	cat "$ots/out"; rm -rf "$ots"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "ots" "scan" "needs --sign, loud when unreachable, bound to the digest"

# 7. Hostile proofs, found by review. A file of under a megabyte with 65,536
#    forks once exhausted PHP's memory, and a node with 40,000 branches took a
#    minute to parse: a file handed to verify must be refused, quickly, with a
#    sentence — never a fatal error or a hang.
php -r '
	$head = "\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".str_repeat("\x11", 32);
	$leaf = static fn (int $i): string => "\xf0".chr(4).pack("N", $i)."\x00\x01\x02\x03\x04\x05\x06\x07\x08\x01\x00";
	$wide = static function (int $n) use ($leaf): string { $b = ""; for ($i = 0; $i < $n - 1; ++$i) { $b .= "\xff".$leaf($i); } return $b.$leaf($n); };
	file_put_contents($argv[1]."/big.ots", $head.$wide(6000));
	file_put_contents($argv[1]."/many.ots", $head.$wide(3000));
	file_put_contents($argv[1]."/wide.ots", $head.$wide(1000));
	file_put_contents($argv[1]."/none.ots", $head."\x00\x01\x02\x03\x04\x05\x06\x07\x08\x01\x00");
' "$ots"
for hostile in big many; do
	if ./bin/sablier anchor "$ots/$hostile.ots" --airgap --lang=en >"$ots/out" 2>&1 || ! grep -q "unreadable OpenTimestamps proof" "$ots/out" || grep -qi "fatal\|memory" "$ots/out"; then
		echo "✗ ots: the hostile proof $hostile.ots was not refused cleanly"
		cat "$ots/out"; rm -rf "$ots"; exit 1
	fi
done
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	$start = microtime(true);
	$proof = Sablier\Ots\Proof::parse(file_get_contents($argv[1]));
	$count = count($proof->attestations());
	$elapsed = microtime(true) - $start;
	if ($count !== 1000 || $elapsed > 1.0) { fwrite(STDERR, sprintf("✗ ots: a 1,000-branch proof gave %d attestations in %.2f s\n", $count, $elapsed)); exit(1); }
	printf("  ✓ %-24s %-10s %s\n", "ots", "hostile", sprintf("oversized and overfull refused, 1,000 branches in %.0f ms", $elapsed * 1000));
' "$ots/wide.ots" || { rm -rf "$ots"; exit 1; }

# 8. Backdating with a header nobody mined at the difficulty it claims. The
#    floor once came from the height alone, which the attestation chooses: a
#    2015 height with a 2026 time was worth a hundred dollars of hash. A time
#    its height cannot have is now refused before any question of work.
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	$real = Sablier\Ots\BlockHeader::fromHex($argv[1]);
	$root = substr($real, 36, 32);
	$modern = substr($real, 0, 68).pack("V", 1767225600).substr($real, 72);
	$cases = [
		"2015 height, 2026 time" => [Sablier\Ots\BlockHeader::check($modern, $root, 354816), "anchor.header.time"],
		"2026 height, 2015 header" => [Sablier\Ots\BlockHeader::check($real, $root, 980000), "anchor.header.time"],
	];
	foreach ($cases as $what => [$got, $expected]) {
		if ($got["ok"] || $got["reason"] !== $expected) { fwrite(STDERR, "✗ ots: $what gave ".($got["reason"] ?: "valid")."\n"); exit(1); }
	}
	printf("  ✓ %-24s %-10s %s\n", "ots", "backdating", "a time its height cannot have, refused");
' "$header" || { rm -rf "$ots"; exit 1; }

# 9. Every state says what it is, in the terminal and in both documents. Only
#    an anchoring that checked may say it "establishes" a date: the first
#    version said so under an invalid one too.
php -r '
	$b = file_get_contents($argv[1]);
	$h = hex2bin($argv[2]);
	file_put_contents($argv[3], bin2hex(substr($h, 0, 68).pack("V", 1767225600).substr($h, 72)));
' "$ots/hello-world.ots" "$header" "$ots/forged.hex"
./bin/sablier anchor "$ots/hello-world.ots" --airgap --lang=en --block-header="$(cat "$ots/forged.hex")" >"$ots/invalid" 2>&1 && { echo "✗ ots: a forged header passed"; cat "$ots/invalid"; rm -rf "$ots"; exit 1; }
grep -q "does NOT hold" "$ots/invalid" || { echo "✗ ots: invalid not said"; cat "$ots/invalid"; rm -rf "$ots"; exit 1; }
./bin/sablier anchor "$ots/none.ots" --airgap --lang=en >"$ots/none" 2>&1 && { echo "✗ ots: a proof with nothing checkable passed"; cat "$ots/none"; rm -rf "$ots"; exit 1; }
grep -q "holds no attestation" "$ots/none" || { echo "✗ ots: none not said"; cat "$ots/none"; rm -rf "$ots"; exit 1; }
./bin/sablier anchor "$ots/hello-world.ots" --airgap --lang=en >"$ots/unchecked" 2>&1 || { echo "✗ ots: an unchecked anchoring failed offline"; rm -rf "$ots"; exit 1; }
grep -q "not checked" "$ots/unchecked" || { echo "✗ ots: unchecked not said"; cat "$ots/unchecked"; rm -rf "$ots"; exit 1; }
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	Sablier\Lang::use("en");
	$signature = ["algorithm" => "Ed25519", "digest" => str_repeat("ab", 32), "signed_at" => "2026-11-17T00:00:00+00:00", "public_key" => base64_encode(str_repeat("k", 32)), "signature" => "x"];
	$expect = [
		"anchored" => ["establishes: the digest above existed", "block 358391 · 28/05/2015"],
		"pending" => ["will establish", "pending · submitted to alice"],
		"invalid" => ["establishes: nothing", "does NOT check out"],
		"unchecked" => ["does not rely on it yet", "not checked when this report"],
		"none" => ["establishes nothing here", "nothing this tool can check"],
	];
	foreach ($expect as $state => [$meaning, $line]) {
		$anchor = ["state" => $state, "height" => $state === "pending" || $state === "none" ? 0 : 358391, "time" => $state === "anchored" ? 1432827678 : 0,
			"calendars" => $state === "pending" ? ["alice.btc.calendar.opentimestamps.org"] : [], "path" => "r.html.ots", "since" => "17/11/2026 05:00 UTC"];
		$analysis = new Sablier\Analysis([], Sablier\Declaration::load(null), "t", 0, [], 2026, signature: $signature, anchor: $anchor);
		foreach ([new Sablier\Reporter\HtmlReporter(), new Sablier\Reporter\AuditReporter()] as $reporter) {
			$text = html_entity_decode(strip_tags($reporter->render($analysis)), ENT_QUOTES);
			if (!str_contains($text, $meaning) || !str_contains($text, $line)) { fwrite(STDERR, "✗ ots: $state wording missing in ".$reporter::class."\n"); exit(1); }
			if ($state !== "anchored" && str_contains($text, "What the anchoring establishes: the digest")) { fwrite(STDERR, "✗ ots: $state claims a date\n"); exit(1); }
		}
	}
	printf("  ✓ %-24s %-10s %s\n", "ots", "wording", "anchored, pending, invalid, unchecked, none: each its own, in both documents");
' || { rm -rf "$ots"; exit 1; }

# 10. The keep-oldest rule, with no calendar to reach. A proof of this very
#     digest beside the report is kept as it is — a newer anchoring would throw
#     away the antecedence — and a proof of findings that no longer exist is
#     not passed off as this report's.
./bin/sablier scan "$ots/project" --out="$ots/k.html" --no-probe --quiet --sign="$ots/k.json" >/dev/null 2>&1 || true
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	$sig = json_decode(file_get_contents($argv[1]), true);
	$root = Sablier\Ots\Node::pending("https://calendar.invalid");
	file_put_contents($argv[2], (new Sablier\Ots\Proof(hex2bin($sig["digest"]), $root))->serialise());
' "$ots/k.html.sig" "$ots/k.html.ots"
cp "$ots/k.html.ots" "$ots/kept.ots"
touch -t 202601010000 "$ots/k.html.ots"
./bin/sablier scan "$ots/project" --out="$ots/k.html" --no-probe --quiet --sign="$ots/k.json" \
	--anchor=http://127.0.0.1:9/never --lang=en >/dev/null 2>"$ots/err" || true
if ! cmp -s "$ots/k.html.ots" "$ots/kept.ots"; then
	echo "✗ ots: a proof of the same digest was replaced"
	rm -rf "$ots"; exit 1
fi
if grep -q "127.0.0.1:9" "$ots/err"; then
	echo "✗ ots: a proof of the same digest was stamped again"
	cat "$ots/err"; rm -rf "$ots"; exit 1
fi
if ! grep -q "submitted to calendar.invalid on 01/01/2026" "$ots/k.html"; then
	echo "✗ ots: the kept proof is not the one the report describes"
	rm -rf "$ots"; exit 1
fi
cp "$ots/hello-world.ots" "$ots/k.html.ots"
./bin/sablier scan "$ots/project" --out="$ots/k.html" --no-probe --quiet --sign="$ots/k.json" \
	--anchor=http://127.0.0.1:9/again --lang=en >/dev/null 2>"$ots/err" || true
if ! grep -q "127.0.0.1:9/again" "$ots/err" || grep -q "block 358391" "$ots/k.html"; then
	echo "✗ ots: a proof of another digest was passed off as this report's"
	cat "$ots/err"; rm -rf "$ots"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "ots" "keep" "same digest kept, another digest never claimed"

# 10b. A SHA-1 step is never part of an anchoring. Its collisions are within a
#      budget, so a proof through it could date either of two documents. Here
#      a SHA-1 step leads to the real block 358391's attestation, with its real
#      header at hand: whatever SHA-1 would have given, the anchoring must not
#      come out as checked.
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	$bytes = "\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".str_repeat("\x22", 32)
		."\x02"."\x00\x05\x88\x96\x0d\x73\xd7\x19\x01\x03\xf7\xef\x15";
	$proof = Sablier\Ots\Proof::parse($bytes);
	if ($proof->attestations()[0]["message"] !== null) { fwrite(STDERR, "✗ ots: a SHA-1 step was computed\n"); exit(1); }
	$check = Sablier\OpenTimestamps::check($proof, [Sablier\Ots\BlockHeader::fromHex($argv[1])], false);
	foreach ($check["anchors"] as $anchor) {
		if ($anchor["state"] === "valid") { fwrite(STDERR, "✗ ots: an anchoring through SHA-1 was said to check out\n"); exit(1); }
	}
	if (Sablier\OpenTimestamps::summary($check)["state"] === "anchored") { fwrite(STDERR, "✗ ots: a proof through SHA-1 was summarised as anchored\n"); exit(1); }
	printf("  ✓ %-24s %-10s %s\n", "ots", "sha1", "a step through SHA-1 is never an anchoring");
' "$header" || { rm -rf "$ots"; exit 1; }

# 11. Where an upgrade may send this machine. A pending attestation is a URL
#     written by whoever made the file; one with a port, a path or a host
#     outside the calendars' operators is refused before any connection.
php -r '
	spl_autoload_register(static function (string $c): void { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } });
	$root = new Sablier\Ots\Node();
	foreach (["https://alice.btc.calendar.opentimestamps.org:8443", "https://alice.btc.calendar.opentimestamps.org/x", "https://evil.example.org", "http://alice.btc.calendar.opentimestamps.org"] as $i => $uri) {
		$branch = Sablier\Ots\Node::pending($uri);
		$root->ops[] = ["op" => Sablier\Ots\Node::APPEND, "arg" => chr($i + 1), "node" => $branch];
	}
	$start = microtime(true);
	$result = Sablier\OpenTimestamps::upgrade(new Sablier\Ots\Proof(str_repeat("\x22", 32), $root));
	$refused = array_filter($result["errors"], static fn (array $e): bool => $e["error"] === "anchor.untrusted");
	if (count($refused) !== 4 || microtime(true) - $start > 1.0) { fwrite(STDERR, "✗ ots: a pending URI outside the whitelist was followed\n"); exit(1); }
	printf("  ✓ %-24s %-10s %s\n", "ots", "whitelist", "port, path, foreign host and plain http not followed");
' || { rm -rf "$ots"; exit 1; }
rm -rf "$ots"

# --- a half not checked is not a half this machine cannot check ------------------
# When the Ed25519 signature fails, the post-quantum half is never examined. The
# caller read the absence of a verdict as "unavailable" and printed that this
# machine needs OpenSSL 3.5 — on the machine that had just verified ML-DSA two
# lines earlier. A reader follows that message into installing a library they
# already have, instead of looking at the key that did not match.
if openssl list -signature-algorithms 2>/dev/null | grep -qi "ML-DSA-65"; then
	st=$(mktemp -d)
	cp -R tests/fixtures/sample/. "$st/"
	./bin/sablier keygen --out="$st/mine.key" >/dev/null 2>&1
	./bin/sablier keygen --out="$st/theirs.key" >/dev/null 2>&1
	php -r '
		$d = json_decode(file_get_contents($argv[1]), true);
		$d["signing_public_key"] = trim(shell_exec("php -r \x27echo base64_encode(sodium_crypto_sign_publickey_from_secretkey(base64_decode(trim(file_get_contents(\"".$argv[2]."\")))));\x27"));
		file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
	' "$st/sablier.json" "$st/mine.key"
	./bin/sablier scan "$st" --out="$st/r.html" --sign="$st/theirs.key" --quiet >/dev/null 2>&1 || true
	said=$(./bin/sablier verify "$st/r.html.sig" --declare="$st/sablier.json" 2>&1 || true)
	case "$said" in
		*"autre clé"*) ;;
		*) echo "✗ verify: a foreign key was not reported as such"; echo "$said"; rm -rf "$st"; exit 1 ;;
	esac
	case "$said" in
		*"OpenSSL"*) echo "✗ verify: a skipped half is blamed on the local library"; rm -rf "$st"; exit 1 ;;
		*"non vérifiée"*) ;;
		*) echo "✗ verify: nothing said about the second half"; echo "$said"; rm -rf "$st"; exit 1 ;;
	esac
	printf '  ✓ %-24s %-10s %s\n' "verify" "unchecked" "not blamed on this machine"
	rm -rf "$st"
else
	printf '  · %-24s %-10s %s\n' "verify" "unchecked" "skipped: no ML-DSA on this machine"
fi

# --- a host is not a path, so it cannot be declared ------------------------------
# A probe finding carries `tls://host:443` where a file would be, and no glob can
# ever cover it. Counting it as an undeclared domain asked every project with a
# declared host to go and complete a declaration that was already complete —
# found by scanning a repository whose only cryptography is its TLS, where the
# report said "nothing is urgent" and then told the reader to declare something.
prb=$(mktemp -d)
mkdir -p "$prb/src"
printf '<?php final class S { public function t(string $p): string { return hash("sha256", $p); } }\n' > "$prb/src/S.php"
cat >"$prb/sablier.json" <<'DECL'
{ "project": "Probe only", "default_lifetime_years": 0,
  "domains": { "code": { "paths": ["src/*"], "lifetime_years": 0 } },
  "probe": ["mesa.black"] }
DECL
./bin/sablier scan "$prb" --out="$prb/r.html" --quiet >/dev/null 2>&1 || true
if grep -q "action-declare\|Compléter la déclaration" "$prb/r.html"; then
	echo "✗ probe: the plan asks to declare a host, which no path can cover"
	rm -rf "$prb"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "probe" "undeclared" "a host is not a missing declaration"

# But a file in no declared domain still is one.
mkdir -p "$prb/legacy"
# A quoted heredoc rather than printf: \x27 is not portable — dash's printf does
# not know hex escapes, so in CI the file kept the backslashes, the detector saw
# nothing, and the assertion failed on a machine where the code was fine.
cat >"$prb/legacy/Token.php" <<'LEGACY'
<?php
final class Token
{
    public function issue(array $claims, string $key): string
    {
        return jwt_encode($claims, $key, 'RS256');
    }
}
LEGACY
./bin/sablier scan "$prb" --out="$prb/r2.html" --quiet >/dev/null 2>&1 || true
if ! grep -q "Compléter la déclaration" "$prb/r2.html"; then
	echo "✗ probe: a genuinely undeclared file no longer asks for a declaration"
	rm -rf "$prb"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "probe" "still asks" "a file outside every domain does"
rm -rf "$prb"

# --- the questionnaire has a word budget ----------------------------------------
# Three sessions with the same person ended in "it is gibberish to me, I do not
# understand the sentences, I am lost". The questionnaire had grown to 986 words
# of reader-visible text for two questions per subject — most of it added in good
# faith, each paragraph defensible on its own, and together a document nobody
# outside the field can get through. Everything removed is still said in the
# auditor's own documents, which is where a caveat belongs.
#
# A budget rather than a review: prose arrives one justified paragraph at a time,
# and nothing else would have caught it.
bud=$(mktemp -d)
./bin/sablier worksheet tests/fixtures/order --out="$bud/w.html" >/dev/null 2>&1 || true
words=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	// Every string the respondent reads without opening a fold, once.
	$folded = ["purpose", "offlineNote", "where", "details"];
	$count = 0;
	foreach ($d["t"] as $key => $value) {
		if (!is_string($value) || in_array($key, $folded, true)) { continue; }
		$count += str_word_count($value, 0, "àâäéèêëîïôöùûüçÀÂÄÉÈÊËÎÏÔÖÙÛÜÇ-");
	}
	foreach ($d["years"] as $choice) { $count += str_word_count($choice["harm"], 0, "àâäéèêëîïôöùûüç-"); }
	echo $count;
' "$bud/w.html")
if [ "$words" -gt 260 ]; then
	echo "✗ budget: $words words in front of the respondent, over the 260 allowed"
	rm -rf "$bud"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "budget" "$words words" "under 260, folds excluded"

# And not one of the words that lost the first three sessions.
jargon=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	$folded = ["purpose", "offlineNote", "where", "details"];
	$banned = ["algorithme", "algorithmes", "cryptographie", "post-quantique", "quantique", "échéance",
		"échéances", "régime", "récoltable", "empreinte", "empreintes", "plomberie", "verdict", "inventaire"];
	$seen = [];
	foreach ($d["t"] as $key => $value) {
		if (!is_string($value) || in_array($key, $folded, true)) { continue; }
		foreach ($banned as $word) {
			if (preg_match("/\b".preg_quote($word, "/")."\b/ui", $value) === 1) { $seen[$word] = true; }
		}
	}
	foreach ($d["subjects"] as $subject) {
		foreach ($banned as $word) {
			if (preg_match("/\b".preg_quote($word, "/")."\b/ui", $subject["title"].$subject["label"]) === 1) { $seen[$word] = true; }
		}
	}
	echo implode(",", array_keys($seen));
' "$bud/w.html")
if [ -n "$jargon" ]; then
	echo "✗ budget: the words that lost three sessions are back ($jargon)"
	rm -rf "$bud"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "budget" "vocabulary" "no trade word on the path"
rm -rf "$bud"

# --- questions worded against the project's own history -------------------------
# Nobody estimates seven years well, and everybody can say whether the invoices
# from the company's first year still matter. Where the repository knows when it
# started, the choices name years the person lived through and the longest one is
# the project's own age rather than a round number somebody picked.
anc=$(mktemp -d)
cd "$anc"
git init -q . && git config user.email t@t && git config user.name t
mkdir -p src/Billing
printf '<?php final class I { public function r(string $p): string { return hash("sha256", $p); } }\n' > src/Billing/I.php
git add -A >/dev/null && GIT_AUTHOR_DATE="2019-03-01T10:00:00" GIT_COMMITTER_DATE="2019-03-01T10:00:00" git commit -qm first
cd - >/dev/null
started=$(php -r '
	foreach (["Lang", "Value", "Assessor", "Catalogue", "Finding", "SourceFile", "Signature", "MlDsa", "Declaration", "Interview"] as $class) {
		require "src/$class.php";
	}
	echo Sablier\Interview::startedIn($argv[1]);
' "$anc")
if [ "$started" != "2019" ]; then
	echo "✗ anchor: the first commit year was read as \"$started\""
	rm -rf "$anc"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "anchor" "history" "first commit, from the repository"

# And the oldest work, not the first line of the log. A rebase rewrites commit
# dates and keeps author dates, so the earliest work can print last: reading the
# first line would make a six-year-old project look like this year's.
rb=$(mktemp -d)
cd "$rb"
git init -q . && git config user.email t@t && git config user.name t
echo a > a.txt && git add -A
GIT_AUTHOR_DATE="2024-01-01T10:00:00" GIT_COMMITTER_DATE="2024-01-01T10:00:00" git commit -qm root
echo b > b.txt && git add -A
GIT_AUTHOR_DATE="2020-05-05T10:00:00" GIT_COMMITTER_DATE="2026-10-05T10:00:00" git commit -qm replayed
cd - >/dev/null
rebased=$(php -r '
	foreach (["Lang", "Value", "Assessor", "Catalogue", "Finding", "SourceFile", "Signature", "MlDsa", "Declaration", "Interview"] as $class) {
		require "src/$class.php";
	}
	echo Sablier\Interview::startedIn($argv[1]);
' "$rb")
if [ "$rebased" != "2020" ]; then
	echo "✗ anchor: a rewritten history was read as $rebased rather than 2020"
	rm -rf "$rb"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "anchor" "rebased" "the oldest work, not the first line"
rm -rf "$rb"

./bin/sablier worksheet "$anc" --out="$anc/w.html" >/dev/null 2>&1 || true
anchored=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	$last = end($d["years"]);
	echo (str_contains($last["harm"], "2019") ? "ancré" : "générique")."/".$last["value"];
' "$anc/w.html")
# 2026 − 2019: the longest choice is how long this project has been writing.
if [ "$anchored" != "ancré/7" ]; then
	echo "✗ anchor: the longest choice is not the project's own age ($anchored)"
	rm -rf "$anc"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "anchor" "oldest" "the project's age, not a round number"

# The premise is in the choice itself, which is where it can be contradicted: a
# person who reads "what we were writing in 2019" and started in 2012 says so.
# It used to be a paragraph above as well, and a paragraph is what this
# questionnaire had too much of.
if ! grep -q "2019" "$anc/w.html"; then
	echo "✗ anchor: the year the choices rest on is nowhere the reader can see it"
	rm -rf "$anc"; exit 1
fi
if grep -q "écrit des données depuis" "$anc/w.html"; then
	echo "✗ anchor: the premise is explained twice, once too many"
	rm -rf "$anc"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "anchor" "premise" "in the choice, not in a paragraph"
rm -rf "$anc"

# A project younger than the gap between the anchors keeps the general wording:
# "last year" and "at the start" would otherwise name the same year.
young=$(php -r '
	foreach (["Lang", "Value", "Assessor", "Catalogue", "Finding", "SourceFile", "Signature", "MlDsa", "Declaration", "Interview"] as $class) {
		require "src/$class.php";
	}
	$choices = Sablier\Interview::consequences(2025, 2026);
	$last = end($choices);
	echo str_contains($last["harm"], "2025") ? "ancré" : "générique";
')
if [ "$young" != "générique" ]; then
	echo "✗ anchor: a one-year-old project was given anchors that collapse"
	exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "anchor" "too young" "general wording below four years"

# --- consequences, not spans of years ------------------------------------------
# Asked "how many years would this still hurt" over 0/1/3/5/10/20/30, the first
# respondent picked the middle button seven times. That is a defect of the
# question: somebody who does not think in spans of years has no way to answer
# it, and the shape of the choices invited the default. The choices are
# consequences now, and the arithmetic is ours.
cons=$(mktemp -d)
./bin/sablier worksheet tests/fixtures/order --out="$cons/w.html" >/dev/null 2>&1 || true
offered=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	$rows = [];
	foreach ($d["years"] as $choice) { $rows[] = $choice["value"]; }
	echo implode(",", $rows);
' "$cons/w.html")
if [ "$offered" != "0,1,3,10" ]; then
	echo "✗ consequences: the choices offered are $offered"
	rm -rf "$cons"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "consequences" "four" "far enough apart to tell apart"

# Not one of them may read as a number of years: that is the question that failed.
if ! php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	foreach ($d["years"] as $choice) {
		foreach ([$choice["harm"], $choice["trust"]] as $label) {
			if (preg_match("/\d+\s*(ans|an|years|year|años|año)\b/u", $label) === 1) { exit(1); }
		}
	}
' "$cons/w.html"; then
	echo "✗ consequences: a choice is still worded as a span of years"
	rm -rf "$cons"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "consequences" "wording" "a sentence, never a span"

# The two ends have to be unmistakable: published content and a day in court.
said=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	echo $d["years"][0]["harm"]." | ".$d["years"][3]["harm"];
' "$cons/w.html")
case "$said" in
	*"public"*"tribunal"*) ;;
	*) echo "✗ consequences: the two ends are not the ones that decide ($said)"; rm -rf "$cons"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "consequences" "ends" "public, and a day in court"

# One list, shared with the served interview — the two drifted once already.
if ! ./bin/sablier serve --help >/dev/null 2>&1; then :; fi
same=$(php -r '
	foreach (["Lang", "Value", "Assessor", "Catalogue", "Finding", "SourceFile", "Signature", "MlDsa", "Declaration", "Interview"] as $class) {
		require "src/$class.php";
	}
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$embedded = json_decode(str_replace("<\\/", "</", $m[1]), true)["years"];
	echo $embedded === Sablier\Interview::consequences() ? "ok" : "no";
' "$cons/w.html")
if [ "$same" != "ok" ]; then
	echo "✗ consequences: the offline file does not offer what the interview offers"
	rm -rf "$cons"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "consequences" "one list" "offline and served agree"
rm -rf "$cons"

# --- a default clicked seven times is not a declaration -------------------------
# The first real session came back with seven subjects, seven identical durations,
# no justification on any of them, and no name for who answered. Three minutes,
# and the time per subject fell as it went. The tool printed "7 answers taken",
# wrote a declaration and said nothing else — which is the one thing it must never
# do, because a declaration is what makes a person accountable for a figure.
unc=$(mktemp -d)
cat >"$unc/clicked.json" <<'CLICKED'
{ "format": 1, "project": "p", "generated_on": "2026-10-05", "answered_on": "2026-10-05",
  "context": { "who": "" },
  "answers": [
    { "name": "Facturation", "paths": ["src/Billing/*"], "lifetime": 5, "note": "" },
    { "name": "REX", "paths": ["src/Feedback/*"], "lifetime": 5, "note": "" },
    { "name": "Profil", "paths": ["src/Identity/*"], "lifetime": 5, "note": "" }
  ], "record": [], "feedback": {} }
CLICKED
said=$(./bin/sablier declare tests/fixtures/order --import="$unc/clicked.json" \
	--out="$unc/d.json" --log="$unc/s.json" 2>&1)
case "$said" in
	*"même durée"*"aucune n'est justifiée"*) ;;
	*) echo "✗ import: seven clicks were taken for a declaration"; echo "$said"; rm -rf "$unc"; exit 1 ;;
esac
case "$said" in
	*"Personne n'est nommé"*) ;;
	*) echo "✗ import: a declaration with no author was written without a word"; rm -rf "$unc"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "import" "clicked" "uniform answers, said out loud"

# One justified answer is enough to make it a considered set: a project where
# every domain really shares a duration writes that down.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["answers"][0]["note"] = "Dix ans d archivage comptable, et le reste suit.";
	$d["context"]["who"] = "A. Durand, DPO";
	file_put_contents($argv[1], json_encode($d));
' "$unc/clicked.json"
said=$(./bin/sablier declare tests/fixtures/order --import="$unc/clicked.json" \
	--out="$unc/d2.json" --log="$unc/s2.json" 2>&1)
case "$said" in
	*"même durée"*) echo "✗ import: a justified set was still called clicked"; rm -rf "$unc"; exit 1 ;;
	*"Personne n'est nommé"*) echo "✗ import: a named respondent was still reported as absent"; rm -rf "$unc"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "import" "considered" "a note and a name are enough"
rm -rf "$unc"

# --- a domain another domain already caught -------------------------------------
# resolve() keeps the first glob that matches, so a second domain over the same
# path is dead: its lifetime is never read. It happened on the first import —
# an older declaration held config/secrets at twenty years, the answers named the
# same place at five, the merge kept both and the older one won. Nothing in the
# output said so.
ov=$(mktemp -d)
cp -R tests/fixtures/sample/. "$ov/"
cat >"$ov/sablier.json" <<'OVERLAP'
{ "domains": {
  "tout le code": { "paths": ["src/*"], "lifetime_years": 3 },
  "jetons de session": { "paths": ["src/Tokens.php"], "lifetime_years": 1 },
  "sauvegardes": { "paths": ["deploy/*"], "lifetime_years": 10 }
} }
OVERLAP
./bin/sablier scan "$ov" --out="$ov/r.html" --no-probe --quiet >/dev/null 2>&1 || true
if ! grep -q "ne sera jamais lue" "$ov/r.html"; then
	echo "✗ overlap: a shadowed domain is not reported in the scan"
	rm -rf "$ov"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "overlap" "shadowed" "named, with what to do"

# And a declaration whose domains do not cover one another says nothing.
if ./bin/sablier scan tests/fixtures/sample --out="$ov/clean.html" --no-probe --quiet >/dev/null 2>&1; then :; fi
if grep -q "ne sera jamais lue" "$ov/clean.html"; then
	echo "✗ overlap: a sound declaration was reported as overlapping"
	rm -rf "$ov"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "overlap" "silent" "nothing said when nothing overlaps"
rm -rf "$ov"

# --- the subject is a place, never a family of algorithms -----------------------
# The CEO of the first company this was pointed at read the questionnaire and
# said he understood nothing of it. He was right, and the cause was structural:
# subjects were merged by the cryptography they held, so a subject could only be
# named after it — a person was asked how long "public-key encryption" and
# "content digests" had to stay confidential. Those are mechanisms, not data.
# Worse, the one subject he could have answered well, five business directories,
# had been collapsed into one of them.
ask=$(mktemp -d)
mkdir -p "$ask/src/Billing" "$ask/deploy"
cat >"$ask/src/Billing/Invoice.php" <<'BILLING'
<?php
final class Invoice
{
    public function reference(string $payload): string
    {
        return hash('sha256', $payload);
    }
}
BILLING
cat >"$ask/deploy/backup.sh" <<'BACKUP'
#!/bin/sh
openssl genrsa -out /etc/backup/key.pem 2048
pg_dump -Fc app | openssl enc -aes-256-cbc -pbkdf2 -pass env:BACKUP_KEY > dump.enc
BACKUP
# A lock file, which is what the dependency detector reads: it names versions,
# and a version is what an advisory is published against.
cat >"$ask/composer.lock" <<'COMPOSER'
{ "packages": [
  { "name": "firebase/php-jwt", "version": "6.10.0" },
  { "name": "phpseclib/phpseclib", "version": "3.0.37" }
] }
COMPOSER
./bin/sablier worksheet "$ask" --out="$ask/w.html" >/dev/null 2>&1 || true
shape=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	$rows = [];
	foreach ($d["subjects"] as $s) {
		$rows[] = $s["label"]."/".($s["technical"] ? "technique" : "métier")."/".count($s["paths"]);
	}
	echo implode(" ", $rows);
' "$ask/w.html")

# `deploy` is plumbing by location and holds the whole database: it decides
# something, so it is asked first and never marked skippable. `src/Billing` is
# named after itself. `composer` declares what libraries can do and observes
# nothing, so there is no data there to put a duration on.
if [ "$shape" != "deploy/métier/1 Billing/métier/1 Réglages techniques/technique/1" ]; then
	echo "✗ interview: the subjects are not places, or the plumbing is misjudged ($shape)"
	rm -rf "$ask"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "subjects" "named by place, plumbing last"

# Nothing is pre-filled in the field that names the data: a reader accepts
# whatever is in the box, and "Billing" is a word from the code.
if ! php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	foreach ($d["subjects"] as $s) { if ($s["suggested"] !== "") { exit(1); } }
' "$ask/w.html"; then
	echo "✗ interview: a name was suggested where only the person can name the data"
	rm -rf "$ask"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "no guess" "the data name is theirs to give"

# A question that cannot change today's verdict says so, and so does one whose
# answer belongs to the technical team.
for needle in "ne change rien" "Sujet technique"; do
	if ! grep -q "$needle" "$ask/w.html"; then
		echo "✗ interview: the questionnaire does not say \"$needle\""
		rm -rf "$ask"; exit 1
	fi
done
printf '  ✓ %-24s %-10s %s\n' "interview" "says why" "inert and technical both flagged"

# No path and no file name in front of the person answering. Both were there —
# the agenda carried the paths, the question carried the file names — and the
# first reader said the thing was still too technical. They are kept, in a fold
# somebody has to open: an auditor checks them, a developer recognises them, and
# the person answering about data has no use for either.
visible=$(php -r '
	$h = file_get_contents($argv[1]);
	// Everything the reader is shown, minus what is folded away.
	$h = preg_replace("#<details class=\"where\">.*?</details>#s", "", $h);
	preg_match("#<script id=\"data\"[^>]*>(.*?)</script>#s", $h, $m);
	$d = json_decode(str_replace("<\\/", "</", $m[1]), true);
	$seen = [];
	foreach ($d["subjects"] as $s) {
		foreach ([$s["title"], $s["label"], $s["found"], $s["suggested"]] as $text) {
			foreach (["composer.lock", "Invoice.php", "backup.sh", "src/", "deploy/"] as $needle) {
				if (str_contains($text, $needle)) { $seen[$needle] = true; }
			}
		}
	}
	echo implode(",", array_keys($seen));
' "$ask/w.html")
if [ -n "$visible" ]; then
	echo "✗ interview: a path or a file name is shown unasked ($visible)"
	rm -rf "$ask"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "no paths" "folded, not in the conversation"

# Which regulatory regime applies is not asked. Nobody outside the field picks
# between NIST IR 8547, CNSA 2.0 and an ANSSI position, and the question printed
# five lines of acronyms — then deadlines of 2030 and 2035 under a year the
# person had just given as 2029. It is the auditor's, in the declaration.
# On the page, not in its source: a script is not what anybody reads.
page=$(php -r 'echo preg_replace("#<script.*?</script>#s", "", file_get_contents($argv[1]));' "$ask/w.html")
if printf '%s' "$page" | grep -qi "NIST\|CNSA\|ANSSI\|régime\|regime"; then
	echo "✗ interview: the regulatory regime is still put to the person being asked"
	rm -rf "$ask"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "interview" "no regime" "the auditor's choice, not theirs"
rm -rf "$ask"

# --- the third factor, counted rather than estimated ----------------------------
# The EU roadmap's quantum risk rests on three factors, and the one a team plans
# against is the migration effort. This counts places; it must never print a
# duration, and it must not count one finding twice.
eff=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --out="$eff/r.html" --no-probe --quiet >/dev/null 2>&1 || true
said=$(php -r '
	$h = file_get_contents($argv[1]);
	preg_match("#<section class=\"effort\">.*?</section>#s", $h, $m);
	echo html_entity_decode(strip_tags(str_replace(["</td>", "</tr>"], [" | ", "\n"], $m[0] ?? "")), \ENT_QUOTES);
' "$eff/r.html")
# Two catalogue keys share the label RSA — one encrypts, one signs — and two rows
# reading "RSA" is how a reader stops believing the table.
case "$said" in
	*"RSA · signature"*"RSA · chiffrement"*) ;;
	*) echo "✗ effort: two algorithms with one label were not told apart"; rm -rf "$eff"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "effort" "labels" "encryption and signing told apart"

# AES-256 is sound and md5-as-a-cache-key is noise: neither is work.
case "$said" in
	*AES*) echo "✗ effort: a sound algorithm was listed as work to do"; rm -rf "$eff"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "effort" "scope" "only what has to change"

# The refusal, in the document: no duration, and the reason.
case "$said" in
	*"pas une durée"*"vous appartient"*) ;;
	*) echo "✗ effort: the block does not refuse to estimate a duration"; rm -rf "$eff"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "effort" "refusal" "counts places, never weeks"

# Nothing to change, nothing printed: a section that renders empty teaches a
# reader to skip it.
clean=$(mktemp -d)
mkdir -p "$clean/src"
cat >"$clean/src/Safe.php" <<'SAFE'
<?php
final class Safe
{
    public function tag(string $payload): string
    {
        return hash('sha256', $payload);
    }
}
SAFE
./bin/sablier scan "$clean" --out="$clean/r.html" --no-probe --quiet >/dev/null 2>&1 || true
if grep -q 'class="effort"' "$clean/r.html"; then
	echo "✗ effort: the block was printed with nothing to change"
	rm -rf "$eff" "$clean"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "effort" "nothing" "silent when there is no work"
rm -rf "$eff" "$clean"

# --- the input, signed by whoever committed to it ------------------------------
# Every verdict rests on durations a human declared, and `declared_by` is a string
# anybody can type. An endorsement signs the decisions rather than the bytes: a
# reformatted file keeps it, a corrected lifetime breaks it. Three states, and the
# audit document has to carry all three.
end=$(mktemp -d)
cp -R tests/fixtures/sample/. "$end/"
./bin/sablier scan "$end" --audit="$end/none.html" --no-probe --quiet >/dev/null 2>&1 || true
if ! grep -q "pas signée" "$end/none.html"; then
	echo "✗ endorse: an unsigned declaration is not flagged as unsigned"
	rm -rf "$end"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "endorse" "unsigned" "said in the section that uses it"

./bin/sablier endorse "$end/sablier.json" >/dev/null 2>&1
[ -s "$end/sablier.json.sig" ] || { echo "✗ endorse: nothing written"; rm -rf "$end"; exit 1; }
if ! ./bin/sablier verify "$end/sablier.json.sig" --declare="$end/sablier.json" >/dev/null 2>&1; then
	echo "✗ endorse: a fresh endorsement does not verify"
	rm -rf "$end"; exit 1
fi
# The key signed once and is gone: the file says so, and nothing is left behind.
php -r '
	$b = json_decode(file_get_contents($argv[1]), true);
	if (($b["covers"] ?? "") !== "declaration") { fwrite(STDERR, "✗ endorse: the file does not say what it covers\n"); exit(1); }
	if (($b["ephemeral"] ?? false) !== true) { fwrite(STDERR, "✗ endorse: the default key was not ephemeral\n"); exit(1); }
	if (!isset($b["hybrid"]) && trim((string) shell_exec("openssl list -signature-algorithms 2>/dev/null | grep -ci ML-DSA-65")) !== "0") {
		fwrite(STDERR, "✗ endorse: this machine can sign ML-DSA and did not\n"); exit(1);
	}
' "$end/sablier.json.sig" || { rm -rf "$end"; exit 1; }
printf '  ✓ %-24s %-10s %s\n' "endorse" "signed" "once, hybrid, and said so"

# Reformatting is not a change of mind: the digest covers the decisions, so the
# endorsement survives a rewrite of the file that says the same thing.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	// Same decisions, different bytes: key order, indentation, and the paths of
	// one domain listed the other way round.
	$d["domains"]["backups"]["paths"] = array_reverse($d["domains"]["backups"]["paths"]);
	$d = array_reverse($d, true);
	file_put_contents($argv[1], json_encode($d));
' "$end/sablier.json"
if ! ./bin/sablier verify "$end/sablier.json.sig" --declare="$end/sablier.json" >/dev/null 2>&1; then
	echo "✗ endorse: reformatting the file broke an endorsement of its content"
	rm -rf "$end"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "endorse" "reformat" "survives, as it should"

# A corrected lifetime is a change of mind, and must break it.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["domains"]["backups"]["lifetime_years"] = 4;
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$end/sablier.json"
if ./bin/sablier verify "$end/sablier.json.sig" --declare="$end/sablier.json" >/dev/null 2>&1; then
	echo "✗ endorse: a corrected lifetime left the endorsement valid"
	rm -rf "$end"; exit 1
fi
./bin/sablier scan "$end" --audit="$end/stale.html" --no-probe --quiet >/dev/null 2>&1 || true
if ! grep -q "ne correspond plus" "$end/stale.html"; then
	echo "✗ endorse: the audit document does not say the declaration moved"
	rm -rf "$end"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "endorse" "corrected" "breaks, and the document says so"

# Without the declared file there is nothing to recompute, and the command says
# that rather than reporting half a verification as a success.
if ./bin/sablier verify "$end/sablier.json.sig" >/dev/null 2>&1; then
	echo "✗ endorse: an endorsement verified with nothing to recompute against"
	rm -rf "$end"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "endorse" "no file" "refuses to half-verify"
rm -rf "$end"

# --- an endorsement holds only for the keys the declaration names (0.20) ------
# Before 0.20 the key came from the .sig itself: change the declaration, sign it
# with a key of your own, and verify said "valid". Now the declared keys decide,
# the second half cannot be stripped, and a fingerprint given by another channel
# is honoured. Each attack below must fail.
own=$(mktemp -d)
cp -R tests/fixtures/sample/. "$own/"
./bin/sablier keygen --out="$own/k.key" > "$own/keygen.txt" 2>&1
php -r '
	$t = file_get_contents($argv[2]);
	preg_match("/\"signing_public_key\": \"([^\"]+)\"/", $t, $ed);
	preg_match("/\"signing_public_key_pq\": (\".*?\")\s*$/m", $t, $pq);
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["signing_public_key"] = $ed[1];
	if ($pq) { $d["signing_public_key_pq"] = json_decode($pq[1]); }
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$own/sablier.json" "$own/keygen.txt"
./bin/sablier endorse "$own/sablier.json" --sign="$own/k.key" >/dev/null 2>&1
if ! ./bin/sablier verify "$own/sablier.json.sig" --declare="$own/sablier.json" >/dev/null 2>&1; then
	echo "✗ endorse: an endorsement by the declared key does not verify"
	rm -rf "$own"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "endorse" "own key" "the declared key endorses"

# Endorsing with another key is refused before anything is written.
cp "$own/sablier.json.sig" "$own/good.sig"
if ./bin/sablier endorse "$own/sablier.json" >/dev/null 2>&1; then
	echo "✗ endorse: an ephemeral key endorsed a declaration that names its keys"
	rm -rf "$own"; exit 1
fi
cmp -s "$own/sablier.json.sig" "$own/good.sig" || { echo "✗ endorse: a refused endorsement still overwrote the file"; rm -rf "$own"; exit 1; }
printf '  ✓ %-24s %-10s %s\n' "endorse" "other key" "refused, nothing written"

# The forgery: change a decision, re-sign with a key of one's own (made on a copy
# that names no key), put the result beside the original.
mkdir "$own/forge"
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["domains"]["backups"]["lifetime_years"] = 1;
	file_put_contents($argv[2], json_encode($d, JSON_PRETTY_PRINT));
	unset($d["signing_public_key"], $d["signing_public_key_pq"]);
	file_put_contents($argv[3], json_encode($d, JSON_PRETTY_PRINT));
' "$own/sablier.json" "$own/forged.json" "$own/forge/sablier.json"
./bin/sablier endorse "$own/forge/sablier.json" >/dev/null 2>&1
cp "$own/forge/sablier.json.sig" "$own/forged.json.sig"
if ./bin/sablier verify "$own/forged.json.sig" --declare="$own/forged.json" >/dev/null 2>&1; then
	echo "✗ endorse: a declaration re-signed with another key verified as valid"
	rm -rf "$own"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "endorse" "forged" "another key is refused"

# Stripping the post-quantum half, on a machine that can sign it.
if [ "$(openssl list -signature-algorithms 2>/dev/null | grep -ci ML-DSA-65)" != "0" ]; then
	php -r '
		$b = json_decode(file_get_contents($argv[1]), true);
		unset($b["hybrid"]);
		file_put_contents($argv[1], json_encode($b, JSON_PRETTY_PRINT));
	' "$own/sablier.json.sig"
	if ./bin/sablier verify "$own/sablier.json.sig" --declare="$own/sablier.json" >/dev/null 2>&1; then
		echo "✗ endorse: an endorsement stripped of its ML-DSA half still verified"
		rm -rf "$own"; exit 1
	fi
	cp "$own/good.sig" "$own/sablier.json.sig"
	printf '  ✓ %-24s %-10s %s\n' "endorse" "downgrade" "the second half cannot be dropped"
fi

# A fingerprint given by another channel is compared, not ignored.
if ./bin/sablier verify "$own/sablier.json.sig" --declare="$own/sablier.json" --fingerprint="0000 0000 0000 0000 0000 0000 0000 0000" >/dev/null 2>&1; then
	echo "✗ endorse: a wrong fingerprint was ignored"
	rm -rf "$own"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "endorse" "fingerprint" "a wrong one fails"

# A regime nobody knows is refused, not read as general.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["regime"] = "ansi";
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$own/sablier.json"
if ./bin/sablier endorse "$own/sablier.json" --sign="$own/k.key" >/dev/null 2>&1; then
	echo "✗ declaration: an unknown regime was accepted"
	rm -rf "$own"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "declaration" "regime" "an unknown one is refused"
rm -rf "$own"

# --- the site's declaration, draft-nadaud-crypto-declaration-00 (0.21) ---------
# The canonical form first: RFC 8785's own ordering example, where sorting by
# UTF-8 bytes and by UTF-16 code units disagree (an emoji against U+FB33), and
# its escapes. Then a declaration published, checked, and attacked.
php -r '
	spl_autoload_register(static function (string $c): void { if (str_starts_with($c, "Sablier\\")) { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } } });
	$in = json_decode("{\"\\u20ac\":1,\"\\r\":2,\"\\ufb33\":3,\"1\":4,\"\\ud83d\\ude00\":5,\"\\u0080\":6,\"\\u00f6\":7}", true);
	$want = json_decode("[\"\\r\",\"1\",\"\\u0080\",\"\\u00f6\",\"\\u20ac\",\"\\ud83d\\ude00\",\"\\ufb33\"]", true);
	$got = Sablier\CryptoDeclaration::jcs($in);
	$order = array_keys(json_decode($got, true));
	if (array_map("strval", $order) !== $want) { fwrite(STDERR, "✗ jcs: members not in UTF-16 order: $got\n"); exit(1); }
	$s = Sablier\CryptoDeclaration::jcs(["a" => "x/y\n\u{000f}é\"\\", "b" => [true, null, 0, -3]]);
	if ($s !== "{\"a\":\"x/y\\n\\u000fé\\\"\\\\\",\"b\":[true,null,0,-3]}") { fwrite(STDERR, "✗ jcs: escapes or literals: $s\n"); exit(1); }
	try { Sablier\CryptoDeclaration::jcs(["x" => 1.5]); fwrite(STDERR, "✗ jcs: a float was canonicalised\n"); exit(1); } catch (InvalidArgumentException) {}
' || exit 1
printf '  ✓ %-24s %-10s %s\n' "crypto-declaration" "jcs" "RFC 8785 order and escapes"

cd_dir=$(mktemp -d)
cp tests/fixtures/sample/sablier.json "$cd_dir/sablier.json"
./bin/sablier keygen --out="$cd_dir/k.key" > "$cd_dir/keygen.txt" 2>&1
php -r '
	$t = file_get_contents($argv[2]);
	preg_match("/\"signing_public_key\": \"([^\"]+)\"/", $t, $ed);
	preg_match("/\"signing_public_key_pq\": (\".*?\")\s*$/m", $t, $pq);
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["signing_public_key"] = $ed[1];
	if ($pq) { $d["signing_public_key_pq"] = json_decode($pq[1]); }
	foreach ($d["domains"] as $n => $dom) { $d["domains"][$n]["declared_by"] = "Test Operator"; $d["domains"][$n]["declared_on"] = "2026-12-15"; }
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$cd_dir/sablier.json" "$cd_dir/keygen.txt"
if [ "$(openssl list -signature-algorithms 2>/dev/null | grep -ci ML-DSA-65)" != "0" ]; then
	./bin/sablier publish-declaration "$cd_dir/sablier.json" --host=example.com --sign="$cd_dir/k.key" --out="$cd_dir/wk" >/dev/null 2>&1 \
		|| { echo "✗ crypto-declaration: nothing published"; rm -rf "$cd_dir"; exit 1; }
	if ! ./bin/sablier check-declaration example.com --declaration="$cd_dir/wk/crypto-declaration.json" --offline >/dev/null 2>&1; then
		echo "✗ crypto-declaration: a fresh declaration does not verify"
		rm -rf "$cd_dir"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "crypto-declaration" "publish" "signed twice, verifies"

	# Every attack must fail: a changed decision, another host, a dropped or
	# altered ML-DSA signature, a key the declaration does not name.
	for attack in lifetime host mldsa-dropped mldsa-altered; do
		cp "$cd_dir/wk/crypto-declaration.json" "$cd_dir/a.json"
		cp "$cd_dir/wk/crypto-declaration.json.sig" "$cd_dir/a.json.sig"
		host=example.com
		case $attack in
			lifetime) php -r '$d = json_decode(file_get_contents($argv[1]), true); $d["data"][0]["lifetime_years"] += 1; file_put_contents($argv[1], json_encode($d));' "$cd_dir/a.json" ;;
			host) host=example.org ;;
			mldsa-dropped) php -r '$s = json_decode(file_get_contents($argv[1]), true); unset($s["signatures"]["ml-dsa-65"]); file_put_contents($argv[1], json_encode($s));' "$cd_dir/a.json.sig" ;;
			mldsa-altered) php -r '$s = json_decode(file_get_contents($argv[1]), true); $b = base64_decode($s["signatures"]["ml-dsa-65"]); $b[10] = chr(ord($b[10]) ^ 1); $s["signatures"]["ml-dsa-65"] = base64_encode($b); file_put_contents($argv[1], json_encode($s));' "$cd_dir/a.json.sig" ;;
		esac
		if ./bin/sablier check-declaration "$host" --declaration="$cd_dir/a.json" --offline >/dev/null 2>&1; then
			echo "✗ crypto-declaration: attack \"$attack\" verified as valid"
			rm -rf "$cd_dir"; exit 1
		fi
	done
	printf '  ✓ %-24s %-10s %s\n' "crypto-declaration" "attacks" "decision, host, ML-DSA dropped or altered"

	./bin/sablier keygen --out="$cd_dir/other.key" >/dev/null 2>&1
	if ./bin/sablier publish-declaration "$cd_dir/sablier.json" --host=example.com --sign="$cd_dir/other.key" --out="$cd_dir/wk2" >/dev/null 2>&1; then
		echo "✗ crypto-declaration: published with a key the declaration does not name"
		rm -rf "$cd_dir"; exit 1
	fi
	printf '  ✓ %-24s %-10s %s\n' "crypto-declaration" "other key" "refused"

	# The DNS binding, without the network: a validated record naming these
	# keys makes it valid, one naming others makes it invalid, none leaves it
	# unbound.
	php -r '
		spl_autoload_register(static function (string $c): void { if (str_starts_with($c, "Sablier\\")) { $p = "src/".str_replace("\\", "/", substr($c, 8)).".php"; if (is_file($p)) { require $p; } } });
		$d = file_get_contents($argv[1]); $s = file_get_contents($argv[1].".sig");
		$rec = Sablier\CryptoDeclaration::txtRecord(json_decode($d, true)["keys"]);
		$check = static fn (?array $txt, bool $v): string => Sablier\CryptoDeclaration::verify($d, $s, "example.com", $txt, $v)["outcome"];
		$cases = [[[$rec], true, "valid"], [[$rec], false, "valid-unbound"], [[], true, "valid-unbound"], [["v=cd1; fp=".str_repeat("0", 64)], true, "invalid"], [null, false, "valid-unbound"]];
		foreach ($cases as [$txt, $v, $want]) { $got = $check($txt, $v); if ($got !== $want) { fwrite(STDERR, "✗ crypto-declaration: binding gave $got, want $want\n"); exit(1); } }
	' "$cd_dir/wk/crypto-declaration.json" || { rm -rf "$cd_dir"; exit 1; }
	printf '  ✓ %-24s %-10s %s\n' "crypto-declaration" "dns" "bound, unbound, or bound to others"
fi
rm -rf "$cd_dir"

# --- the one regime whose deadline is read off the data -------------------------
# Every other regime is a pair of years. The EU roadmap classifies a use case by
# the confidentiality it owes — high risk if a break after ten years or more
# would still cause significant damage — so two domains in one repository hold
# two different deadlines. The fixture has a ten-year domain and a one-year one,
# which is the whole test.
eu=$(mktemp -d)
cp -R tests/fixtures/sample/. "$eu/"
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["regime"] = "eu";
	// The regime has to set the dates: an explicit year outranks it on purpose.
	unset($d["expiry_year"], $d["deprecation_year"]);
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$eu/sablier.json"
./bin/sablier scan "$eu" --out="$eu/r.html" --cbom="$eu/c.json" --audit="$eu/a.html" \
	--calendar="$eu/c.ics" --no-probe --quiet >/dev/null 2>&1 || true
graded=$(php -r '
	$c = json_decode(file_get_contents($argv[1]), true);
	$seen = [];
	foreach ($c["components"] as $component) {
		$p = [];
		foreach ($component["properties"] as $property) { $p[$property["name"]] = $property["value"]; }
		$seen[$p["sablier:domain"]] = $p["sablier:expiry_year"]."/".($p["sablier:risk_level"] ?? "-");
	}
	ksort($seen);
	echo implode(" ", $seen);
' "$eu/c.json")
if [ "$graded" != "2030/high 2035/medium" ]; then
	echo "✗ eu: the deadline is not read off each domain's lifetime ($graded)"
	rm -rf "$eu"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "eu regime" "graded" "2030 for ten years, 2035 for one"

# The crossing date is counted back from the deadline that applies to that
# domain, so a graded regime moves it: 2030 − 10 + 1, not 2035 − 10 + 1.
if ! grep -q "2021" "$eu/r.html"; then
	echo "✗ eu: the crossing date was not counted back from the domain's own deadline"
	rm -rf "$eu"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "eu regime" "crossing" "2021, counted back from 2030"

# …and the legend under those dates must not name a single expiry the domains do
# not share. It said 2035 next to a list computed from 2030.
if grep -q "péremption de 2035" "$eu/r.html"; then
	echo "✗ eu: the crossing legend names one expiry under a graded regime"
	rm -rf "$eu"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "eu regime" "legend" "no single expiry named"

# The document has to carry the framework it borrows: the roadmap by date, both
# deadlines rather than one retained year, and the level beside each domain.
for needle in "23 juin 2025" "31/12/2026" "haut risque"; do
	if ! grep -q "$needle" "$eu/a.html"; then
		echo "✗ eu: the audit document does not cite \"$needle\""
		rm -rf "$eu"; exit 1
	fi
done
printf '  ✓ %-24s %-10s %s\n' "eu regime" "cited" "roadmap, both deadlines, levels"

# The impact test is the declarer's judgement, not ours, and the document says so
# where the level is printed.
if ! grep -q "ce jugement appartient" "$eu/a.html"; then
	echo "✗ eu: the level is printed without saying whose judgement it rests on"
	rm -rf "$eu"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "eu regime" "whose call" "the declarer's, said out loud"

# An explicit year outranks the regime: the point of the setting is that a team
# can disagree with the framework in a reviewable file.
php -r '
	$d = json_decode(file_get_contents($argv[1]), true);
	$d["expiry_year"] = 2028;
	file_put_contents($argv[1], json_encode($d, JSON_PRETTY_PRINT));
' "$eu/sablier.json"
./bin/sablier scan "$eu" --cbom="$eu/fixed.json" --no-probe --quiet >/dev/null 2>&1 || true
years=$(php -r '
	$c = json_decode(file_get_contents($argv[1]), true);
	$seen = [];
	foreach ($c["components"] as $component) {
		foreach ($component["properties"] as $property) {
			if ($property["name"] === "sablier:expiry_year") { $seen[$property["value"]] = true; }
		}
	}
	echo implode(",", array_keys($seen));
' "$eu/fixed.json")
if [ "$years" != "2028" ]; then
	echo "✗ eu: a declared expiry year did not outrank the regime ($years)"
	rm -rf "$eu"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "eu regime" "override" "a declared year still wins"
rm -rf "$eu"

# --- the obligation the standard cannot express --------------------------------
# CycloneDX 1.6 describes the cryptography and not the duration it owes. Our
# CBOM carries that duration in the shape the open proposal uses, so a consumer
# implementing the real field maps it instead of parsing our integer.
pp=$(mktemp -d)
./bin/sablier scan tests/fixtures/sample --cbom="$pp/c.json" --no-probe --quiet >/dev/null 2>&1 || true
periods=$(php -r '
	$c = json_decode(file_get_contents($argv[1]), true);
	$seen = [];
	foreach ($c["components"] as $component) {
		foreach ($component["properties"] as $property) {
			if (str_starts_with($property["name"], "sablier:protectionPeriod.")) {
				$seen[substr($property["name"], 25)."=".$property["value"]] = true;
			}
		}
	}
	ksort($seen);
	echo implode(" ", array_keys($seen));
' "$pp/c.json")
case "$periods" in
	*"confidentiality=P10Y"*|*"integrity=P10Y"*) ;;
	*) echo "✗ cbom: the confidentiality period is not carried ($periods)"; rm -rf "$pp"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "cbom" "protection" "ISO 8601 durations, both keys"
rm -rf "$pp"

# --- the post-breach document --------------------------------------------------
# The third document, read the week after by people who have to say how long
# this keeps costing. It is built on a date only the organisation can give, so
# the first thing to hold is the refusal.
inc=$(mktemp -d)
cp -R tests/fixtures/sample/. "$inc/"
if ./bin/sablier scan "$inc" --incident="$inc/none.html" --no-probe --quiet >/dev/null 2>&1; then
	echo "✗ incident: a post-breach document was written with no breach declared"
	rm -rf "$inc"; exit 1
fi
if [ -e "$inc/none.html" ]; then
	echo "✗ incident: the refusal still left a file behind"
	rm -rf "$inc"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "incident" "no date" "refuses, and invents nothing"

./bin/sablier scan "$inc" --incident="$inc/i.html" --breached=2026-07-29 --no-probe --quiet >/dev/null 2>&1 || true
said=$(php -r '
	echo html_entity_decode(strip_tags(str_replace(["</td>", "</p>"], [" | ", "\n"], file_get_contents($argv[1]))), \ENT_QUOTES);
' "$inc/i.html")

# Article 33 asks for records and people. This document asks for neither, and
# has to say so where a reader cannot miss it, or somebody files it as the
# notification.
case "$said" in
	*"33"*"n'en contient aucun"*) ;;
	*) echo "✗ incident: the document does not refuse to be read as a notification"; rm -rf "$inc"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "incident" "not a notice" "says so in section 1"

# One measure reaches what already left; the other three protect the next copy.
# A list that reads as four equivalent remedies is the failure mode here.
# One long line of HTML: count occurrences, not lines.
reaches=$(printf '%s' "$said" | grep -o "atteint ce qui est sorti" | wc -l | tr -d ' ')
ahead=$(printf '%s' "$said" | grep -o "ne change rien à ce qui est sorti" | wc -l | tr -d ' ')
if [ "$reaches" != "1" ] || [ "$ahead" != "3" ]; then
	echo "✗ incident: the remedies are not graded by what they reach ($reaches / $ahead)"
	rm -rf "$inc"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "incident" "remedies" "one reaches, three do not"

# The expiry year is an answer only where the algorithm is what ends the
# protection. Printed next to a domain quantum does not reach, it reads as a
# deadline that domain does not have.
case "$said" in
	*"session tokens | 2027 | au-delà"*) ;;
	*) echo "✗ incident: a sound domain was given an expiry it does not have"; rm -rf "$inc"; exit 1 ;;
esac
printf '  ✓ %-24s %-10s %s\n' "incident" "protection" "an expiry only where one applies"

# Three documents, three languages, and the PDF of the one most likely to be
# printed and carried into a meeting.
for lang in en es; do
	./bin/sablier scan "$inc" --incident="$inc/$lang.html" --breached=2026-07-29 \
		--lang="$lang" --no-probe --quiet >/dev/null 2>&1 || true
	[ -s "$inc/$lang.html" ] || { echo "✗ incident: no document in $lang"; rm -rf "$inc"; exit 1; }
done
./bin/sablier scan "$inc" --out="$inc/r.html" --incident="$inc/p.html" --pdf="$inc/r.pdf" \
	--breached=2026-07-29 --no-probe --quiet >/dev/null 2>&1 || true
if [ ! -s "$inc/p.pdf" ]; then
	echo "✗ incident: asking for a PDF did not typeset the post-breach document"
	rm -rf "$inc"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "incident" "fr en es" "three languages, and a PDF"
rm -rf "$inc"

# --- one catalogue per language, and the same one ------------------------------
# A missing key falls back silently and a format specifier that does not survive
# the quoting throws in front of a user. Both are invisible until somebody runs
# the tool in that language, which is exactly the kind of defect this suite is
# for. The third check caught a real one: "%2$d" inside a double-quoted PHP
# string interpolates $d.
php -r '
	$catalogues = [];
	foreach (["fr", "en", "es"] as $lang) { $catalogues[$lang] = require "translations/$lang.php"; }
	$all = array_keys($catalogues["fr"] + $catalogues["en"] + $catalogues["es"]);
	$errors = [];
	foreach ($catalogues as $lang => $messages) {
		foreach (array_diff($all, array_keys($messages)) as $key) { $errors[] = "$lang is missing $key"; }
		foreach ($messages as $key => $message) {
			if (str_contains($message, "\\$")) { $errors[] = "$lang:$key carries a literal backslash before a positional specifier"; }
		}
	}
	$count = static fn (string $m): int => preg_match_all("/%(?:\d+\\$)?[bcdeEfFgGosuxX]/", $m);
	foreach ($catalogues["fr"] as $key => $message) {
		foreach (["en", "es"] as $lang) {
			if (isset($catalogues[$lang][$key]) && $count($message) !== $count($catalogues[$lang][$key])) {
				$errors[] = "$key takes ".$count($message)." argument(s) in fr and ".$count($catalogues[$lang][$key])." in $lang";
			}
		}
	}
	if ($errors !== []) { fwrite(STDERR, "✗ translations: ".implode("; ", array_slice($errors, 0, 5))."\n"); exit(1); }
	printf("  ✓ %-24s %-10s %d keys, same arguments\n", "translations", "fr en es", count($all));
' || exit 1

# --- what --quiet writes, and what it does not -------------------------------
# --- a directory, sealed as its files ----------------------------------------
# What a project publishes besides its code — a month of measurements — is what
# a reader asks the date of. The seal must name every change by its kind, keep
# its first date while nothing changed, and never let its own list be edited.
seal=$(mktemp -d)
mkdir -p "$seal/r/sub"
printf 'one\n' > "$seal/r/a.jsonl"
printf 'two\n' > "$seal/r/sub/2"
./bin/sablier keygen --out="$seal/k.key" >/dev/null 2>&1
pub=$(php -r 'echo base64_encode(sodium_crypto_sign_publickey_from_secretkey(base64_decode(trim(file_get_contents($argv[1])))));' "$seal/k.key")
printf '{"signing_public_key": "%s"}\n' "$pub" > "$seal/sablier.json"
seal_fail() { echo "✗ seal: $1"; cat "$seal/out" 2>/dev/null; rm -rf "$seal"; exit 1; }
seal_json() { php -r '$j = json_decode(file_get_contents($argv[1]), true); $v = $j; foreach (explode(".", $argv[2]) as $k) { $v = $v[$k] ?? null; } echo is_array($v) ? implode(",", $v) : (is_string($v) ? $v : var_export($v, true));' "$seal/v.json" "$1"; }

./bin/sablier seal "$seal/r" --sign="$seal/k.key" --lang=en >"$seal/out" 2>&1 || seal_fail "sealing a plain directory failed"
./bin/sablier verify "$seal/r/seal.sig" --declare="$seal/sablier.json" --json="$seal/v.json" --lang=en >"$seal/out" 2>&1 || seal_fail "a fresh seal does not verify"
grep -q "the 2 files (8 bytes) match the seal" "$seal/out" || seal_fail "the match line does not count the files and their bytes"
[ "$(seal_json valid)" = "true" ] && [ "$(seal_json files.state)" = "match" ] && [ "$(seal_json covers)" = "files" ] || seal_fail "the JSON result does not say the seal holds"
printf '  ✓ %-24s %-10s %s\n' "seal" "verify" "every file, its size, its digest; and the result as JSON"

first=$(seal_json signed_at)
./bin/sablier seal "$seal/r" --sign="$seal/k.key" --lang=en >"$seal/out" 2>&1 || seal_fail "resealing an unchanged directory failed"
grep -q "kept" "$seal/out" || seal_fail "an unchanged directory was sealed again"
./bin/sablier verify "$seal/r/seal.sig" --json="$seal/v.json" >/dev/null 2>&1
[ "$(seal_json signed_at)" = "$first" ] || seal_fail "an unchanged directory got a new date"
printf '  ✓ %-24s %-10s %s\n' "seal" "kept" "nothing changed, the first date stays"

printf 'one, edited\n' > "$seal/r/a.jsonl"
mv "$seal/r/sub/2" "$seal/gone"
printf 'new\n' > "$seal/r/new"
if ./bin/sablier verify "$seal/r/seal.sig" --declare="$seal/sablier.json" --json="$seal/v.json" --lang=en >"$seal/out" 2>&1; then
	seal_fail "changed files still verified"
fi
grep -q "a.jsonl: changed since the seal (4 bytes sealed, 12 bytes now)" "$seal/out" || seal_fail "a changed file is not named with its two sizes"
grep -q "sub/2: sealed, and no longer here" "$seal/out" || seal_fail "a missing file is not named"
grep -q "new: here, and not in the seal" "$seal/out" || seal_fail "an added file is not named"
grep -q "signature valid" "$seal/out" || seal_fail "the signature itself was condemned along with the files"
[ "$(seal_json valid)" = "false" ] && [ "$(seal_json files.modified)" = "a.jsonl" ] && [ "$(seal_json files.missing)" = "sub/2" ] && [ "$(seal_json files.added)" = "new" ] || seal_fail "the JSON result does not list the differences"
printf '  ✓ %-24s %-10s %s\n' "seal" "changes" "changed, missing, added: each named, the signature still judged on its own"

# Resealed: the new seal names the old one, and what dated the old files goes.
old=$(seal_json digest)
printf 'not a token' > "$seal/r/seal.tsr"
printf 'not a proof' > "$seal/r/seal.ots"
./bin/sablier seal "$seal/r" --sign="$seal/k.key" --lang=en >"$seal/out" 2>&1 || seal_fail "resealing a changed directory failed"
[ ! -e "$seal/r/seal.tsr" ] && [ ! -e "$seal/r/seal.ots" ] || seal_fail "a token or a proof of the old files was left beside the new seal"
./bin/sablier verify "$seal/r/seal.sig" --declare="$seal/sablier.json" --json="$seal/v.json" >"$seal/out" 2>&1 || seal_fail "the new seal does not verify"
[ "$(seal_json previous)" = "$old" ] || seal_fail "the new seal does not name the one it replaces"
printf '  ✓ %-24s %-10s %s\n' "seal" "resealed" "chained to the old seal, its stale attestations removed"

# The list is in clear for the reader, never trusted: edited, it fails.
php -r '$j = json_decode(file_get_contents($argv[1]), true); $j["files"][0]["sha256"] = str_repeat("0", 64); file_put_contents($argv[1], json_encode($j, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));' "$seal/r/seal.sig"
if ./bin/sablier verify "$seal/r/seal.sig" --declare="$seal/sablier.json" --lang=en >"$seal/out" 2>&1; then
	seal_fail "an edited list verified"
fi
grep -q "the list of files in the seal no longer matches what was signed" "$seal/out" || seal_fail "an edited list is not called that"
printf '  ✓ %-24s %-10s %s\n' "seal" "list" "edited by hand, it fails before any file is read"

# Another key than the declared one.
./bin/sablier seal "$seal/r" --lang=en >/dev/null 2>&1 || seal_fail "an ephemeral seal failed"
if ./bin/sablier verify "$seal/r/seal.sig" --declare="$seal/sablier.json" --lang=en >"$seal/out" 2>&1; then
	seal_fail "a seal made with another key passed against the declaration"
fi
grep -q "signed with a key other than the declared one" "$seal/out" || seal_fail "the wrong key is not named"
printf '  ✓ %-24s %-10s %s\n' "seal" "key" "another key than the declared one fails"

# A link is refused: its target is not in the directory.
ln -s "$seal/gone" "$seal/r/link"
if ./bin/sablier seal "$seal/r" --sign="$seal/k.key" --lang=en >"$seal/out" 2>&1; then
	seal_fail "a symbolic link was sealed"
fi
grep -q "link is a symbolic link" "$seal/out" || seal_fail "the refused link is not named"
if ./bin/sablier seal "$seal/r" --airgap --timestamp=http://127.0.0.1:9/ >"$seal/out" 2>&1; then
	seal_fail "--timestamp reached for an authority under --airgap"
fi
printf '  ✓ %-24s %-10s %s\n' "seal" "refused" "a symbolic link; --timestamp under --airgap"
rm -rf "$seal"

# A pipeline asking for the verdict in the exit code must not find an
# unrequested 27 kB page at the root of the repository afterwards. It is still
# written when something downstream reads it back — the signature is filed
# beside it, so it has to exist.
out=$(mktemp -d)
root="$PWD"
cd "$out"
"$root/bin/sablier" scan "$root/tests/fixtures/sample" --quiet >/dev/null 2>&1 || true
if [ -e report.html ]; then
	echo "✗ --quiet wrote a report nobody asked for"
	cd "$root"; rm -rf "$out"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "quiet" "no --out" "nothing written"

"$root/bin/sablier" scan "$root/tests/fixtures/sample" --quiet --out=asked.html >/dev/null 2>&1 || true
[ -s asked.html ] || { echo "✗ --out under --quiet wrote nothing"; cd "$root"; rm -rf "$out"; exit 1; }
printf '  ✓ %-24s %-10s %s\n' "quiet" "--out" "written"

"$root/bin/sablier" keygen --out=key.json >/dev/null 2>&1
"$root/bin/sablier" scan "$root/tests/fixtures/sample" --quiet --sign=key.json >/dev/null 2>&1 || true
if [ ! -s report.html ] || [ ! -s report.html.sig ]; then
	echo "✗ a signature under --quiet needs the report it is filed beside"
	cd "$root"; rm -rf "$out"; exit 1
fi
printf '  ✓ %-24s %-10s %s\n' "quiet" "--sign" "report kept"
cd "$root"
rm -rf "$out"

echo
echo "✓ the risk model still discriminates, and every transport reaches TLS"
