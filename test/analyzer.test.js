// Run: node test/analyzer.test.js
// Tests the exact analyzer.js the page loads. No dependencies.
"use strict";
const assert = require("node:assert");
const { analyze } = require("../analyzer.js");

const cases = [
  // [input, expected verdict, why]
  ["https://www.bca.co.id", "SAFE", "real bank domain"],
  ["https://shopee.co.id", "SAFE", "real marketplace domain"],
  ["https://www.google.com/search?q=weather", "SAFE", "real Google domain"],
  ["https://bca-verifikasi-aman.xyz/klaim-hadiah", "AVOID", "bank look-alike + cheap TLD + scam words"],
  ["https://dana-klaim.top", "AVOID", "e-wallet look-alike + scam word"],
  ["https://bpjs-bantuan-gratis.online/daftar", "AVOID", "fake government name, not .go.id"],
  ["https://bit.ly/3xK9pQz", "CAUTION", "shortener hides destination"],
  ["http://45.33.12.9/login", "AVOID", "raw IP host over http"],
  ["https://xn--80ak6aa92e.com", "CAUTION", "punycode look-alike letters"],
  ["https://www.bca.co.id@evil-site.com/login", "AVOID", "@ trick fakes the bank name"],
  ["https://sh0pee-hadiah.click", "AVOID", "leet-spelled brand + scam word + cheap TLD"],
  ["https://update-aplikasi.xyz/bri-mobile.apk", "AVOID", "direct APK download"],
  ["+62 812-9047-3816", "SAFE", "valid Indonesian mobile format"],
  ["0812", "AVOID", "phone number far too short"],
  ["+1 415 555 0132", "CAUTION", "foreign number"],
  ["0812-9047-38165", "SAFE", "13-digit Indonesian mobile"],
];

let failed = 0;
for (const [input, expected, why] of cases) {
  const r = analyze(input);
  const ok = r.verdict === expected;
  if (!ok) failed++;
  console.log(
    `${ok ? "PASS" : "FAIL"}  ${input}  ->  ${r.verdict} (score ${r.score}, expected ${expected})  [${why}]`
  );
  if (!ok) {
    for (const f of r.findings) console.log(`       ${f.level} +${f.points}: ${f.en}`);
  }
}

// Honesty checks: a valid phone must still carry the cannot-verify caveat,
// and every finding must have both languages.
const phone = analyze("+62 812-9047-3816");
assert.ok(
  phone.findings.some((f) => /does not prove who is behind it/.test(f.en)),
  "phone result must carry the cannot-verify caveat"
);
for (const [input] of cases) {
  for (const f of analyze(input).findings) {
    assert.ok(f.en && f.id, `finding for ${input} missing a language`);
  }
}
console.log("PASS  honesty caveat present; every finding has EN + ID text");

console.log(failed ? `\n${failed} case(s) FAILED` : `\nAll ${cases.length} cases passed.`);
process.exit(failed ? 1 : 0);
