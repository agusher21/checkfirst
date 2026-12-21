# CheckFirst

Paste a link or phone number from a chat message. Get a plain-language
verdict — **SAFE**, **CAUTION**, or **AVOID** — with the reasons a
non-technical person can understand, and what to do next.

Built for Syntax Hacks 2026. The problem: in Indonesia, scam links arrive
every day through WhatsApp and SMS, dressed as banks, e-wallets,
marketplaces, and government aid programs. The people most at risk are the
least able to read a URL. CheckFirst reads the URL for them.

## Try it in 10 seconds

Open the page and tap an example chip: a real bank site, a fake bank
look-alike, a shortened link, a phone number. Each one shows the verdict
and the reasons immediately.

You can also deep-link a check: `index.html?q=https://bit.ly/3xK9pQz`

## How it works

Everything runs on the page. No server, no API keys, no network calls.
Nothing a user pastes is sent anywhere — that matters, because people
paste links from private chats.

`analyzer.js` scores the shape of the address itself:

- **Fake brand names** — a known bank, e-wallet, marketplace, or
  government name used inside somebody else's domain
  (`bca-verifikasi-aman.xyz`), including digit-swapped spellings
  (`sh0pee`) and one-letter-off names. Real brand domains are recognised
  and called out as real.
- **Hidden destinations** — URL shorteners, `@` decoration tricks,
  redirect parameters.
- **Look-alike letters** — punycode (`xn--`) and non-Latin homographs.
- **Raw IP hosts**, plain `http`, unusual ports.
- **Cheap endings** — `.xyz`, `.top`, `.click` and friends that scam
  sites register in bulk.
- **Rush words** in the link itself: `hadiah`, `klaim`, `verifikasi`,
  `blokir`, `bansos`, `gratis`, and more.
- **Direct app downloads** (`.apk` and friends) — the main way phones
  get taken over through chat links in Indonesia.
- **Fake government sites** — a government name on anything that does
  not end in `.go.id`.

Phone numbers are checked for Indonesian format (+62 / 08, length, known
mobile prefixes, repeated or counting patterns, foreign numbers). The
result always says plainly what it cannot do: it cannot look up who owns
a number, and a normal-looking number does not prove who is behind it.

Scores map to verdicts: 0–1 SAFE, 2–4 CAUTION, 5+ AVOID. Every finding
is written in plain English and plain Indonesian; the page has an
EN/ID toggle.

Honest limits, stated on the page: it cannot see inside a shortened
link, and SAFE means no warning signs were found, not a guarantee.

## Run it

No build step. Any static server works:

```sh
cd checkfirst
python3 -m http.server 8000
# open http://localhost:8000
```

Or open `index.html` directly in a browser. To deploy, drop the folder
on any static host (GitHub Pages, Netlify, Vercel, Cloudflare Pages).

## Tests

```sh
node test/analyzer.test.js
```

16 cases: real bank/marketplace/Google domains, bank and e-wallet
look-alikes, a fake government site, a shortener, a raw IP host,
punycode, the `@` trick, a digit-swapped brand, a direct APK download,
valid and invalid Indonesian numbers, and a foreign number. The tests
run the exact `analyzer.js` the page loads.

## Files

| File | What it is |
|---|---|
| `index.html` | The one-screen page |
| `styles.css` | Mobile-first styling, no framework |
| `analyzer.js` | All checking logic; runs in browser and Node |
| `app.js` | Page wiring, EN/ID toggle, example chips |
| `test/analyzer.test.js` | Dependency-free test script |
