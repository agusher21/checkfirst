/*
 * CheckFirst analyzer — pure logic, no network, no API keys.
 * Works in the browser (window.CheckFirst) and in Node (module.exports)
 * so the exact code the page runs is the code the tests run.
 *
 * Every finding carries plain-English and plain-Indonesian text.
 * level: "good" | "warn" | "bad". Points add up to a risk score:
 *   0-1 SAFE, 2-4 CAUTION, 5+ AVOID.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.CheckFirst = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // Brands scammers copy in Indonesia, with their real domains.
  const BRANDS = [
    { name: "BCA", tokens: ["bca"], domains: ["bca.co.id", "klikbca.com"] },
    { name: "BRI", tokens: ["bri", "brimo"], domains: ["bri.co.id"] },
    { name: "BNI", tokens: ["bni"], domains: ["bni.co.id"] },
    { name: "Mandiri", tokens: ["mandiri", "livin"], domains: ["bankmandiri.co.id"] },
    { name: "DANA", tokens: ["dana"], domains: ["dana.id"] },
    { name: "OVO", tokens: ["ovo"], domains: ["ovo.id"] },
    { name: "GoPay", tokens: ["gopay", "gojek"], domains: ["gopay.co.id", "gojek.com"] },
    { name: "LinkAja", tokens: ["linkaja"], domains: ["linkaja.id"] },
    { name: "Shopee", tokens: ["shopee"], domains: ["shopee.co.id", "shopee.com", "shopeepay.co.id"] },
    { name: "Tokopedia", tokens: ["tokopedia", "tokped"], domains: ["tokopedia.com"] },
    { name: "Lazada", tokens: ["lazada"], domains: ["lazada.co.id", "lazada.com"] },
    { name: "Blibli", tokens: ["blibli"], domains: ["blibli.com"] },
    { name: "Bukalapak", tokens: ["bukalapak"], domains: ["bukalapak.com"] },
    { name: "WhatsApp", tokens: ["whatsapp"], domains: ["whatsapp.com", "wa.me"] },
    { name: "Telegram", tokens: ["telegram"], domains: ["telegram.org", "t.me"] },
    { name: "Instagram", tokens: ["instagram"], domains: ["instagram.com"] },
    { name: "Facebook", tokens: ["facebook"], domains: ["facebook.com", "fb.com"] },
    { name: "Google", tokens: ["google", "gmail"], domains: ["google.com", "google.co.id", "gmail.com"] },
    { name: "Apple", tokens: ["apple", "icloud"], domains: ["apple.com", "icloud.com"] },
    { name: "Microsoft", tokens: ["microsoft", "outlook"], domains: ["microsoft.com", "outlook.com", "live.com"] },
    { name: "Netflix", tokens: ["netflix"], domains: ["netflix.com"] },
    { name: "PayPal", tokens: ["paypal"], domains: ["paypal.com"] },
    { name: "Amazon", tokens: ["amazon"], domains: ["amazon.com"] },
    { name: "TikTok", tokens: ["tiktok"], domains: ["tiktok.com"] },
    { name: "YouTube", tokens: ["youtube"], domains: ["youtube.com", "youtu.be"] },
    { name: "BPJS", tokens: ["bpjs"], domains: ["bpjs-kesehatan.go.id", "bpjs-ketenagakerjaan.go.id"], gov: true },
    { name: "Pajak (tax office)", tokens: ["pajak", "djponline"], domains: ["pajak.go.id"], gov: true },
    { name: "PLN", tokens: ["pln"], domains: ["pln.co.id"], gov: true },
    { name: "Pertamina", tokens: ["pertamina", "mypertamina"], domains: ["pertamina.com"], gov: true },
    { name: "Telkomsel", tokens: ["telkomsel"], domains: ["telkomsel.com"] },
    { name: "Indosat", tokens: ["indosat", "im3"], domains: ["indosatooredoo.com", "im3.id"] },
    { name: "Jenius", tokens: ["jenius"], domains: ["jenius.com"] },
    { name: "SeaBank", tokens: ["seabank"], domains: ["seabank.co.id"] },
    { name: "Kredivo", tokens: ["kredivo"], domains: ["kredivo.com"] },
    { name: "Akulaku", tokens: ["akulaku"], domains: ["akulaku.com"] },
  ];

  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd",
    "rb.gd", "s.id", "cutt.ly", "shorturl.at", "rebrand.ly", "tiny.cc",
    "bl.ink", "x.co", "qr.ae", "short.io", "t.ly", "lnkd.in", "buff.ly",
    "shorten.asia", "da.gd", "clck.ru", "u.to", "gg.gg", "snip.ly",
  ]);

  const SUSPICIOUS_TLDS = new Set([
    "xyz", "top", "click", "online", "site", "icu", "buzz", "monster",
    "rest", "cfd", "sbs", "zip", "mov", "loan", "win", "bid", "stream",
    "download", "racing", "accountant", "science", "party", "gq", "tk",
    "ml", "ga", "cf", "work", "live", "shop", "store", "vip", "fun",
    "quest", "bond", "skin", "hair", "beauty", "makeup", "autos",
  ]);

  // Words used to rush people into tapping. Indonesian first: that is
  // how these messages actually arrive.
  const SCAM_KEYWORDS = [
    "hadiah", "undian", "gratis", "klaim", "verifikasi", "blokir",
    "pemenang", "menang", "bonus", "cair", "bansos", "bantuan",
    "subsidi", "saldo-gratis", "pulsa-gratis", "giveaway", "prize",
    "winner", "claim-now", "free-gift", "suspended", "account-locked",
    "urgent-verify", "confirm-now",
  ];

  function finding(level, points, en, id) {
    return { level, points, en, id };
  }

  function verdictFor(score) {
    if (score >= 5) return "AVOID";
    if (score >= 2) return "CAUTION";
    return "SAFE";
  }

  // Registrable domain, good enough for our checks: last two labels,
  // or last three for known two-part suffixes like co.id / go.id.
  function registrableDomain(host) {
    const labels = host.split(".").filter(Boolean);
    if (labels.length <= 2) return host;
    const twoPart = ["co.id", "go.id", "ac.id", "or.id", "sch.id", "co.uk", "com.au", "co.jp"];
    const lastTwo = labels.slice(-2).join(".");
    if (twoPart.includes(lastTwo)) return labels.slice(-3).join(".");
    return lastTwo;
  }

  function isIpHost(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
    if (host.includes(":") || host.startsWith("[")) return true; // IPv6
    return false;
  }

  // 0->o, 1->l, 3->e, 4->a, 5->s, 7->t : sh0pee, g00gle, paypa1
  function deleet(s) {
    return s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
            .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t");
  }

  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    if (!m) return n;
    if (!n) return m;
    let prev = Array.from({ length: n + 1 }, (_, j) => j);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) {
        cur[j] = Math.min(
          prev[j] + 1,
          cur[j - 1] + 1,
          prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
        );
      }
      prev = cur;
    }
    return prev[n];
  }

  function analyzeUrl(raw) {
    const findings = [];
    let text = raw.trim();
    const hadScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
    if (!hadScheme) text = "https://" + text;

    let url;
    try {
      url = new URL(text);
    } catch (e) {
      return {
        kind: "url",
        input: raw.trim(),
        score: 3,
        verdict: "CAUTION",
        findings: [finding("warn", 3,
          "This does not look like a complete web address, so it cannot be checked properly. Do not tap it until you know where it goes.",
          "Ini tidak terlihat seperti alamat web yang lengkap, jadi tidak bisa dicek dengan benar. Jangan ketuk sebelum tahu tujuannya.")],
      };
    }

    const host = url.hostname.toLowerCase();
    const domain = registrableDomain(host);
    const labels = host.split(".").filter(Boolean);
    const subdomain = host.slice(0, Math.max(0, host.length - domain.length)).replace(/\.$/, "");
    const fullText = (host + url.pathname + url.search).toLowerCase();
    let score = 0;
    const add = (f) => { findings.push(f); score += f.points; };

    // --- Which brand, if any, does this address claim to be? ---
    let officialBrand = null;
    for (const brand of BRANDS) {
      if (brand.domains.some((d) => host === d || host.endsWith("." + d))) {
        officialBrand = brand;
        break;
      }
    }

    if (officialBrand) {
      add(finding("good", 0,
        `This is the real ${officialBrand.name} address (${domain}).`,
        `Ini alamat resmi ${officialBrand.name} (${domain}).`));
    }

    // Brand name used by somebody else's domain: bca-aman.xyz,
    // bca.login-aman.com, dana-klaim.top, sh0pee.co.id.evil.com ...
    if (!officialBrand) {
      const hostWords = host.split(/[.-]/).filter(Boolean);
      const deleetWords = hostWords.map(deleet);
      for (const brand of BRANDS) {
        for (const token of brand.tokens) {
          if (token.length < 3) continue;
          const exact = hostWords.some((w) => w === token) ||
            hostWords.some((w) => w.startsWith(token + "-") || w.endsWith("-" + token)) ||
            domain.split(".")[0].includes(token);
          const leet = !exact && deleetWords.some((w) => w === token || w.includes(token)) &&
            hostWords.some((w) => /\d/.test(w));
          const nearMiss = !exact && !leet && token.length >= 5 &&
            hostWords.some((w) => w.length >= 5 && levenshtein(w, token) === 1);
          if (exact || leet || nearMiss) {
            const where = subdomain && subdomain.split(/[.-]/).includes(token)
              ? `in front of the real address (${domain})`
              : `inside the address ${domain}`;
            add(finding("bad", 4,
              `It uses the name "${brand.name}" ${where}, but the real ${brand.name} site is ${brand.domains[0]}. Scammers do this so the link looks official at a glance.`,
              `Link ini memakai nama "${brand.name}" di alamat ${domain}, padahal situs resmi ${brand.name} adalah ${brand.domains[0]}. Penipu melakukan ini supaya link terlihat resmi sekilas.`));
            if (brand.gov && !domain.endsWith(".go.id")) {
              add(finding("bad", 2,
                `Real Indonesian government sites end in .go.id. This one ends in .${labels[labels.length - 1]}, so it is not a government site.`,
                `Situs resmi pemerintah Indonesia berakhiran .go.id. Link ini berakhiran .${labels[labels.length - 1]}, jadi ini bukan situs pemerintah.`));
            }
            break;
          }
        }
        if (findings.some((f) => f.level === "bad" && f.points === 4)) break;
      }
    }

    // --- Hiding tricks ---
    if (url.username || url.password) {
      add(finding("bad", 5,
        `There is an "@" in this link. Everything before the "@" is decoration; the browser actually goes to ${host}. This is a classic trick to fake a trusted name.`,
        `Ada tanda "@" di link ini. Semua tulisan sebelum "@" hanya hiasan; browser sebenarnya membuka ${host}. Ini trik klasik untuk memalsukan nama tepercaya.`));
    }

    if (isIpHost(host)) {
      add(finding("bad", 4,
        "The address is a raw number (an IP address) instead of a name. Real banks, shops and government offices do not send links like this.",
        "Alamatnya berupa angka mentah (alamat IP), bukan nama. Bank, toko, dan kantor pemerintah asli tidak mengirim link seperti ini."));
    }

    if (host.includes("xn--")) {
      add(finding("bad", 4,
        "The address contains hidden look-alike letters (punycode, shown as \"xn--\"). It is built to look like a trusted name while being a different site.",
        "Alamat ini mengandung huruf tiruan tersembunyi (punycode, terlihat sebagai \"xn--\"). Link ini dibuat mirip nama tepercaya padahal situsnya berbeda."));
    } else if (/[^\x00-\x7F]/.test(host)) {
      add(finding("bad", 4,
        "The address uses letters from another alphabet that look like normal letters. That is a known way to fake a trusted name.",
        "Alamat ini memakai huruf dari alfabet lain yang mirip huruf biasa. Itu cara yang dikenal untuk memalsukan nama tepercaya."));
    }

    if (SHORTENERS.has(domain) || SHORTENERS.has(host)) {
      add(finding("warn", 3,
        `This is a shortened link (${domain}). The real destination is hidden until you tap it, so nobody can tell from the link alone where it goes.`,
        `Ini link pendek (${domain}). Tujuan aslinya tersembunyi sampai link diketuk, jadi tidak ada yang bisa tahu tujuannya hanya dari link ini.`));
    }

    // --- Shape of the address ---
    if (url.protocol === "http:") {
      add(finding("warn", 2,
        "The link starts with http, not https, so anything you type on that page can be read by others on the network. Never enter a password or PIN there.",
        "Link ini diawali http, bukan https, jadi apa pun yang diketik di halaman itu bisa dibaca orang lain di jaringan. Jangan pernah masukkan kata sandi atau PIN di sana."));
    }

    const tld = labels[labels.length - 1];
    if (!officialBrand && SUSPICIOUS_TLDS.has(tld)) {
      add(finding("warn", 2,
        `The address ends in .${tld}. Endings like this are very cheap to register, so scam sites use them often. A real company usually uses .com, .co.id or .id.`,
        `Alamat ini berakhiran .${tld}. Akhiran seperti ini sangat murah didaftarkan, jadi sering dipakai situs penipuan. Perusahaan asli biasanya memakai .com, .co.id, atau .id.`));
    }

    if (labels.length >= 5) {
      add(finding("warn", 2,
        `The address has many parts stacked in front (${host}). Scammers stack words in front to bury the real address where people stop reading.`,
        `Alamat ini punya banyak bagian bertumpuk di depan (${host}). Penipu menumpuk kata di depan supaya alamat aslinya terkubur di bagian yang tidak dibaca orang.`));
    }

    const mainLabel = domain.split(".")[0];
    const hyphens = (mainLabel.match(/-/g) || []).length;
    if (hyphens >= 2 && !officialBrand && !host.includes("xn--")) {
      add(finding("warn", 1,
        "The name is stitched together with several dashes. Real companies rarely name their site like that; throwaway scam sites often do.",
        "Namanya disambung dengan beberapa tanda hubung. Perusahaan asli jarang menamai situsnya seperti itu; situs penipuan sekali pakai sering begitu."));
    }

    if (/\d{4,}/.test(mainLabel) && !officialBrand) {
      add(finding("warn", 1,
        "The name contains a long run of numbers, which is typical of addresses generated in bulk for scams.",
        "Namanya mengandung deretan angka panjang, ciri khas alamat yang dibuat massal untuk penipuan."));
    }

    if (url.port && !["80", "443"].includes(url.port)) {
      add(finding("warn", 2,
        `The link uses an unusual port (:${url.port}). Normal public websites almost never do this.`,
        `Link ini memakai port yang tidak biasa (:${url.port}). Situs publik normal hampir tidak pernah melakukan ini.`));
    }

    // --- Words that rush you ---
    const hitKeywords = SCAM_KEYWORDS.filter((k) => fullText.includes(k));
    if (hitKeywords.length && !officialBrand) {
      add(finding("warn", Math.min(3, hitKeywords.length + 1),
        `The link itself promises or threatens: "${hitKeywords.slice(0, 3).join('", "')}". Real prize, aid and account messages do not need you to claim through a strange link.`,
        `Link ini sendiri menjanjikan atau mengancam: "${hitKeywords.slice(0, 3).join('", "')}". Pesan hadiah, bantuan, dan akun yang asli tidak mengharuskan klaim lewat link aneh.`));
    }

    if (/\.(apk|exe|scr|msi|bat|jar)(\?|$)/i.test(url.pathname)) {
      add(finding("bad", 4,
        "This link downloads an app file directly. Installing apps from chat links is how phones get taken over in Indonesia. Only install from the Play Store or App Store.",
        "Link ini mengunduh file aplikasi langsung. Memasang aplikasi dari link chat adalah cara HP diambil alih di Indonesia. Pasang hanya dari Play Store atau App Store."));
    }

    const redirectParam = ["url", "redirect", "next", "target", "return"].some((p) => {
      const v = url.searchParams.get(p);
      return v && /^https?:\/\//i.test(v);
    });
    if (redirectParam) {
      add(finding("warn", 2,
        "The link quietly forwards you to another address hidden inside it. The site you see first is not where you end up.",
        "Link ini diam-diam meneruskan ke alamat lain yang tersembunyi di dalamnya. Situs pertama yang terlihat bukan tujuan akhirnya."));
    }

    const longRandom = url.pathname.split("/").some(
      (seg) => seg.length >= 24 && /[a-z]/i.test(seg) && /\d/.test(seg)
    );
    if (longRandom) {
      add(finding("warn", 1,
        "Part of the link is a long random-looking code. That alone is not proof of a scam, but combined with other signs it fits bulk-generated scam links.",
        "Sebagian link ini berupa kode panjang yang terlihat acak. Itu saja bukan bukti penipuan, tapi bersama tanda lain, ini cocok dengan link penipuan yang dibuat massal."));
    }

    if (text.length > 90) {
      add(finding("warn", 1,
        "The link is unusually long, which makes the real address hard to spot.",
        "Link ini luar biasa panjang, sehingga alamat aslinya sulit terlihat."));
    }

    if (findings.length === 0) {
      add(finding("good", 0,
        "Nothing in the shape of this address looks like a known scam pattern.",
        "Tidak ada bagian dari alamat ini yang terlihat seperti pola penipuan yang dikenal."));
    }
    if (url.protocol === "https:" && !isIpHost(host)) {
      findings.push(finding("good", 0,
        "It uses https, so the connection itself is encrypted. That says nothing about who runs the site, though.",
        "Link ini memakai https, jadi koneksinya terenkripsi. Tapi itu tidak membuktikan siapa pemilik situsnya."));
    }

    return { kind: "url", input: raw.trim(), host, domain, score, verdict: verdictFor(score), findings };
  }

  function analyzePhone(raw) {
    const findings = [];
    let score = 0;
    const add = (f) => { findings.push(f); score += f.points; };
    const cleaned = raw.trim().replace(/[\s().-]/g, "");

    if (/[a-zA-Z]/.test(cleaned)) {
      add(finding("warn", 3,
        "This contains letters, so it is not a normal phone number. Official numbers are digits only.",
        "Ini mengandung huruf, jadi bukan nomor telepon normal. Nomor resmi hanya terdiri dari angka."));
      return { kind: "phone", input: raw.trim(), score, verdict: verdictFor(score), findings };
    }

    let national = null; // 08xxxxxxxxx form
    let foreign = false;
    if (cleaned.startsWith("+62")) national = "0" + cleaned.slice(3);
    else if (cleaned.startsWith("62") && cleaned.length >= 11) national = "0" + cleaned.slice(2);
    else if (cleaned.startsWith("08")) national = cleaned;
    else if (cleaned.startsWith("8")) national = "0" + cleaned;
    else if (cleaned.startsWith("+")) foreign = true;

    if (foreign) {
      add(finding("warn", 3,
        "This is a foreign number, not an Indonesian one. Indonesian banks, e-wallets and government offices contact customers from Indonesian numbers or official short codes, not foreign mobiles.",
        "Ini nomor luar negeri, bukan nomor Indonesia. Bank, e-wallet, dan kantor pemerintah Indonesia menghubungi pelanggan dari nomor Indonesia atau kode pendek resmi, bukan nomor HP luar negeri."));
      findings.push(finding("warn", 0,
        "CheckFirst cannot look up who owns a number. This only checks the shape of the number itself.",
        "CheckFirst tidak bisa mencari tahu pemilik nomor. Ini hanya memeriksa bentuk nomornya."));
      return { kind: "phone", input: raw.trim(), score, verdict: verdictFor(score), findings };
    }

    if (!national) {
      add(finding("warn", 3,
        "This does not start like an Indonesian mobile number (+62 or 08), so it cannot be checked as one.",
        "Nomor ini tidak diawali seperti nomor HP Indonesia (+62 atau 08), jadi tidak bisa dicek sebagai nomor HP."));
      return { kind: "phone", input: raw.trim(), score, verdict: verdictFor(score), findings };
    }

    const digits = national.replace(/\D/g, "");
    if (digits.length < 10) {
      add(finding("bad", 5,
        `This number is too short (${digits.length} digits). A real Indonesian mobile number has 10 to 13 digits.`,
        `Nomor ini terlalu pendek (${digits.length} angka). Nomor HP Indonesia asli punya 10 sampai 13 angka.`));
    } else if (digits.length > 13) {
      add(finding("bad", 5,
        `This number is too long (${digits.length} digits). A real Indonesian mobile number has 10 to 13 digits.`,
        `Nomor ini terlalu panjang (${digits.length} angka). Nomor HP Indonesia asli punya 10 sampai 13 angka.`));
    } else {
      add(finding("good", 0,
        "The length matches a real Indonesian mobile number.",
        "Panjangnya cocok dengan nomor HP Indonesia asli."));
    }

    const prefix = digits.slice(0, 4);
    const mobilePrefixes = ["0811","0812","0813","0814","0815","0816","0817","0818","0819",
      "0821","0822","0823","0824","0828","0831","0832","0833","0838",
      "0851","0852","0853","0855","0856","0857","0858","0859",
      "0877","0878","0879","0881","0882","0883","0884","0885","0886","0887","0888","0889",
      "0895","0896","0897","0898","0899"];
    if (digits.length >= 10 && digits.length <= 13) {
      if (mobilePrefixes.includes(prefix)) {
        add(finding("good", 0,
          `The prefix ${prefix} is a known Indonesian mobile prefix.`,
          `Awalan ${prefix} adalah awalan nomor HP Indonesia yang dikenal.`));
      } else {
        add(finding("warn", 2,
          `The prefix ${prefix} is not a known Indonesian mobile prefix. That does not prove anything by itself, but it is unusual.`,
          `Awalan ${prefix} bukan awalan nomor HP Indonesia yang dikenal. Itu saja tidak membuktikan apa-apa, tapi ini tidak biasa.`));
      }
    }

    const counting = ["0123456", "1234567", "2345678", "3456789", "9876543", "8765432", "7654321"]
      .some((run) => digits.includes(run));
    if (/(\d)\1{5,}/.test(digits) || counting) {
      add(finding("warn", 2,
        "The number contains a long repeated or counting pattern. Real assigned numbers rarely look like that; typed-up fake numbers often do.",
        "Nomor ini mengandung pola berulang atau berurutan yang panjang. Nomor asli jarang terlihat seperti itu; nomor karangan sering begitu."));
    }

    if (digits.startsWith("0800") || digits.startsWith("0809")) {
      add(finding("warn", 2,
        "Numbers starting 0800/0809 are special service numbers, not a person's mobile. Check who you are really talking to before sharing anything.",
        "Nomor berawalan 0800/0809 adalah nomor layanan khusus, bukan HP pribadi. Periksa dulu siapa yang sebenarnya menghubungi sebelum membagikan apa pun."));
    }

    findings.push(finding("warn", 0,
      "A normal-looking number does not prove who is behind it. Anyone can buy a prepaid SIM. Never share an OTP, PIN or password with a caller or chatter, even if the number looks fine.",
      "Nomor yang terlihat normal tidak membuktikan siapa pemiliknya. Siapa pun bisa membeli kartu prabayar. Jangan pernah bagikan OTP, PIN, atau kata sandi kepada penelepon atau pengirim chat, meski nomornya terlihat baik-baik saja."));

    return { kind: "phone", input: raw.trim(), score, verdict: verdictFor(score), findings };
  }

  function analyze(raw) {
    const text = String(raw || "").trim();
    if (!text) {
      return {
        kind: "empty", input: text, score: 0, verdict: "CAUTION",
        findings: [finding("warn", 0,
          "Paste a link or a phone number first.",
          "Tempel link atau nomor telepon dulu.")],
      };
    }
    // Phone if it is only digits and phone punctuation, no dots-as-domain.
    const digitCount = (text.match(/\d/g) || []).length;
    const phoneLike = /^\+?[\d\s().-]+$/.test(text) &&
      (digitCount >= 5 || /^(\+62|08)/.test(text.replace(/[\s().-]/g, "")));
    return phoneLike ? analyzePhone(text) : analyzeUrl(text);
  }

  const NEXT_STEP = {
    SAFE: {
      en: "No warning signs found. Still, open banking and e-wallet apps directly instead of through chat links.",
      id: "Tidak ditemukan tanda bahaya. Tetap buka aplikasi bank dan e-wallet langsung, bukan lewat link chat.",
    },
    CAUTION: {
      en: "Do not log in or pay through this. Open the official app or type the real address yourself, and ask the sender through a number you already trust.",
      id: "Jangan masuk atau membayar lewat ini. Buka aplikasi resmi atau ketik alamat aslinya sendiri, dan tanya pengirim lewat nomor yang sudah dipercaya.",
    },
    AVOID: {
      en: "Do not tap, log in, pay, or install anything from this. Delete the message. If it claims to be your bank or e-wallet, contact them through the number on your card or inside the official app.",
      id: "Jangan ketuk, masuk, membayar, atau memasang apa pun dari ini. Hapus pesannya. Jika mengaku dari bank atau e-wallet, hubungi lewat nomor di kartu atau di dalam aplikasi resmi.",
    },
  };

  return { analyze, analyzeUrl, analyzePhone, NEXT_STEP, BRANDS, SHORTENERS };
});
