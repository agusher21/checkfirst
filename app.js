(function () {
  "use strict";

  const STRINGS = {
    en: {
      tagline: "Got a strange link or number in a chat? Check it before you tap.",
      label: "Paste the link or phone number",
      check: "Check",
      examples: "Try an example:",
      exSafe: "A real bank site",
      exFake: "A fake bank look-alike",
      exShort: "A shortened link",
      exPhone: "A phone number",
      nextTitle: "What to do next",
      howTitle: "How it works",
      howBody: "CheckFirst reads the shape of the address itself: fake brand names, hidden destinations, look-alike letters, download tricks, and words used to rush you. It runs entirely on this page. Nothing you paste is sent anywhere.",
      fine: "It cannot see inside a shortened link or look up who owns a phone number. A SAFE result means no warning signs were found, not a guarantee.",
      checked: "Checked: ",
      verdict: { SAFE: "SAFE", CAUTION: "CAUTION", AVOID: "AVOID" },
    },
    id: {
      tagline: "Dapat link atau nomor aneh di chat? Cek dulu sebelum diketuk.",
      label: "Tempel link atau nomor teleponnya",
      check: "Cek",
      examples: "Coba contoh:",
      exSafe: "Situs bank asli",
      exFake: "Tiruan bank palsu",
      exShort: "Link pendek",
      exPhone: "Nomor telepon",
      nextTitle: "Langkah berikutnya",
      howTitle: "Cara kerjanya",
      howBody: "CheckFirst membaca bentuk alamatnya sendiri: nama merek palsu, tujuan tersembunyi, huruf tiruan, trik unduhan, dan kata-kata untuk membuat panik. Semuanya berjalan di halaman ini. Apa pun yang ditempel tidak dikirim ke mana pun.",
      fine: "CheckFirst tidak bisa melihat isi link pendek atau mencari pemilik nomor telepon. Hasil AMAN berarti tidak ditemukan tanda bahaya, bukan jaminan.",
      checked: "Dicek: ",
      verdict: { SAFE: "AMAN", CAUTION: "HATI-HATI", AVOID: "HINDARI" },
    },
  };

  let lang = "en";
  let lastResult = null;

  const input = document.getElementById("input");
  const result = document.getElementById("result");
  const badge = document.getElementById("badge");
  const badgeIcon = document.getElementById("badgeIcon");
  const badgeText = document.getElementById("badgeText");
  const checkedWhat = document.getElementById("checkedWhat");
  const reasons = document.getElementById("reasons");
  const nextStep = document.getElementById("nextStep");
  const langToggle = document.getElementById("langToggle");

  const ICONS = { SAFE: "✓", CAUTION: "!", AVOID: "✕" };
  const MARKS = { good: "✓", warn: "!", bad: "✕" };

  function render() {
    if (!lastResult) return;
    const t = STRINGS[lang];
    badge.className = "badge " + lastResult.verdict.toLowerCase();
    badgeIcon.textContent = ICONS[lastResult.verdict];
    badgeText.textContent = t.verdict[lastResult.verdict];
    checkedWhat.textContent = t.checked + lastResult.input;
    reasons.innerHTML = "";
    // Worst findings first, good news last.
    const order = { bad: 0, warn: 1, good: 2 };
    const sorted = [...lastResult.findings].sort((a, b) => order[a.level] - order[b.level]);
    for (const f of sorted) {
      const li = document.createElement("li");
      li.className = f.level;
      const mark = document.createElement("span");
      mark.className = "mark";
      mark.textContent = MARKS[f.level];
      const text = document.createElement("span");
      text.textContent = f[lang];
      li.append(mark, text);
      reasons.appendChild(li);
    }
    nextStep.textContent = window.CheckFirst.NEXT_STEP[lastResult.verdict][lang];
    result.hidden = false;
  }

  function run() {
    lastResult = window.CheckFirst.analyze(input.value);
    render();
  }

  document.getElementById("checkBtn").addEventListener("click", run);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });

  document.querySelectorAll("[data-example]").forEach((chip) => {
    chip.addEventListener("click", () => {
      input.value = chip.getAttribute("data-example");
      run();
      result.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  });

  langToggle.addEventListener("click", () => {
    lang = lang === "en" ? "id" : "en";
    langToggle.textContent = lang === "en" ? "ID" : "EN";
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = STRINGS[lang][el.getAttribute("data-i18n")];
    });
    render();
  });

  // Deep link support: ?q=<link or number> runs the check on load.
  const q = new URLSearchParams(location.search).get("q");
  if (q) {
    input.value = q;
    run();
  }
})();
