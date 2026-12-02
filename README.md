# KEYORA — Password Manager

A bright, clean, minimalist, premium password manager. White background with purple, blue, mint and lavender accents, rounded cards, soft shadows and subtle gradients — inspired by Apple, Linear and modern fintech apps.

This repository is the **standalone static version** of KEYORA. The live Muse version is a full-stack app with a server-side vault; this repo runs entirely in the browser with no backend and no build step.

## Run it

Open `index.html` directly in a browser, or serve it statically:

```bash
# any static server works, for example:
python3 -m http.server 8000
# then open http://localhost:8000
```

No install, no build, no account. Your data stays in your browser.

## Features

- **Dashboard** — greeting, total / strong / weak / reused counts, security-score circular progress, recently added accounts, security recommendations.
- **Password Vault** — add website, username, password and notes; search and category filters; show/hide password, copy, edit, delete and favourite.
- **Password Generator** — adjustable length (8–64), uppercase / lowercase / numbers / symbols toggles, copy and regenerate, strength meter and recent-password history (session only).
- **Security Center** — weak-password detection, reused-password detection, security score and one-tap fixes.
- **Secure Notes** — add, edit and delete encrypted notes.
- **Credit Cards** — masked gradient cards, copy number, add / edit / delete.
- **Identity** — personal details for filling forms.
- **Favorites** — starred logins and pinned notes.
- **Settings** — profile, auto-lock timer, clipboard auto-clear, weak-password warnings, change master password, download an encrypted backup, erase the vault.

All pages are functional. Navigation is in the sidebar; the layout is fully responsive on desktop and mobile.

## Security model

- **Master password:** on first run you create a master password. There is no recovery — if you forget it, the vault cannot be opened.
- **Key derivation:** PBKDF2 with SHA-256, 210,000 iterations, random 16-byte salt (WebCrypto).
- **Encryption:** AES-256-GCM in the browser. The whole vault JSON is encrypted before it is written to `localStorage`. The server (there is none in this static version) and the stored data only ever see ciphertext.
- **Verifier:** an encrypted `KEYORA-VERIFIER` string is stored alongside the vault so a wrong master password is detected on unlock.
- **Auto-lock:** the vault locks after your chosen idle time (default 5 minutes), and there is a Lock button in the sidebar. The key lives only in memory and is cleared on lock.
- **Clipboard:** copied passwords can be auto-cleared after 30 seconds (on by default).

### Demo data — please read

On first setup KEYORA seeds **fictional demo data only**: 10 demo logins (including 1 deliberately weak password and 2 logins sharing a password, so the Security Center has findings to show), 3 sample notes, 2 sample cards and a sample identity. These are **not real passwords or real card numbers** — they are clearly labelled demo values in the code (`Demo-…`, `sunshine123`, test card numbers). They exist in memory at first setup and are encrypted with your master password before they are stored in `localStorage`. Replace or delete them with your own entries, and never put a real password in source code.

## Tech

- Vanilla HTML / CSS / JavaScript — no framework, no build step.
- Fonts: Plus Jakarta Sans / Inter via Google Fonts.
- Icons: Lucide via CDN, with pastel backgrounds.
- Storage: `localStorage` (encrypted vault blob only) + session-only generator history.

## Files

- `index.html` — app shell, sidebar, all pages and modals.
- `css/style.css` — all styling.
- `js/app.js` — vault crypto, state, rendering and all interactions.
- `README.md` — this file.
- `.gitignore` — standard ignores.

## License

MIT — use it, fork it, make it yours.
