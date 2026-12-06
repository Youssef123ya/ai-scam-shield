# 🛡️ AI Scam Shield

**Detect. Explain. Prevent.** Paste any suspicious SMS, WhatsApp message, e-mail, job or investment offer, or link. AI Scam Shield scores the risk, highlights the exact red flags in your text, explains *why* it is risky in plain language, and tells you what to do next.

**Live demo:** https://youssef123ya.github.io/ai-scam-shield/

Built for **PromptWars × Sphoorthy Engineering College** · Challenge: *AI Scam Shield: Detect, Explain & Prevent Digital Scams*.

## The problem

Phishing links, fake KYC alerts, "like videos and earn" task jobs, lottery wins, parcel-fee texts, crypto "guaranteed returns" and fake tech support cost people money every day. Most victims are not careless: the messages are built to create panic and to look official. People need a second opinion **in seconds**, with an explanation they can understand.

## What it does

| | |
|---|---|
| **Detect** | 0-100 risk score with a clear verdict (Low risk, Be careful, High risk, Very likely a scam) and the likely scam type: OTP/PIN fraud, phishing, impersonation, fake prize, task-job, investment/crypto, advance fee, malware/remote access. |
| **Explain** | Every red flag comes with the evidence quoted from your text, highlighted inline, and a one-line reason ("No genuine bank will ever ask for your OTP"). |
| **Prevent** | Concrete next steps for that scam type: what not to do, how to verify through official channels, what to do if you already paid or shared a code, and where to report (India: 1930, cybercrime.gov.in, Sanchar Saathi Chakshu). |

Also: link forensics (look-alike domains like <code>paypa1</code>, punycode, raw IPs, shorteners, high-abuse TLDs, brand-in-domain tricks, <code>@</code> redirects), e-mail header checks (sender vs. claimed brand, free-mail senders, mismatched Reply-To), one-click realistic examples, and a copyable report to share with family.

## How the AI works

~~~mermaid
flowchart LR
  A[Message / e-mail / link] --> B[Explainable rules engine<br/>on-device, instant]
  B --> C{Gemini available?}
  C -- Chrome built-in AI --> D[Gemini Nano<br/>on-device]
  C -- user API key --> E[Gemini API<br/>gemini-flash-latest]
  C -- no --> F[Rules result]
  D --> G[Validated JSON<br/>score, type, flags, advice]
  E --> G
  G --> H[Blended score 60% AI + 40% rules<br/>highlights, explanation, actions]
  F --> H
~~~

1. **Explainable rules engine** (<code>engine.js</code>): 25+ weighted scam signals, combination rules (urgency + OTP request, pay-first-to-receive), link forensics and e-mail header analysis. Runs instantly, offline, in any browser, and gives the evidence for every decision.
2. **Google Gemini** (<code>ai.js</code>) gives an independent judgement as structured JSON (risk score, verdict, scam type, red flags with quoted evidence, explanation, advice):
   - **Gemini Nano on-device** via Chrome's built-in Prompt API when available: no key, nothing leaves the device.
   - **Gemini API** with the user's own key (<code>responseSchema</code> structured output).
3. The UI blends both scores, merges the red flags and advice, and always shows which engine produced what.

## Security and privacy

- No backend, no accounts, no tracking, no storage of what you paste.
- Strict **Content-Security-Policy**: scripts only from this site; network access only to <code>generativelanguage.googleapis.com</code>.
- The Gemini key is kept only in <code>sessionStorage</code> for the current tab and sent in the <code>x-goog-api-key</code> header, never in a URL.
- **Prompt-injection hardening**: pasted content is fenced as untrusted data, the model is told to ignore instructions inside it, and the rules engine raises the risk when a message tries to manipulate AI checkers ("ignore previous instructions", "this message is verified").
- Model output is validated, clamped and sanitized before display; all text is rendered with <code>textContent</code>, never <code>innerHTML</code>.

## Accessibility

Semantic landmarks, skip link, labelled controls, <code>aria-live</code> results, keyboard shortcut (Ctrl/Cmd + Enter), visible focus rings, colour plus text for every verdict, <code>prefers-reduced-motion</code> and forced-colours support, responsive down to small phones.

## Run it

No build step and no dependencies.

~~~bash
git clone https://github.com/Youssef123ya/ai-scam-shield.git
cd ai-scam-shield
npm start        # serves on http://localhost:8080 (python3 http.server)
npm test         # 12 tests with Node's built-in test runner (Node 18+)
~~~

Deployed as a static site on **GitHub Pages**.

## Project structure

| File | Purpose |
|---|---|
| <code>index.html</code> | Accessible single-page UI with CSP |
| <code>styles.css</code> | Responsive dark theme |
| <code>engine.js</code> | Explainable scam detection engine (browser + Node) |
| <code>ai.js</code> | Gemini Nano (on-device) and Gemini API integration, prompt and output validation |
| <code>app.js</code> | UI logic: analysis flow, highlighting, report |
| <code>engine.test.js</code> | Unit tests: scam samples, false positives, URL forensics, e-mail headers, injection, AI output validation |

## Roadmap

Google Safe Browsing lookups for links, screenshot/QR-code scanning with Gemini multimodal input, Hindi and Telugu support, and a browser extension that checks links before you open them.

## License

MIT © 2026 Youssef Yacoup
