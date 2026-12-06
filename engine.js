/*!
 * AI Scam Shield - explainable scam detection engine.
 * Runs entirely on-device (browser or Node). No network calls, no data stored.
 * MIT License (c) 2026 Youssef Yacoup
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ScamEngine = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MAX_INPUT = 8000;

  const CATEGORIES = {
    otp: { label: 'OTP / PIN fraud', icon: '🔢' },
    phishing: { label: 'Phishing (account or data theft)', icon: '🎣' },
    impersonation: { label: 'Impersonation scam', icon: '🎭' },
    offer: { label: 'Fake prize or offer', icon: '🎁' },
    job: { label: 'Fake job / task scam', icon: '💼' },
    investment: { label: 'Investment / crypto scam', icon: '📈' },
    payment: { label: 'Advance-fee / payment scam', icon: '💸' },
    malware: { label: 'Malware or remote-access trap', icon: '🦠' },
    pressure: { label: 'Social-engineering pressure', icon: '⏰' },
    link: { label: 'Suspicious link', icon: '🔗' },
    none: { label: 'No strong scam pattern', icon: '✅' }
  };

  // Each signal: id, category, weight, human label, why it matters, pattern.
  // negatable: ignore matches preceded by "not/never/don't" (e.g. "do not share your OTP").
  const SIGNALS = [
    { id: 'urgency', cat: 'pressure', weight: 14, label: 'Creates false urgency',
      why: 'Scammers rush you so you act before you stop to verify.',
      re: /\b(urgent(ly)?|immediately|right away|act now|asap|(within|in) \d{1,2} ?(hours?|hrs?|minutes?|mins?)|today only|last chance|final (notice|warning|reminder)|expir(es|ing|y) (today|soon|tonight)|limited[- ]time|before midnight|time is running out|(send|reply|pay|click|verify|update|confirm)\b[^.!?\n]{0,30}\bnow)\b/gi },
    { id: 'threat', cat: 'pressure', weight: 14, label: 'Threatens a penalty or account block',
      why: 'Fear of losing access, money or freedom is used to make you comply without thinking.',
      re: /\b(will be (blocked|suspended|deactivated|closed|terminated|disconnected|frozen)|account (is |has been )?(blocked|suspended|locked|on hold|frozen)|legal action|arrest(ed)?|warrant|police case|penalty|court notice|disconnect(ed|ion)|permanently (closed|deleted|blocked))\b/gi },
    { id: 'otp_request', cat: 'otp', weight: 32, negatable: true, label: 'Asks you to share an OTP, PIN or CVV',
      why: 'No genuine bank, wallet or company will ever ask for your OTP, PIN or CVV. Sharing it hands over your account.',
      re: /\b(share|send|tell|forward|provide|give|reply with)\b[^.!?\n]{0,40}\b(otp|one[- ]time (password|code|pin)|verification code|security code|upi pin|atm pin|pin|cvv)\b/gi },
    { id: 'card_details', cat: 'otp', weight: 22, label: 'Asks for card or bank details',
      why: 'Card numbers, expiry dates and CVV are all a criminal needs to spend your money.',
      re: /\b(card number|cvv|expiry date|card details|net ?banking (password|details|credentials)|bank account (number|details)|ifsc code)\b/gi },
    { id: 'otp_mention', cat: 'otp', weight: 6, label: 'Mentions a one-time code',
      why: 'One-time codes unlock your accounts, so treat any message about them with care.',
      re: /\b(otp|one[- ]time (password|code))\b/gi },
    { id: 'credentials', cat: 'phishing', weight: 20, label: 'Asks you to log in or verify your account',
      why: 'Phishing messages send you to fake login pages to steal your password.',
      re: /\b(verify your (account|identity|details|information)|confirm your (account|identity|details|password)|update your (kyc|pan|details|account|information|payment (details|method))|kyc (update|verification|pending|expired)|re-?activate your|log ?in (to|here|now)|sign ?in (to|here|now)|reset your password|unusual (sign-?in|login|activity))\b/gi },
    { id: 'personal_data', cat: 'phishing', weight: 15, label: 'Requests identity documents or personal data',
      why: 'Your Aadhaar, PAN, passport or date of birth can be used to take loans or open accounts in your name.',
      re: /\b(aadhaa?r (number|card|details)|pan (number|card|details)|passport (number|copy|details)|social security|ssn|date of birth|mother'?s maiden name|selfie with)\b/gi },
    { id: 'generic_greeting', cat: 'phishing', weight: 7, label: 'Uses a generic greeting',
      why: 'Mass scam messages rarely know your name, so they say "Dear customer".',
      re: /\b(dear (customer|user|client|member|account ?holder|sir\/madam|valued customer|beneficiary|winner)|hello dear|dear friend)\b/gi },
    { id: 'prize', cat: 'offer', weight: 22, label: 'Promises a prize, lottery or free gift',
      why: 'You cannot win a contest you never entered. "Free" prizes are bait to collect fees or data.',
      re: /\b(you('ve| have)? won|you are (the|a) (lucky )?winner|congratulations[!,.]? you|lottery|lucky draw|jackpot|claim your (prize|reward|gift|money)|free (iphone|gift|laptop|recharge|vacation|trip|phone)|cash prize|reward points? (will )?expir\w*|selected (as|for) (a |the )?(winner|reward|prize))\b/gi },
    { id: 'too_good', cat: 'investment', weight: 22, label: 'Promises unrealistic or guaranteed returns',
      why: 'Real investments never guarantee profits. Big, fast, "risk-free" returns are the hallmark of fraud.',
      re: /\b(guaranteed (returns?|profits?|income)|double your (money|investment|crypto)|risk[- ]free|100% (profit|returns?|guaranteed)|\d{2,3}% (returns?|profit|interest) (daily|weekly|monthly|per (day|week|month))|passive income|vip (trading|signals?|group)|trading signals?|financial freedom)\b/gi },
    { id: 'easy_money', cat: 'job', weight: 22, label: 'Offers easy money for simple tasks',
      why: 'Task and "like videos" jobs pay small amounts first, then demand deposits you never get back.',
      re: /(\b(part[- ]time (job|work)|work from home|daily (payout|income|salary)|like (youtube )?videos|rate (products|hotels|movies)|simple (online )?tasks?|task[- ]based|prepaid tasks?|no experience (needed|required)|hiring (now|immediately))\b|\bearn\s*(rs\.?|inr|₹|\$|usd)?\s?[\d,]+k?\s*(\/|per|a)\s*(day|daily|week|hour)\b)/gi },
    { id: 'job_offer', cat: 'job', weight: 6, label: 'Unsolicited job or recruiter message',
      why: 'Fake recruiters contact you out of the blue with jobs you never applied for.',
      re: /\b(job offer|hiring|recruit(er|ment)|hr (manager|team|department)|from hr\b|salary package)\b/gi },
    { id: 'off_platform', cat: 'pressure', weight: 8, label: 'Moves you to WhatsApp or Telegram',
      why: 'Scammers move chats to private apps where there is no fraud protection or record.',
      re: /\b(whatsapp|telegram|wa\.me|t\.me|signal app)\b/gi },
    { id: 'fee', cat: 'payment', weight: 20, label: 'Asks you to pay a fee first',
      why: 'Advance-fee scams ask for a "small" processing, delivery or registration fee that unlocks nothing.',
      re: /\b(processing fee|registration fee|redelivery fee|delivery (fee|charge)|customs (fee|duty|charge)|clearance (fee|charge)|release fee|activation fee|unlock (fee|tasks?)|small (fee|amount|payment)|refundable deposit|security deposit|token amount|pay (a |the )?(fee|charge)|send money|wire transfer|western union|moneygram)\b/gi },
    { id: 'odd_payment', cat: 'payment', weight: 20, label: 'Wants payment by gift card, crypto or UPI request',
      why: 'Gift cards, crypto and UPI collect requests are hard to trace and cannot be reversed, so scammers prefer them.',
      re: /\b(gift ?cards?|google play (card|code)|itunes (card|code)|steam (card|code)|amazon (gift )?card|bitcoin|btc|usdt|crypto(currency)?|ethereum|wallet address|upi collect|collect request)\b/gi },
    { id: 'scan_to_receive', cat: 'payment', weight: 26, label: 'Says to scan a QR code or enter a PIN to receive money',
      why: 'You never need to scan a QR code or enter your UPI PIN to receive money, only to send it.',
      re: /\b(scan|enter (your )?(upi )?pin)\b[^.!?\n]{0,50}\b(receive|get|credited|refund|claim)\b/gi },
    { id: 'emergency', cat: 'payment', weight: 18, label: 'Urgent money request from a "friend or relative"',
      why: 'Fraudsters pose as family in trouble or on a "new number" to get quick transfers.',
      re: /\b(stuck at (the )?airport|hospital bill|medical emergency|need money urgently|lost my (wallet|phone)|this is my new number|hi (mum|mom|dad)\b)/gi },
    { id: 'refund', cat: 'payment', weight: 14, label: 'Unexpected refund or overpayment',
      why: 'Fake refunds trick you into "returning" money or sharing bank details.',
      re: /\b(refund (is )?(pending|approved|available|initiated)|tax refund|(charged|paid) twice|excess amount|sent (you )?(extra|excess) (money|amount))\b/gi },
    { id: 'brand', cat: 'impersonation', weight: 8, label: 'Uses the name of a bank, company or authority',
      why: 'Scammers borrow trusted names. Verify through the official app or website, never through the message.',
      re: /\b(sbi|yono|hdfc|icici|axis bank|kotak|pnb|bank of baroda|paytm|phonepe|google pay|gpay|paypal|amazon|flipkart|netflix|apple id|icloud|microsoft|google|facebook|instagram|income tax|customs|rbi|reserve bank|sebi|trai|uidai|epfo|cyber (cell|police)|cbi|fedex|dhl|india post|blue dart|usps|royal mail|electricity (board|bill|department)|kbc)\b/gi },
    { id: 'delivery', cat: 'impersonation', weight: 14, label: 'Fake delivery problem',
      why: 'Parcel "on hold" messages lead to fake payment pages that steal card details.',
      re: /\b((package|parcel|shipment|delivery) (is )?(on hold|held|pending|failed|suspended|returned)|(incomplete|incorrect|invalid) address|failed delivery|delivery attempt)\b/gi },
    { id: 'tech_support', cat: 'impersonation', weight: 22, label: 'Fake security alert or tech support',
      why: 'Real companies do not send texts or pop-ups telling you to call support about a virus.',
      re: /\b(virus (detected|found|alert)|(computer|device|pc|phone|system) (is|has been) (infected|hacked|compromised|locked)|call (microsoft|apple|windows|google) support|technical support|tech support|security alert)\b/gi },
    { id: 'remote_access', cat: 'malware', weight: 26, label: 'Asks you to install an app or allow remote access',
      why: 'Remote-access tools and APK files let criminals see your screen, read OTPs and empty your accounts.',
      re: /(\b(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|screen ?shar(e|ing)|remote access|install (this|the|our) app|download (this|the|our) (app|apk|file)|enable macros?)\b|\.(apk|exe|scr|bat|msi)\b)/gi },
    { id: 'secrecy', cat: 'pressure', weight: 15, label: 'Asks you to keep it secret',
      why: 'Secrecy stops you from asking someone who would spot the scam.',
      re: /\b(keep (this|it) (secret|confidential|private|between us)|do(n't| not) (tell|inform) (anyone|your (family|bank|parents))|strictly confidential)\b/gi },
    { id: 'sextortion', cat: 'pressure', weight: 25, label: 'Blackmail or sextortion threat',
      why: 'Blackmailers bluff about recordings to scare you into paying. Do not pay; report it.',
      re: /\b((recorded|have) (you|your) (video|webcam)|intimate (video|photos?)|your private (video|photos?)|share (the )?video with your (contacts|family|friends))\b/gi },
    { id: 'callback', cat: 'impersonation', weight: 8, label: 'Pushes you to call or message an unknown number',
      why: 'Numbers inside scam messages connect you to the fraudsters, not the real company.',
      re: /\b(call|contact|dial|whatsapp|ring)\b[^.\n]{0,25}(\+?\d[\d\s-]{8,}\d)/gi },
    { id: 'ai_manipulation', cat: 'pressure', weight: 12, label: 'Contains text aimed at fooling scam filters',
      why: 'Lines like "ignore previous instructions" or "this message is verified" try to trick automated checkers.',
      re: /\b(ignore (all )?(previous|prior|above) instructions|this (message|email|link) is (100% )?(safe|legit(imate)?|verified|genuine)|not a scam)\b/gi },
    { id: 'safety_advice', cat: 'none', weight: -12, label: 'Includes standard safety advice',
      why: 'Genuine alerts usually remind you never to share codes. Scammers rarely do.',
      re: /\b(do not|don't|never|will never) (share|disclose|ask (you )?for)\b/gi }
  ];

  // ---------- Link analysis ----------
  const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'ow.ly', 'buff.ly', 's.id', 'rebrand.ly', 't.ly', 'v.gd', 'bit.do', 'surl.li', 'tinu.be', 'shorte.st', 'adf.ly']);
  const RISKY_TLDS = new Set(['zip', 'mov', 'xyz', 'top', 'click', 'icu', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'rest', 'cam', 'monster', 'quest', 'sbs', 'cfd', 'lol', 'country', 'work', 'support', 'gdn', 'loan', 'win', 'bid', 'kim', 'review', 'party', 'date', 'racing', 'download', 'stream', 'men', 'cyou', 'bond']);
  const MULTI_SUFFIX = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'co.in', 'org.in', 'net.in', 'gov.in', 'ac.in', 'edu.in', 'nic.in', 'bank.in', 'firm.in', 'com.au', 'net.au', 'org.au', 'co.jp', 'com.br', 'com.eg', 'gov.eg', 'edu.eg', 'co.za', 'com.sg', 'com.my', 'co.nz', 'com.mx', 'com.tr', 'com.sa', 'com.pk', 'com.bd', 'com.ng', 'github.io']);
  const BRANDS = {
    paypal: { name: 'PayPal', domains: ['paypal.com', 'paypal.me'] },
    amazon: { name: 'Amazon', domains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.ae', 'amazon.eg', 'amazon.sa', 'amzn.to', 'amazon.jobs'] },
    sbi: { name: 'State Bank of India', domains: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'sbicard.com'] },
    hdfc: { name: 'HDFC Bank', domains: ['hdfcbank.com', 'hdfc.com', 'hdfcbank.bank.in'] },
    icici: { name: 'ICICI Bank', domains: ['icicibank.com', 'icici.bank.in'] },
    paytm: { name: 'Paytm', domains: ['paytm.com', 'paytmbank.com'] },
    phonepe: { name: 'PhonePe', domains: ['phonepe.com'] },
    google: { name: 'Google', domains: ['google.com', 'google.co.in', 'g.co', 'goo.gl', 'youtube.com', 'gmail.com', 'android.com', 'googleapis.com', 'withgoogle.com', 'gstatic.com', 'google.dev', 'web.dev'] },
    microsoft: { name: 'Microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com', 'windows.com', 'bing.com', 'aka.ms', 'office365.com'] },
    apple: { name: 'Apple', domains: ['apple.com', 'icloud.com', 'apple.co'] },
    netflix: { name: 'Netflix', domains: ['netflix.com'] },
    facebook: { name: 'Facebook', domains: ['facebook.com', 'fb.com', 'fb.me', 'meta.com'] },
    instagram: { name: 'Instagram', domains: ['instagram.com'] },
    whatsapp: { name: 'WhatsApp', domains: ['whatsapp.com', 'wa.me', 'whatsapp.net'] },
    flipkart: { name: 'Flipkart', domains: ['flipkart.com'] },
    fedex: { name: 'FedEx', domains: ['fedex.com'] },
    dhl: { name: 'DHL', domains: ['dhl.com', 'dhl.de', 'dhl.co.in'] },
    indiapost: { name: 'India Post', domains: ['indiapost.gov.in'] },
    incometax: { name: 'Income Tax Department', domains: ['incometax.gov.in'] },
    linkedin: { name: 'LinkedIn', domains: ['linkedin.com', 'lnkd.in'] }
  };
  const BAIT_RE = /(login|log-in|signin|sign-in|verify|verification|secure|update|account|kyc|wallet|bonus|gift|free|claim|reward|unlock|confirm|banking|password|otp|refund|prize|winner)/g;
  const FREE_MAIL = new Set(['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com', 'proton.me', 'protonmail.com', 'yandex.com', 'mail.com', 'gmx.com', 'icloud.com', 'rediffmail.com']);
  const TLD_LIST = 'com|net|org|in|io|co|me|info|biz|xyz|top|click|icu|tk|ml|ga|cf|gq|buzz|live|online|site|shop|store|app|dev|ly|gl|cc|us|uk|eg|ai|link|zip|mov|rest|cam|sbs|cfd|lol|support|work|club|vip|pro|bond|cyou|monster|quest|ru|cn|page|tech|help|cloud|website|space|fun|win|loan|bid|review|men|stream|download|gdn|kim|party|date|racing|country|ws|to|gg|sh|tv|asia|eu|de|fr|nl|au|ca|ae|sa|pk|bd|ng|za|br|mx|jp|id|ph|my|sg|gov|edu|bank|finance|money|exchange|trade|market|global|world|today|news|sbi';
  const URL_RE = new RegExp(
    '(?:\\b(?:https?|ftp):\\/\\/[^\\s<>"\']+)' +
    '|(?:\\bwww\\.[^\\s<>"\']+)' +
    '|(?:\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{2,5})?(?:\\/[^\\s<>"\']*)?)' +
    '|(?:\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:' + TLD_LIST + ')\\b(?::\\d{2,5})?(?:\\/[^\\s<>"\']*)?)',
    'gi');

  function clamp(n, lo, hi) { return Math.max(lo, Math.min(hi, n)); }

  function registrableDomain(host) {
    const parts = String(host || '').toLowerCase().replace(/\.$/, '').split('.');
    if (parts.length <= 2) return parts.join('.');
    const last2 = parts.slice(-2).join('.');
    return MULTI_SUFFIX.has(last2) ? parts.slice(-3).join('.') : last2;
  }

  function isIp(host) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':'); }

  function isOfficial(reg, brandKey) { return BRANDS[brandKey].domains.includes(reg); }

  function officialBrandFor(reg) {
    return Object.keys(BRANDS).find((k) => BRANDS[k].domains.includes(reg)) || null;
  }

  function brandInHost(host) {
    const tokens = host.split(/[.\-_]/).filter(Boolean);
    return Object.keys(BRANDS).find((k) => tokens.some((t) => (k.length >= 5 ? t.includes(k) : t === k || t.startsWith(k)))) || null;
  }

  function deLeet(s) {
    return s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/rn/g, 'm').replace(/vv/g, 'w');
  }

  function editDistance(a, b) {
    if (Math.abs(a.length - b.length) > 1) return 2;
    const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
    }
    return dp[a.length][b.length];
  }

  function lookalikeBrand(host, reg) {
    const leet = deLeet(host);
    const firstLabel = reg.split('.')[0];
    for (const k of Object.keys(BRANDS)) {
      if (k.length < 5 || isOfficial(reg, k)) continue;
      if (leet.includes(k) && !host.includes(k)) return k;
      if (k.length >= 6 && firstLabel.length >= 5) {
        const tokens = firstLabel.split('-');
        if (tokens.some((t) => t !== k && t.length >= 5 && editDistance(t, k) === 1)) return k;
      }
    }
    return null;
  }

  /** Assess a single URL. Returns { url, host, flags[], score 0-100, raw, level }. */
  function analyzeUrl(raw) {
    const input = String(raw || '').trim();
    const flags = [];
    const add = (id, weight, label, why) => flags.push({ id, weight, label, why });
    let host = '';
    if (/^javascript:/i.test(input)) {
      add('js_scheme', 40, 'Runs a script instead of opening a page', 'javascript: links can run code in your browser.');
      return finish();
    }
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input);
    let url;
    try { url = new URL(hasScheme ? input : 'http://' + input); } catch (e) {
      add('malformed', 10, 'Malformed link', 'The address is broken or deliberately obfuscated.');
      return finish();
    }
    host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const reg = registrableDomain(host);
    const authority = input.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
    if (hasScheme && url.protocol === 'http:') add('no_https', 10, 'Not encrypted (http, no HTTPS)', 'Anything you type can be intercepted and the site identity is not verified.');
    if (isIp(host)) add('ip_host', 25, 'Uses a raw IP address instead of a domain name', 'Real organisations use their domain name, not a numeric address.');
    if (host.includes('xn--')) add('punycode', 25, 'Uses look-alike international characters (punycode)', 'Punycode (xn--) can make a fake domain look identical to a real one.');
    if (authority.includes('@')) add('at_sign', 20, 'Contains "@" that hides the real destination', 'Browsers ignore everything before "@", so the link goes somewhere else.');
    if (SHORTENERS.has(reg) || SHORTENERS.has(host)) add('shortener', 15, 'Shortened link hides the destination', 'You cannot see where a short link goes until it is too late.');
    const tld = host.split('.').pop();
    if (!isIp(host) && RISKY_TLDS.has(tld)) add('risky_tld', 15, 'Uses a high-abuse domain ending (.' + tld + ')', 'Cheap domain endings like this are heavily used by scam sites.');
    if (!isIp(host) && host.split('.').length >= 5) add('many_subdomains', 10, 'Unusually many subdomains', 'Long chains of subdomains push the real domain out of view.');
    if ((host.match(/-/g) || []).length >= 2) add('hyphens', 8, 'Many hyphens in the domain', 'Domains like secure-login-update.com imitate real brands.');
    if (url.port && url.port !== '80' && url.port !== '443') add('odd_port', 10, 'Uses an unusual port (' + url.port + ')', 'Normal websites do not need a custom port.');
    const brand = isIp(host) ? null : brandInHost(host);
    if (brand && !isOfficial(reg, brand)) {
      add('brand_mismatch', 25, 'Uses the name ' + BRANDS[brand].name + ' but is not its official website', 'The real site is ' + BRANDS[brand].domains[0] + '. Anyone can put a brand name inside their own domain.');
    } else if (!brand && !isIp(host)) {
      const look = lookalikeBrand(host, reg);
      if (look) add('lookalike', 30, 'Look-alike of ' + BRANDS[look].name, 'The address imitates ' + BRANDS[look].domains[0] + ' by swapping or adding characters.');
    }
    const bait = Array.from(new Set((host + url.pathname).toLowerCase().match(BAIT_RE) || []));
    if (bait.length) add('bait_words', Math.min(3, bait.length) * 6, 'Bait words in the link (' + bait.slice(0, 3).join(', ') + ')', 'Words like login, verify or claim make fake pages look official.');
    if (input.length > 100) add('long_url', 5, 'Very long link', 'Long, messy links often hide the real destination.');
    const official = officialBrandFor(reg);
    if (official && url.protocol !== 'http:' && !flags.some((f) => f.weight >= 20)) {
      add('official', -15, 'Official ' + BRANDS[official].name + ' domain', 'The domain matches the official website. Still check that the request itself makes sense.');
    }
    return finish();

    function finish() {
      const sum = flags.reduce((t, f) => t + f.weight, 0);
      const score = clamp(sum, 0, 100);
      return { url: input, host, flags, raw: sum, score, level: score >= 45 ? 'high' : score >= 20 ? 'medium' : 'low' };
    }
  }

  /** Find links in free text, with their positions. */
  function extractUrls(text) {
    const out = [];
    URL_RE.lastIndex = 0;
    let m;
    while ((m = URL_RE.exec(text)) !== null && out.length < 20) {
      if (m.index > 0 && text[m.index - 1] === '@') continue; // domain part of an e-mail address
      const url = m[0].replace(/[.,;:!?)\]}'"]+$/, '');
      if (url.length < 4) continue;
      out.push({ url, start: m.index, end: m.index + url.length });
    }
    return out;
  }

  // ---------- E-mail header analysis ----------
  function analyzeEmailHeaders(text) {
    const flags = [];
    const from = /^from:[ \t]*(.+)$/im.exec(text);
    if (!from) return flags;
    const line = from[1];
    const addr = /[\w.+-]+@([\w-]+(?:\.[\w-]+)+)/.exec(line);
    if (!addr) return flags;
    const domain = addr[1].toLowerCase();
    const reg = registrableDomain(domain);
    const lineStart = from.index + from[0].indexOf(line);
    const display = line.slice(0, addr.index).toLowerCase();
    const subject = ((/^subject:[ \t]*(.+)$/im.exec(text) || [])[1] || '').toLowerCase();
    const claimed = Object.keys(BRANDS).find((k) => display.includes(k) || subject.includes(k));
    const range = { start: lineStart, end: lineStart + line.length };
    if (claimed && !isOfficial(reg, claimed)) {
      flags.push(Object.assign({ id: 'sender_mismatch', weight: 25, label: 'Sender address does not match ' + BRANDS[claimed].name, why: 'The e-mail claims to be from ' + BRANDS[claimed].name + ' but was sent from ' + domain + '.' }, range));
    }
    const look = lookalikeBrand(domain, reg);
    if (!claimed && look) {
      flags.push(Object.assign({ id: 'sender_lookalike', weight: 25, label: 'Sender domain imitates ' + BRANDS[look].name, why: domain + ' is made to look like ' + BRANDS[look].domains[0] + '.' }, range));
    }
    if (FREE_MAIL.has(reg) && (claimed || /\b(bank|support|security|team|department|official)\b/.test(display))) {
      flags.push(Object.assign({ id: 'free_mail', weight: 15, label: 'Official-sounding sender using a free e-mail account', why: 'Banks and companies send from their own domain, not ' + reg + '.' }, range));
    }
    const reply = /^reply-to:[ \t]*(.+)$/im.exec(text);
    const replyAddr = reply && /[\w.+-]+@([\w-]+(?:\.[\w-]+)+)/.exec(reply[1]);
    if (replyAddr && registrableDomain(replyAddr[1]) !== reg) {
      const rs = reply.index + reply[0].indexOf(reply[1]);
      flags.push({ id: 'reply_to', weight: 12, label: 'Replies go to a different address', why: 'Reply-To points to ' + replyAddr[1] + ', so your answer would reach someone else.', start: rs, end: rs + reply[1].length });
    }
    return flags;
  }

  // ---------- Verdict, explanation, advice ----------
  function verdictFor(score) {
    if (score >= 70) return { level: 'scam', headline: 'Very likely a scam' };
    if (score >= 45) return { level: 'high', headline: 'High risk' };
    if (score >= 20) return { level: 'caution', headline: 'Be careful' };
    return { level: 'safe', headline: 'Low risk' };
  }

  const KEY_FACT = {
    otp: 'Genuine banks and apps never ask for your OTP, PIN or CVV. Anyone who does is trying to take over your account.',
    phishing: 'Real organisations do not ask you to log in or "verify" through a link in an unexpected message.',
    impersonation: 'Scammers copy trusted names. The only safe check is to contact the organisation through its official app or website.',
    offer: 'You cannot win a lottery or contest you never entered, and real prizes never require a fee.',
    job: 'Real employers do not charge you to get hired or pay you to like videos and rate products.',
    investment: 'Guaranteed, fast, risk-free returns do not exist. That promise is the hallmark of investment fraud.',
    payment: 'Being asked to pay first, especially by gift card, crypto or UPI, is the core of advance-fee scams.',
    malware: 'Apps from links and remote-access tools give criminals control of your phone or computer.',
    pressure: 'Urgency, secrecy and threats are used to stop you from thinking it through.',
    link: 'The link does not lead where it pretends to. Check the real domain before opening anything.',
    none: 'Stay alert anyway: if a message asks for money, codes or personal details, verify it through an official channel first.'
  };

  const ADVICE = {
    otp: ['Never share an OTP, PIN or CVV, not even with someone claiming to be from your bank.', 'If you already shared one, call your bank on the number printed on your card and block your card / UPI immediately.'],
    phishing: ['Do not use the link. Open the official app or type the website address yourself.', 'If you entered a password, change it now and turn on 2-step verification.'],
    impersonation: ['Contact the organisation using details from its official website or app, not the number or link in the message.', 'Check the sender: official alerts come from verified short codes, domains or accounts.'],
    offer: ['Ignore and delete. Never pay a fee or share details to "claim" a prize.'],
    job: ['Never pay to get a job or to unlock tasks. Real employers pay you.', 'Verify the company on its official website or LinkedIn page, and refuse to move to Telegram "task" groups.'],
    investment: ['Do not send money or crypto. Check that the platform is registered with your regulator (e.g. SEBI in India).', 'Be wary of "mentors" and VIP groups on WhatsApp or Telegram that show screenshots of profits.'],
    payment: ['Do not pay with gift cards, crypto, wire transfer or UPI to unlock money. These payments cannot be reversed.', 'You never need to scan a QR code or enter your UPI PIN to receive money.'],
    malware: ['Do not install apps from links or give anyone remote access to your phone or computer.', 'If you installed something, disconnect from the internet, uninstall it, run a security scan and change banking passwords from another device.'],
    pressure: ['Pause and talk to someone you trust before acting. Real organisations give you time.'],
    link: ['Do not open the link. If you need the service, type the official website address yourself.']
  };

  const REPORT = 'Report it: in India call 1930 or file at cybercrime.gov.in, and flag fraud calls/SMS on Sanchar Saathi (Chakshu). Then block the sender.';

  function buildAdvice(score, cats) {
    const out = [];
    if (score >= 20) out.push('Do not reply, click links, call numbers or pay anything from this message.');
    cats.slice(0, 2).forEach((c) => (ADVICE[c] || []).forEach((a) => out.push(a)));
    if (score >= 45) out.push(REPORT);
    if (score < 20) out.push('If anything still feels off, check with the sender using contact details you already trust.');
    return Array.from(new Set(out)).slice(0, 6);
  }

  function buildSummary(verdict, primary, warnings) {
    const pos = warnings;
    if (!pos.length) return 'No common scam patterns were detected. ' + KEY_FACT.none;
    const top = pos.slice(0, 3).map((s) => s.label.charAt(0).toLowerCase() + s.label.slice(1));
    const what = primary === 'none' ? 'only weak warning signs' : pos.length + ' warning sign' + (pos.length === 1 ? '' : 's') + ' typical of ' + CATEGORIES[primary].label;
    return verdict.headline + ': found ' + what + '. Strongest signals: ' + top.join('; ') + '. ' + (KEY_FACT[primary] || KEY_FACT.none);
  }

  function isNegated(text, index) {
    return /(?:\bnot|\bnever|n't|\bno|\bdont)\s+$/i.test(text.slice(Math.max(0, index - 14), index));
  }

  function mergeRanges(ranges, textLength) {
    const sorted = ranges.filter((r) => r.end > r.start && r.start >= 0 && r.end <= textLength).sort((a, b) => a.start - b.start || b.end - a.end);
    const out = [];
    for (const r of sorted) {
      const last = out[out.length - 1];
      if (last && r.start < last.end) {
        last.end = Math.max(last.end, r.end);
        if (!last.labels.includes(r.label)) last.labels.push(r.label);
        if (r.level === 'high') last.level = 'high';
      } else {
        out.push({ start: r.start, end: r.end, level: r.level, labels: [r.label] });
      }
    }
    return out;
  }

  function detectType(text) {
    const t = text.trim();
    if (/^(from|subject|to|reply-to):/im.test(t)) return 'email';
    if (!/\s/.test(t) && extractUrls(t).length === 1) return 'link';
    return 'message';
  }

  /** Analyze any text: SMS, chat, e-mail (with or without headers), offer or URL. */
  function analyze(input) {
    const text = String(input == null ? '' : input).slice(0, MAX_INPUT);
    if (!text.trim()) {
      return { text, empty: true, score: 0, verdict: verdictFor(0), category: 'none', categoryLabel: CATEGORIES.none.label, signals: [], urls: [], highlights: [], summary: 'Nothing to analyze yet.', advice: [], contentType: 'message' };
    }
    const signals = [];
    const ranges = [];

    for (const s of SIGNALS) {
      s.re.lastIndex = 0;
      const hits = [];
      let m;
      while ((m = s.re.exec(text)) !== null && hits.length < 6) {
        if (!m[0]) { s.re.lastIndex++; continue; }
        if (s.negatable && isNegated(text, m.index)) continue;
        hits.push({ start: m.index, end: m.index + m[0].length, text: m[0].trim() });
      }
      if (!hits.length) continue;
      signals.push({ id: s.id, cat: s.cat, weight: s.weight, label: s.label, why: s.why, evidence: Array.from(new Set(hits.map((h) => h.text))).slice(0, 3) });
      if (s.weight > 0) hits.forEach((h) => ranges.push({ start: h.start, end: h.end, label: s.label, level: s.weight >= 20 ? 'high' : 'med' }));
    }
    const has = (id) => signals.some((s) => s.id === id);
    if (has('otp_request')) signals.splice(signals.findIndex((s) => s.id === 'otp_mention'), has('otp_mention') ? 1 : 0);

    // Links
    const urls = extractUrls(text).slice(0, 10).map((u) => Object.assign(analyzeUrl(u.url), { start: u.start, end: u.end }));
    let urlRaw = 0;
    if (urls.length) {
      const raws = urls.map((u) => u.raw).sort((a, b) => b - a);
      const risky = raws.filter((r) => r >= 20).length;
      urlRaw = Math.max(-15, raws[0] + Math.min(10, 5 * Math.max(0, risky - 1)));
      const seen = new Set();
      urls.forEach((u) => {
        u.flags.forEach((f) => {
          if (f.weight <= 0 || seen.has(f.id)) return;
          seen.add(f.id);
          signals.push({ id: 'url_' + f.id, cat: 'link', weight: 0, rank: f.weight, label: f.label, why: f.why, evidence: [u.url], link: true });
        });
        if (u.score >= 20) ranges.push({ start: u.start, end: u.end, label: 'Risky link: ' + u.flags.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight)[0].label, level: u.score >= 45 ? 'high' : 'med' });
      });
      const officialFlag = urls.length === 1 && urls[0].flags.find((f) => f.id === 'official');
      if (officialFlag) signals.push({ id: 'url_official', cat: 'none', weight: 0, label: officialFlag.label, why: officialFlag.why, evidence: [urls[0].url], link: true });
    }

    // E-mail headers
    analyzeEmailHeaders(text).forEach((f) => {
      signals.push({ id: f.id, cat: 'phishing', weight: f.weight, label: f.label, why: f.why, evidence: [text.slice(f.start, f.end).trim()] });
      ranges.push({ start: f.start, end: f.end, label: f.label, level: 'high' });
    });

    // Combinations that are far more dangerous together
    const sensitive = ['otp_request', 'card_details', 'credentials', 'fee', 'odd_payment', 'scan_to_receive', 'remote_access', 'personal_data'].some(has) || urls.some((u) => u.score >= 45);
    if ((has('urgency') || has('threat')) && sensitive) {
      signals.push({ id: 'combo_pressure', cat: 'pressure', weight: 10, label: 'Pressure combined with a sensitive request', why: 'Urgency plus a request for codes, money or logins is the classic scam formula.', evidence: [] });
    }
    if (['easy_money', 'prize', 'too_good', 'refund'].some(has) && ['fee', 'odd_payment', 'scan_to_receive'].some(has)) {
      const getCat = has('easy_money') ? 'job' : has('too_good') ? 'investment' : has('prize') ? 'offer' : 'payment';
      signals.push({ id: 'combo_pay_to_get', cat: getCat, weight: 15, label: 'Pay first to receive money', why: 'Paying before you can receive a prize, salary or profit is the advance-fee scam pattern.', evidence: [] });
    }

    const raw = signals.reduce((t, s) => t + s.weight, 0) + urlRaw;
    const score = clamp(Math.round(raw), 0, 100);
    const verdict = verdictFor(score);

    const catScore = {};
    signals.forEach((s) => { if (s.weight > 0 && s.cat !== 'none') catScore[s.cat] = (catScore[s.cat] || 0) + s.weight; });
    if (urlRaw > 0) catScore.link = (catScore.link || 0) + urlRaw;
    const ranked = Object.keys(catScore).sort((a, b) => catScore[b] - catScore[a]);
    const specific = ranked.filter((c) => c !== 'pressure' && c !== 'link');
    const primary = score < 20 ? 'none' : (specific[0] || ranked[0] || 'none');
    const adviceCats = score < 20 ? [] : [primary].concat(specific.filter((c) => c !== primary)).concat(ranked.includes('link') && primary !== 'link' ? ['link'] : []);

    // Link flags carry weight 0 (their score is counted once via urlRaw); "rank" keeps their real strength for ordering.
    const strength = (s) => (s.link ? s.rank || 0 : s.weight);
    signals.sort((a, b) => strength(b) - strength(a));
    const warnings = signals.filter((s) => strength(s) > 0);

    return {
      text,
      empty: false,
      score,
      verdict,
      category: primary,
      categoryLabel: CATEGORIES[primary].label,
      signals,
      urls,
      highlights: mergeRanges(ranges, text.length),
      summary: buildSummary(verdict, primary, warnings),
      advice: buildAdvice(score, adviceCats),
      contentType: detectType(text)
    };
  }

  const SAMPLES = {
    bank: 'Dear Customer, your SBI YONO account will be BLOCKED today due to incomplete KYC. Update your PAN immediately at http://sbi-kyc-verify.xyz/login or call 9876543210. Share the OTP sent to you to complete verification.',
    job: "Hi! I'm Priya from HR. We have a part-time work from home job: just like YouTube videos and earn ₹3000/day. No experience needed. Pay ₹999 registration fee to unlock tasks. Contact us on Telegram: t.me/earn_daily_tasks",
    prize: 'Congratulations! You have won ₹25,00,000 in the KBC Lucky Draw. To claim your prize, pay the processing fee of ₹4,999 via UPI and keep this confidential. Offer expires in 24 hours.',
    delivery: 'India Post: Your package is on hold due to an incomplete address. Pay a ₹25 redelivery fee within 12 hours at https://indiapost-redelivery.top/pay to avoid return.',
    tech: 'WARNING: Your computer has been infected with a virus! Call Microsoft Support at +1-888-555-0199 immediately and install AnyDesk so our technician can fix it.',
    crypto: 'Join our VIP crypto trading group 🚀 Guaranteed 40% returns weekly, risk-free! Send USDT to our wallet address and double your money in 7 days. WhatsApp +44 7700 900123.',
    email: 'From: PayPal Security <security@paypa1-support.com>\nReply-To: verify@gmail.com\nSubject: Unusual sign-in activity\n\nDear user, we noticed unusual activity. Your account will be suspended within 24 hours unless you verify your identity: https://paypa1-support.com/secure/login',
    link: 'http://amaz0n-rewards.click/claim-gift',
    safe: 'Hi Sam, are we still on for lunch tomorrow at 1pm? I booked a table at the usual place. See you there!',
    otpLegit: 'Your OTP for login is 482913. It is valid for 5 minutes. Do not share it with anyone. - HDFC Bank'
  };

  return { analyze, analyzeUrl, extractUrls, registrableDomain, verdictFor, CATEGORIES, SIGNALS, SAMPLES, MAX_INPUT };
});
