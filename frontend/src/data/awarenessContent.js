export const AWARENESS_TOPICS = [
  {
    id: 'what-is-phishing',
    number: '01',
    title: 'What Is Phishing?',
    summary:
      'Phishing is a social engineering attack where scammers pretend to be a trusted company, bank, school, or coworker to trick you into handing over passwords, credit card numbers, or private files.',
    details: [
      'Instead of breaking into a computer system with complex code, phishing targets human trust, urgency, and distraction.',
      'Messages often create panic—such as claiming your account will be locked in 24 hours—so you act before verifying.',
      'Phishing arrives through email, SMS text messages (smishing), phone calls (vishing), social media DMs, and fake search ads.',
    ],
    tip: 'Pause whenever a message creates sudden urgency or asks you to click a link to "fix" an account problem.',
  },
  {
    id: 'how-phishing-websites-work',
    number: '02',
    title: 'How Phishing Websites Work',
    summary:
      'Phishing websites copy the logos, colors, and layout of legitimate services so visitors believe they are on a real site—while every form submission goes straight to an attacker.',
    details: [
      'Attackers copy public HTML, CSS, and brand logos from real websites in minutes.',
      'Once you type your username and password on the fake page, the server records your credentials and may redirect you to the real website so you never notice anything went wrong.',
      'Some phishing sites act as live proxies, stealing your session cookie even after you type a one-time code.',
    ],
    tip: 'Never judge a website purely by how professional its design looks—always verify the exact domain name in the browser address bar.',
  },
  {
    id: 'fake-login-pages',
    number: '03',
    title: 'Fake Login Pages',
    summary:
      'Fake login pages imitate Microsoft, Google, banking portals, or university single sign-on screens to harvest account credentials.',
    details: [
      'Attackers often send "shared document" or "missed voicemail" notifications that lead to a lookalike sign-in form.',
      'Fake login URLs frequently include words like login, verify, secure, or account in the path or subdomains.',
      'Password managers will not autofill your saved password on a counterfeit domain—an immediate warning sign.',
    ],
    tip: 'If your password manager refuses to autofill on a familiar-looking login page, stop and check the domain.',
  },
  {
    id: 'domain-spoofing',
    number: '04',
    title: 'Domain Spoofing & Lookalike URLs',
    summary:
      'Domain spoofing tricks readers with small visual changes—like swapping "rn" for "m", replacing "l" with "1", or stacking trusted brand names as subdomains.',
    details: [
      'In "https://paypal.com.account-verify.example.test", the real domain is "example.test", not "paypal.com". Always read just before the first single "/".',
      'Typosquatting registers misspellings such as "examp1e.com" or "goggle.com".',
      'Homograph attacks use Punycode ("xn--") to render foreign-alphabet characters that look identical to English letters.',
    ],
    tip: 'Read URLs from right to left starting at the first single slash "/" to identify the true domain owner.',
  },
  {
    id: 'https-vs-http',
    number: '05',
    title: 'HTTPS vs HTTP',
    summary:
      'HTTPS encrypts data traveling between your browser and a website, while plain HTTP sends everything in readable text.',
    details: [
      'Never enter passwords, bank details, or personal records on an unencrypted HTTP page.',
      'Crucial myth to avoid: HTTPS only means your connection is encrypted—it does NOT prove the website is trustworthy.',
      'Modern phishing sites routinely obtain free HTTPS certificates so the padlock icon appears in your browser.',
    ],
    tip: 'Treat HTTPS as a minimum requirement, never as proof that a website is legitimate.',
  },
  {
    id: 'suspicious-email-links',
    number: '06',
    title: 'Suspicious Email Links',
    summary:
      'What a link says in an email does not have to match where it actually goes. Button text like "Review Invoice" can point anywhere.',
    details: [
      'Hover over links on desktop (or long-press on mobile) to preview the destination URL before tapping.',
      'Watch out for URL shorteners in unsolicited emails—they conceal the true destination domain.',
      'Check the sender email address carefully, not just the display name.',
    ],
    tip: 'When in doubt about an email from your bank or workplace, open a new browser tab and type their official website address yourself.',
  },
  {
    id: 'qr-code-phishing',
    number: '07',
    title: 'QR Code Phishing (Quishing)',
    summary:
      'QR codes encode URLs as patterns that humans cannot read visually, making them popular in phishing emails, fake parking meters, and flyers.',
    details: [
      'Scanning a malicious QR code with your phone can take you straight to a spoofed login page on a smaller mobile screen where the full URL is harder to read.',
      'Scammers sometimes place sticker QR codes over legitimate codes in public spaces.',
      'Inspect the preview link shown by your camera app before tapping to open it.',
    ],
    tip: 'Avoid scanning unexpected QR codes sent inside emails asking you to re-verify MFA or HR forms.',
  },
  {
    id: 'password-safety',
    number: '08',
    title: 'Password Safety',
    summary:
      'If you reuse the same password across websites, one successful phishing attack or data breach compromises all of your accounts at once.',
    details: [
      'Use a unique, long passphrase or random password (14+ characters) for every important account.',
      'Store passwords in a reputable password manager so you do not have to memorize them—and so autofill protects you from fake domains.',
      'Never share your password over chat, email, or support forms.',
    ],
    tip: 'Unique passwords ensure a single mistake never becomes a chain reaction across your email, banking, and social accounts.',
  },
  {
    id: 'multi-factor-authentication',
    number: '09',
    title: 'Multi-Factor Authentication (MFA)',
    summary:
      'MFA adds a second verification step—like an authenticator app code or hardware security key—so a stolen password alone is not enough to break in.',
    details: [
      'App-based authenticators and FIDO2 passkeys/security keys are much stronger than SMS text codes.',
      'Phishing-resistant MFA (passkeys / hardware keys) verifies the exact website domain cryptographically, blocking fake login sites automatically.',
      'Never approve an unexpected MFA push prompt you did not just trigger yourself.',
    ],
    tip: 'Enable MFA on your primary email account first—because email is the reset key for almost every other service.',
  },
  {
    id: 'reporting-phishing',
    number: '10',
    title: 'How to Report Phishing Attacks',
    summary:
      'Reporting suspicious links and emails protects coworkers, classmates, and customers by helping security teams block malicious infrastructure quickly.',
    details: [
      'At school or work, forward suspicious messages using your organization’s "Report Phish" button or IT helpdesk channel.',
      'In personal email providers (Gmail, Outlook), use the built-in "Report phishing" option.',
      'If you accidentally entered credentials on a suspected phishing page, change that password immediately, revoke active sessions, and notify your IT/bank support.',
    ],
    tip: 'Fast reporting limits damage—never feel embarrassed to report a suspicious link, even if you already clicked it.',
  },
];

export const QUIZ_QUESTIONS = [
  {
    id: 1,
    question:
      'You receive an urgent email claiming your bank account is suspended and asking you to click "http://bank-secure-login.example.test/verify". What is the safest first step?',
    options: [
      'Click the link immediately so your account is not closed',
      'Open a new browser tab and type your bank’s official website address directly',
      'Reply to the email asking if it is legitimate',
      'Forward your password to customer support to confirm ownership',
    ],
    correctIndex: 1,
    explanation:
      'Never trust urgent account-suspension links. Navigating directly to the official domain you know avoids spoofed login pages entirely.',
  },
  {
    id: 2,
    question:
      'In the URL "https://mail.google.com.security-check.example.test/signin", which part is the actual registrable domain?',
    options: [
      'mail.google.com',
      'google.com',
      'example.test',
      'signin',
    ],
    correctIndex: 2,
    explanation:
      'The true domain sits immediately before the first single "/". Here, "mail.google.com.security-check" is just a set of subdomains under "example.test".',
  },
  {
    id: 3,
    question: 'Does seeing the HTTPS padlock icon guarantee that a website is safe and legitimate?',
    options: [
      'Yes, only verified companies can get HTTPS certificates',
      'Yes, HTTPS stops phishing pages from stealing passwords',
      'No, HTTPS only encrypts traffic and phishing sites can also use HTTPS',
      'No, HTTPS only works on mobile devices',
    ],
    correctIndex: 2,
    explanation:
      'HTTPS encrypts communication between your browser and the server, but attackers can obtain free TLS certificates for fake domains too.',
  },
  {
    id: 4,
    question:
      'Why do attackers include an "@" symbol in URLs such as "http://trusted.com@192.0.2.10/login"?',
    options: [
      'It makes the page load faster',
      'Browsers treat text before "@" as userinfo and connect to the host after "@"',
      'It automatically enables two-factor authentication',
      'It hides the URL from antivirus software permanently',
    ],
    correctIndex: 1,
    explanation:
      'In standard URL syntax (userinfo@host), everything before "@" is treated as optional credentials, tricking users into thinking they are visiting trusted.com when the actual host is 192.0.2.10.',
  },
  {
    id: 5,
    question: 'What does a domain starting with "xn--" (Punycode) indicate?',
    options: [
      'The website is hosted by a government agency',
      'The domain uses internationalized characters encoded in ASCII, which can be abused in lookalike attacks',
      'The website has passed a cybersecurity audit',
      'The URL is an internal company intranet shortcut',
    ],
    correctIndex: 1,
    explanation:
      'Punycode ("xn--") represents non-ASCII characters in DNS. While legitimate for international languages, attackers abuse it to register homograph domains that visually mimic well-known brands.',
  },
  {
    id: 6,
    question: 'Why are URL shorteners (like bit.ly or tinyurl.com) flagged as a caution indicator in unknown messages?',
    options: [
      'They break HTTPS encryption',
      'They hide the true destination domain until you follow the redirect',
      'They only work on malicious websites',
      'They delete cookies automatically',
    ],
    correctIndex: 1,
    explanation:
      'URL shorteners are widely used legitimately, but in unsolicited messages they conceal the final hostname so you cannot inspect it before clicking.',
  },
  {
    id: 7,
    question: 'How does a password manager help defend against phishing websites?',
    options: [
      'It scans your email inbox for spam',
      'It refuses to autofill saved credentials if the domain does not match the real website',
      'It disables JavaScript on every webpage',
      'It changes your IP address automatically',
    ],
    correctIndex: 1,
    explanation:
      'Password managers bind credentials to exact domain names, so they will not autofill your password on a lookalike phishing domain.',
  },
  {
    id: 8,
    question: 'What is "quishing"?',
    options: [
      'Phishing delivered using QR codes that hide malicious URLs',
      'A fast way to encrypt Wi-Fi routers',
      'Using two passwords on one account',
      'Testing software for memory leaks',
    ],
    correctIndex: 0,
    explanation:
      'Quishing (QR code phishing) hides deceptive links inside QR codes so victims cannot easily inspect the URL before scanning.',
  },
  {
    id: 9,
    question: 'Which Multi-Factor Authentication (MFA) method provides the strongest protection against fake login pages?',
    options: [
      'Security questions like your pet’s name',
      'SMS text message codes',
      'Passkeys or FIDO2 hardware security keys',
      'Emailing a confirmation PIN to yourself',
    ],
    correctIndex: 2,
    explanation:
      'Passkeys and FIDO2 hardware keys cryptographically verify the real domain origin, preventing credentials from working on spoofed phishing domains.',
  },
  {
    id: 10,
    question: 'Why is a raw IP address in a login link (e.g., "http://192.0.2.55/account") suspicious?',
    options: [
      'IP addresses cannot support images',
      'Legitimate organizations almost always use recognizable registered domain names rather than raw IP addresses',
      'IP addresses are only used by email servers',
      'Raw IPs always bypass browser history',
    ],
    correctIndex: 1,
    explanation:
      'Consumer services use branded domain names. Raw IP URLs are often used by attackers to avoid domain registration trails or bypass simple keyword filters.',
  },
  {
    id: 11,
    question: 'You accidentally submitted your password on a suspicious website. What should you do immediately?',
    options: [
      'Ignore it unless money disappears',
      'Change the password on the real site immediately, revoke active sessions, and enable MFA',
      'Clear your browser bookmarks only',
      'Send an email to the phishing site asking them to delete your password',
    ],
    correctIndex: 1,
    explanation:
      'Speed matters: update your password immediately (and anywhere else you reused it), sign out all active sessions, enable MFA, and alert IT/support if it is a work or bank account.',
  },
  {
    id: 12,
    question: 'If LinkSecure gives a URL a LOW RISK score of 0/100, what does that mean?',
    options: [
      'The website is 100% guaranteed to be safe and trustworthy',
      'LinkSecure visited the webpage and verified its business license',
      'No static URL-structure red flags were found, but you should still verify the sender and domain context',
      'The site is immune to malware',
    ],
    correctIndex: 2,
    explanation:
      'Static URL analysis checks structural heuristics without visiting the site. A newly registered clean-looking domain can still host malicious content, so low risk never guarantees complete safety.',
  },
];
