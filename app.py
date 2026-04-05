from flask import Flask, render_template, request, jsonify
import sqlite3
import random
import string
import re
import base64
import os
import json
from datetime import datetime

app = Flask(__name__)

# ─── Database Setup ───────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        score INTEGER DEFAULT 0
    )''')
    c.execute("INSERT OR IGNORE INTO users (id, score) VALUES (1, 0)")
    conn.commit()
    conn.close()

def get_score():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT score FROM users WHERE id=1")
    row = c.fetchone()
    conn.close()
    return row[0] if row else 0

def add_score(points):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("UPDATE users SET score = score + ? WHERE id=1", (points,))
    conn.commit()
    conn.close()

# ─── Routes ───────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html', score=get_score())

# ─── A. AI Phishing Simulator ─────────────────────────────────────────────────
@app.route('/api/phishing', methods=['POST'])
def phishing():
    data = request.json
    role = data.get('role', 'Employee')
    platform = data.get('platform', 'Microsoft')

    templates = {
        "Microsoft": {
            "sender": f"security-noreply@{platform.lower()}-alerts.com",
            "subject": f"⚠️ URGENT: Your {platform} Account Will Be Suspended in 24 Hours",
            "body": f"""Dear {role},

We have detected unusual sign-in activity on your {platform} account from an unrecognized device in Eastern Europe.

To prevent permanent suspension, you must verify your identity immediately:

👉 Click here to secure your account: http://secure-{platform.lower()}-verify.com/login?token=xK92mP

This link expires in 24 HOURS. Failure to act will result in account termination and data loss.

Sincerely,
{platform} Security Team
Account Protection Division""",
            "flags": [
                "Generic greeting ('Dear {role}') — not your real name",
                f"Suspicious sender domain: {platform.lower()}-alerts.com (not @{platform.lower()}.com)",
                "Artificial urgency: '24 HOURS' pressure tactic",
                "Fear trigger: threat of 'permanent suspension and data loss'",
                "Suspicious link domain: secure-verify.com (not official)",
                "Unexpected geographic location claim to trigger panic"
            ]
        },
        "Google": {
            "sender": f"no-reply@google-security-center.net",
            "subject": f"Action Required: Verify Your Google Account — {role} Access at Risk",
            "body": f"""Hello {role},

Our automated system flagged your Google account for suspicious OAuth access by a third-party app.

To protect your data, please re-authenticate within 12 hours:

🔐 Verify Now: http://accounts-google-auth.net/verify?uid=837261&ref={role.replace(' ', '_')}

If you don't recognize this activity, your account may already be compromised.

The Google Security Team""",
            "flags": [
                "Domain 'google-security-center.net' is NOT google.com",
                f"Your role '{role}' is embedded in the URL — psychological personalization trick",
                "12-hour deadline creates panic and bypasses rational thinking",
                "Vague threat: 'may already be compromised' — no specifics",
                "OAuth scare: exploits real security concern to seem legitimate",
                "No Google branding, no case ID — real Google emails have both"
            ]
        },
        "Bank": {
            "sender": "alerts@secure-banking-system.info",
            "subject": f"FINAL NOTICE: Unusual Transaction Detected on Your Account — {role}",
            "body": f"""Dear Valued Customer,

A transaction of $3,847.00 was attempted from your account at 03:14 AM from Lagos, Nigeria.

To FREEZE this transaction and protect your funds, click below IMMEDIATELY:

🏦 Stop Transaction: http://bank-secure-freeze.com/block?acct=****4821&auth={random.randint(10000,99999)}

You have 30 MINUTES before funds are transferred permanently.

Fraud Prevention Unit""",
            "flags": [
                "Non-bank domain: 'secure-banking-system.info' — banks use their own domains",
                "Specific fake amount ($3,847.00) and time (03:14 AM) create believability",
                "Foreign location (Lagos) triggers xenophobia-based fear response",
                "30-MINUTE deadline — extreme pressure to prevent careful thinking",
                "Partial account number (****4821) fakes legitimacy",
                "Random token in URL makes it seem 'secure' and 'personalized'"
            ]
        }
    }

    # Select template (default to Microsoft style if platform not matched)
    platform_key = "Microsoft"
    for key in templates:
        if key.lower() in platform.lower():
            platform_key = key
            break

    t = templates[platform_key]
    t['body'] = t['body'].replace('{role}', role)

    add_score(10)
    return jsonify({
        "sender": t['sender'],
        "subject": t['subject'],
        "body": t['body'],
        "awareness": t['flags'],
        "score_earned": 10,
        "total_score": get_score()
    })

# ─── B. Heuristic Link Analyzer ──────────────────────────────────────────────
@app.route('/api/analyze-link', methods=['POST'])
def analyze_link():
    data = request.json
    url = data.get('url', '').strip()

    if not url:
        return jsonify({"error": "No URL provided"}), 400

    danger_keywords = ['verify', 'login', 'secure', 'update', 'account', 'banking',
                       'password', 'confirm', 'paypal', 'amazon', 'microsoft',
                       'google', 'apple', 'netflix', 'ebay', 'alert', 'suspended']
    shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'rb.gy', 'short.io', 'tiny.cc']
    suspicious_tlds = ['.info', '.xyz', '.top', '.click', '.loan', '.online', '.site', '.tk', '.ml', '.ga']

    checks = []
    score = 0

    # HTTPS check
    if url.startswith('https://'):
        checks.append({"label": "HTTPS Encryption", "status": "safe", "detail": "Connection is encrypted"})
    else:
        checks.append({"label": "HTTPS Encryption", "status": "danger", "detail": "No encryption — data sent in plaintext"})
        score += 30

    # URL shortener check
    is_short = any(s in url for s in shorteners)
    if is_short:
        checks.append({"label": "URL Shortener", "status": "danger", "detail": "Hides the real destination URL"})
        score += 25
    else:
        checks.append({"label": "URL Shortener", "status": "safe", "detail": "Full URL is visible"})

    # Suspicious keywords
    found_keywords = [k for k in danger_keywords if k in url.lower()]
    if len(found_keywords) > 2:
        checks.append({"label": "Keyword Analysis", "status": "danger", "detail": f"Multiple phishing keywords: {', '.join(found_keywords[:4])}"})
        score += 25
    elif found_keywords:
        checks.append({"label": "Keyword Analysis", "status": "warning", "detail": f"Suspicious keywords found: {', '.join(found_keywords)}"})
        score += 10
    else:
        checks.append({"label": "Keyword Analysis", "status": "safe", "detail": "No suspicious keywords detected"})

    # TLD check
    suspicious_tld = next((t for t in suspicious_tlds if url.lower().endswith(t) or t + '/' in url.lower()), None)
    if suspicious_tld:
        checks.append({"label": "Domain Extension", "status": "warning", "detail": f"Suspicious TLD '{suspicious_tld}' commonly used in phishing"})
        score += 15
    else:
        checks.append({"label": "Domain Extension", "status": "safe", "detail": "Standard domain extension"})

    # IP address instead of domain
    if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        checks.append({"label": "IP Address URL", "status": "danger", "detail": "URL uses raw IP — hides real identity"})
        score += 30
    else:
        checks.append({"label": "IP Address URL", "status": "safe", "detail": "Uses a named domain"})

    # Excessive subdomains
    try:
        domain_part = re.sub(r'https?://', '', url).split('/')[0]
        subdomain_count = domain_part.count('.')
        if subdomain_count > 3:
            checks.append({"label": "Subdomain Depth", "status": "warning", "detail": f"{subdomain_count} levels deep — may be masking real domain"})
            score += 10
        else:
            checks.append({"label": "Subdomain Depth", "status": "safe", "detail": "Normal domain structure"})
    except:
        pass

    if score >= 40:
        verdict = "DANGER"
        verdict_color = "danger"
        advice = "Do NOT visit this URL. It shows multiple characteristics of a phishing or malware link."
    elif score >= 15:
        verdict = "WARNING"
        verdict_color = "warning"
        advice = "Proceed with extreme caution. Verify this URL through official channels before visiting."
    else:
        verdict = "SAFE"
        verdict_color = "safe"
        advice = "This URL appears to be safe, but always stay alert — no automated check is 100% accurate."

    add_score(5)
    return jsonify({
        "verdict": verdict,
        "verdict_color": verdict_color,
        "advice": advice,
        "checks": checks,
        "risk_score": score,
        "score_earned": 5,
        "total_score": get_score()
    })

# ─── C. Password Strength Auditor ────────────────────────────────────────────
@app.route('/api/password', methods=['POST'])
def password_check():
    data = request.json
    pwd = data.get('password', '')

    checks = {
        "length_8": len(pwd) >= 8,
        "length_12": len(pwd) >= 12,
        "length_16": len(pwd) >= 16,
        "uppercase": bool(re.search(r'[A-Z]', pwd)),
        "lowercase": bool(re.search(r'[a-z]', pwd)),
        "numbers": bool(re.search(r'\d', pwd)),
        "symbols": bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', pwd)),
        "no_common": pwd.lower() not in ['password', '123456', 'qwerty', 'letmein', 'admin', 'welcome']
    }

    # Entropy calculation
    charset = 0
    if checks['lowercase']: charset += 26
    if checks['uppercase']: charset += 26
    if checks['numbers']: charset += 10
    if checks['symbols']: charset += 32

    entropy = len(pwd) * (charset.bit_length() if charset > 0 else 0)

    # Time to crack estimation
    guesses_per_sec = 1_000_000_000  # 1 billion/sec (modern GPU)
    if charset > 0:
        combinations = charset ** len(pwd)
        seconds = combinations / guesses_per_sec
    else:
        seconds = 0

    if seconds < 1:
        crack_time = "Instantly"
        crack_level = 0
    elif seconds < 60:
        crack_time = f"{int(seconds)} seconds"
        crack_level = 1
    elif seconds < 3600:
        crack_time = f"{int(seconds/60)} minutes"
        crack_level = 2
    elif seconds < 86400:
        crack_time = f"{int(seconds/3600)} hours"
        crack_level = 3
    elif seconds < 2592000:
        crack_time = f"{int(seconds/86400)} days"
        crack_level = 3
    elif seconds < 31536000:
        crack_time = f"{int(seconds/2592000)} months"
        crack_level = 4
    elif seconds < 3153600000:
        crack_time = f"{int(seconds/31536000)} years"
        crack_level = 4
    else:
        crack_time = "Centuries ♾️"
        crack_level = 5

    score_count = sum(checks.values())
    if score_count <= 2:
        strength = "Very Weak"
        strength_level = 1
    elif score_count <= 4:
        strength = "Weak"
        strength_level = 2
    elif score_count <= 5:
        strength = "Moderate"
        strength_level = 3
    elif score_count <= 6:
        strength = "Strong"
        strength_level = 4
    else:
        strength = "Very Strong"
        strength_level = 5

    add_score(3)
    return jsonify({
        "strength": strength,
        "strength_level": strength_level,
        "crack_time": crack_time,
        "crack_level": crack_level,
        "entropy": entropy,
        "checks": checks,
        "score_earned": 3,
        "total_score": get_score()
    })

# ─── D. QR Code Scanner ──────────────────────────────────────────────────────
@app.route('/api/qr-scan', methods=['POST'])
def qr_scan():
    data = request.json
    image_b64 = data.get('image', '')

    if not image_b64:
        return jsonify({"error": "No image provided"}), 400

    try:
        import cv2
        import numpy as np

        # Decode base64 image
        if ',' in image_b64:
            image_b64 = image_b64.split(',')[1]

        img_bytes = base64.b64decode(image_b64)
        nparr = np.frombuffer(img_bytes, np.uint8)
        img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

        if img is None:
            return jsonify({"error": "Could not decode image"}), 400

        # QR code detection
        detector = cv2.QRCodeDetector()
        data_qr, bbox, _ = detector.detectAndDecode(img)

        if not data_qr:
            return jsonify({"found": False, "message": "No QR code detected in this image. Try a clearer photo."})

        # Analyze the extracted URL
        url = data_qr
        danger_keywords = ['verify', 'login', 'secure', 'update', 'banking', 'password', 'confirm']
        shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']

        risk_score = 0
        flags = []

        if not url.startswith('https://'):
            risk_score += 30
            flags.append("No HTTPS encryption")
        if any(s in url for s in shorteners):
            risk_score += 25
            flags.append("URL shortener hides destination")
        found_kw = [k for k in danger_keywords if k in url.lower()]
        if found_kw:
            risk_score += 20
            flags.append(f"Phishing keywords: {', '.join(found_kw)}")
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            risk_score += 30
            flags.append("Uses raw IP address instead of domain")

        verdict = "DANGER" if risk_score >= 40 else ("WARNING" if risk_score >= 15 else "SAFE")

        add_score(15)
        return jsonify({
            "found": True,
            "url": url,
            "verdict": verdict,
            "risk_score": risk_score,
            "flags": flags,
            "score_earned": 15,
            "total_score": get_score()
        })

    except ImportError:
        # Fallback if OpenCV not available
        return jsonify({
            "found": False,
            "message": "QR scanning requires OpenCV. Run: pip install opencv-python"
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ─── E. Data Breach Checker ───────────────────────────────────────────────────
@app.route('/api/breach', methods=['POST'])
def breach_check():
    data = request.json
    email = data.get('email', '').lower().strip()

    if not email or '@' not in email:
        return jsonify({"error": "Invalid email"}), 400

    # Simulated breach database
    breach_db = {
        "linkedin": {"date": "June 2021", "records": "700M", "severity": "Critical", "data": ["Emails", "Phone numbers", "Full names", "LinkedIn IDs"]},
        "adobe": {"date": "October 2013", "records": "153M", "severity": "High", "data": ["Emails", "Encrypted passwords", "Password hints"]},
        "canva": {"date": "May 2019", "records": "137M", "severity": "High", "data": ["Emails", "Usernames", "Bcrypt passwords", "City/Country"]},
        "yahoo": {"date": "August 2013", "records": "3B", "severity": "Critical", "data": ["Emails", "MD5 passwords", "Security questions", "DOB"]},
        "dropbox": {"date": "July 2012", "records": "68M", "severity": "Medium", "data": ["Emails", "Hashed passwords"]},
        "twitter": {"date": "January 2023", "records": "200M", "severity": "High", "data": ["Emails", "Phone numbers", "Twitter usernames"]},
        "facebook": {"date": "April 2021", "records": "530M", "severity": "Critical", "data": ["Phone numbers", "Emails", "Full names", "Locations", "DOB"]}
    }

    # Deterministic simulation based on email hash
    email_hash = sum(ord(c) for c in email)
    found_breaches = []

    breach_names = list(breach_db.keys())
    random.seed(email_hash)
    num_breaches = random.randint(0, 4)
    selected = random.sample(breach_names, min(num_breaches, len(breach_names)))

    for name in selected:
        b = breach_db[name]
        found_breaches.append({
            "service": name.capitalize(),
            "date": b["date"],
            "records": b["records"],
            "severity": b["severity"],
            "data_exposed": b["data"]
        })

    add_score(8)
    return jsonify({
        "email": email,
        "breached": len(found_breaches) > 0,
        "breach_count": len(found_breaches),
        "breaches": found_breaches,
        "recommendation": "Change your passwords immediately and enable 2FA on all accounts." if found_breaches else "No known breaches found. Keep using strong, unique passwords!",
        "score_earned": 8,
        "total_score": get_score()
    })

# ─── F. Encryption Lab ────────────────────────────────────────────────────────
@app.route('/api/encrypt', methods=['POST'])
def encrypt():
    data = request.json
    text = data.get('text', '')
    cipher = data.get('cipher', 'caesar')
    mode = data.get('mode', 'encrypt')
    key = int(data.get('key', 3))

    if not text:
        return jsonify({"error": "No text provided"}), 400

    result = ""

    if cipher == 'caesar':
        shift = key if mode == 'encrypt' else -key
        result = ""
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                result += chr((ord(ch) - base + shift) % 26 + base)
            else:
                result += ch
        explanation = f"Each letter shifted {'forward' if mode == 'encrypt' else 'backward'} by {key} positions in the alphabet."

    elif cipher == 'substitution':
        # Atbash: A→Z, B→Y, etc.
        result = ""
        for ch in text:
            if ch.isalpha():
                if ch.isupper():
                    result += chr(ord('Z') - (ord(ch) - ord('A')))
                else:
                    result += chr(ord('z') - (ord(ch) - ord('a')))
            else:
                result += ch
        explanation = "Atbash cipher: each letter replaced by its mirror (A↔Z, B↔Y, etc.). Symmetric — same operation encrypts and decrypts."

    elif cipher == 'transposition':
        cols = max(2, key)
        if mode == 'encrypt':
            # Pad text
            padded = text.replace(' ', '_')
            while len(padded) % cols != 0:
                padded += 'X'
            # Fill rows
            rows = [padded[i:i+cols] for i in range(0, len(padded), cols)]
            # Read by columns
            result = ''
            for c in range(cols):
                for row in rows:
                    if c < len(row):
                        result += row[c]
        else:
            # Decrypt: figure out rows needed
            n = len(text)
            rows_count = -(-n // cols)  # ceiling division
            result_arr = [''] * rows_count
            idx = 0
            for c in range(cols):
                for r in range(rows_count):
                    if idx < n:
                        result_arr[r] += text[idx]
                        idx += 1
            result = ''.join(result_arr).replace('X', '').replace('_', ' ')
        explanation = f"Columnar transposition with {cols} columns. Characters rearranged by column order, scrambling position without changing the letters."

    else:
        return jsonify({"error": "Unknown cipher"}), 400

    add_score(5)
    return jsonify({
        "original": text,
        "result": result,
        "cipher": cipher,
        "mode": mode,
        "explanation": explanation,
        "score_earned": 5,
        "total_score": get_score()
    })

# ─── G. Live Cyber News ───────────────────────────────────────────────────────
@app.route('/api/news')
def news():
    headlines = [
        "🔴 CRITICAL: Zero-day exploit found in Windows kernel — patch immediately",
        "⚠️ Phishing campaign impersonating Microsoft Teams targets enterprise users",
        "🔴 Ransomware group LockBit 3.0 claims attack on major hospital network",
        "⚠️ 2.8M records leaked from dark web marketplace — rotate your passwords",
        "🔴 AI-generated deepfake audio used in $25M wire fraud scheme",
        "⚠️ New malware strain 'ShadowPulse' found evading all major antiviruses",
        "🔴 Critical vulnerability in Apache Log4j variant discovered — CVE-2024-XXXX",
        "⚠️ Supply chain attack compromises 89 npm packages downloaded 2M times",
        "🟡 FBI warns of surge in QR code phishing (Quishing) attacks at restaurants",
        "🔴 Nation-state APT group targeting critical infrastructure in Middle East",
        "⚠️ BGP hijacking attack redirects 70,000 internet routes for 6 hours",
        "🟡 ChatGPT-powered social engineering attacks up 1,300% since 2023",
        "🔴 Massive DDoS attack peaks at 3.8 Tbps — largest ever recorded",
        "⚠️ Credential stuffing attack compromises 500,000 banking accounts",
        "🟡 New SIM-swapping technique bypasses carrier verification systems",
    ]
    random.shuffle(headlines)
    return jsonify({"headlines": headlines})

# ─── Score API ────────────────────────────────────────────────────────────────
@app.route('/api/score')
def score():
    return jsonify({"score": get_score()})

@app.route('/api/reset-score', methods=['POST'])
def reset_score():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("UPDATE users SET score = 0 WHERE id=1")
    conn.commit()
    conn.close()
    return jsonify({"score": 0})

if __name__ == '__main__':
    init_db()
    print("\n" + "="*50)
    print("  NexGuard Security Platform — RUNNING")
    print("  Open: http://127.0.0.1:5000")
    print("="*50 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
